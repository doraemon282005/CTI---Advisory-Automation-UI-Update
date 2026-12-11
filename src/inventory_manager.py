"""Application inventory matching and watchlist (telecom / vendor) name matching."""
from __future__ import annotations

import itertools
import logging
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional

import openpyxl

from .rust_bridge import get_cti_core

logger = logging.getLogger(__name__)

GENERIC_STOPWORDS = {
    "which", "file", "files", "report", "reports", "test", "tests", "tool", "tools", "help", "date",
    "find", "cat", "more", "less", "san", "edge", "core", "app", "apps", "base", "data", "view", "info",
    "link", "list", "web", "service", "services", "system", "systems", "user", "users", "time", "teams",
    "hub", "mail", "portal", "agent", "connect", "access", "manager", "client", "desktop", "center",
    "suite", "studio", "assistant", "server", "servers", "cloud", "group", "device", "player", "viewer",
    "builder", "express", "pro", "plus", "standard", "utility", "online", "runtime", "software",
    "network", "host", "security", "protect", "enterprise", "professional", "starter", "ultimate",
    "business", "community", "developer", "make", "designer", "json", "administrator", "build",
    "config", "install", "update", "patch", "word", "excel", "office", "reader", "distiller", "backup",
    "monitor", "console",
}

AMBIGUOUS_NAME_TERMS = GENERIC_STOPWORDS | {"learn", "local", "now", "ses"}

SECURITY_SIGNALS = [
    "vulnerability", "vulnerabilities", "flaw", "flaws", "exploit", "exploited", "exploits", "cve",
    "rce", "zero-day", "0-day", "patch", "patched", "patches", "denial of service", "dos", "bypass",
    "injection", "privilege escalation", "overflow", "security advisory", "security update",
    "security alert", "critical patch", "bulletin", "psirt", "cert",
]

# Improvement: vendor advisory identifiers are strong security signals even when an
# article never uses the word "vulnerability" (e.g. terse PSIRT feed items).
VENDOR_ADVISORY_ID_PATTERN = (
    r"cisco-sa-[\w-]+|RHSA-\d{4}:\d+|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|DSA-\d+-\d+|USN-\d+-\d+"
    r"|ZDI-\d{2}-\d+|JSA\d{4,6}|MS\d{2}-\d{3}|ADV\d{6}|FG-IR-\d{2}-\d+|PAN-SA-\d{4}-\d+|VMSA-\d{4}-\d+"
    r"|K\d{6,9}\b(?=.*\bF5\b)|ICSA-\d{2}-\d{3}-\d{2}"
)

_SIGNAL_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(s) for s in sorted(SECURITY_SIGNALS, key=len, reverse=True)) + r")\b"
    r"|\bcve-\d{4}-\d+\b|" + VENDOR_ADVISORY_ID_PATTERN,
    re.IGNORECASE,
)
CVE_RE = re.compile(r"\bcve-\d{4}-\d{4,}\b", re.IGNORECASE)
BROWSER_EXTENSION_RE = re.compile(
    r"\b(?:chrome|browser|edge|firefox)\s+(?:extension|extensions|addon|addons|add-on|add-ons|web store)\b",
    re.IGNORECASE,
)
NON_SECURITY_CUES = [
    "new feature", "launches", "updated its", "allows it to read", "open tabs", "web pages",
    "data center", "gpu", "gpus sit idle", "earnings report", "layoffs", "lawsuit", "court case",
    "startup claims",
]
_NON_SECURITY_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(c) for c in NON_SECURITY_CUES) + r")\b", re.IGNORECASE
)
CONTEXT_WINDOW = 200

_VERSION_STRIP_PATTERNS = [
    re.compile(r"\s*\([\d.\s]+\)\s*$"),
    re.compile(r"\s+v?[\d.]+\s*$", re.IGNORECASE),
    re.compile(r"\s+\d+[a-z]?\s*$", re.IGNORECASE),
    re.compile(r"\s+\bDC\b\s*$"),
    re.compile(r"\s+\bR\d+\b\s*$"),
]


def _py_has_security_signal(text: str) -> bool:
    return bool(_SIGNAL_RE.search(text or ""))


def has_security_signal(text: str) -> bool:
    core = get_cti_core()
    if core is not None and hasattr(core, "has_security_signal"):
        return bool(core.has_security_signal(text or ""))
    return _py_has_security_signal(text)


def strip_version(name: str) -> str:
    previous = None
    current = (name or "").strip()
    while previous != current:
        previous = current
        for pattern in _VERSION_STRIP_PATTERNS:
            current = pattern.sub("", current).strip()
    return current


def is_usable_term(term: str, min_length: int = 3) -> bool:
    clean = (term or "").strip()
    if len(clean) < min_length:
        return False
    if " " not in clean and clean.casefold() in GENERIC_STOPWORDS:
        return False
    if not re.search(r"[A-Za-z]", clean):
        return False
    return True


# ---------------------------------------------------------------------------
# Workbook opening (survives files locked by Excel on Windows)
# ---------------------------------------------------------------------------
def _copy_locked_file_windows(path: str, destination: str) -> None:
    import ctypes
    from ctypes import wintypes

    GENERIC_READ = 0x80000000
    SHARE_ALL = 0x07  # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    OPEN_EXISTING = 3
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    handle = kernel32.CreateFileW(str(path), GENERIC_READ, SHARE_ALL, None, OPEN_EXISTING, 0, None)
    invalid = wintypes.HANDLE(-1).value
    if handle in (None, 0, invalid):
        raise PermissionError("CreateFileW could not open %s" % path)
    try:
        chunk = 1024 * 1024
        buffer = ctypes.create_string_buffer(chunk)
        read = wintypes.DWORD(0)
        with open(destination, "wb") as out:
            while True:
                ok = kernel32.ReadFile(handle, buffer, chunk, ctypes.byref(read), None)
                if not ok or read.value == 0:
                    break
                out.write(buffer.raw[: read.value])
    finally:
        kernel32.CloseHandle(handle)


def _safe_open_workbook(path):
    try:
        return openpyxl.load_workbook(path, read_only=True, data_only=True)
    except (PermissionError, IOError) as exc:
        if isinstance(exc, FileNotFoundError):
            raise
        if not sys.platform.startswith("win"):
            raise
        fd, temp_path = tempfile.mkstemp(suffix=".xlsx")
        os.close(fd)
        try:
            _copy_locked_file_windows(str(path), temp_path)
            wb = openpyxl.load_workbook(temp_path, read_only=False, data_only=True)
            return wb
        finally:
            try:
                os.remove(temp_path)
            except OSError:
                pass


def _cell_text(value) -> str:
    if value is None:
        return ""
    return str(value).strip()


# ---------------------------------------------------------------------------
# Application inventory
# ---------------------------------------------------------------------------
class ApplicationInventory:
    HEADER_KEYS = {
        "name": ("application", "app name", "software", "product", "system"),
        "vendor": ("vendor", "manufacturer"),
        "domain": ("domain", "role", "function", "plane", "type"),
        "keywords": ("keyword", "alias", "search"),
        "version": ("version", "release", "deployment"),
        "criticality": ("criticality", "priority", "tier"),
    }
    SKIP_NAMES = {"none", "application name", "row labels"}

    def __init__(self, excel_path, min_word_length: int = 3):
        self.excel_path = str(excel_path)
        self.min_word_length = min_word_length
        self.applications: List[Dict] = []
        self.term_to_app_map: Dict[str, Dict] = {}
        self._pattern: Optional[re.Pattern] = None
        self._load()

    # -- loading -----------------------------------------------------------
    def _load(self) -> None:
        if not Path(self.excel_path).exists():
            raise FileNotFoundError("Inventory not found: %s" % self.excel_path)
        wb = _safe_open_workbook(self.excel_path)
        try:
            if "Unique Application Names" in wb.sheetnames:
                ws = wb["Unique Application Names"]
                for row in ws.iter_rows(values_only=True):
                    name = _cell_text(row[0] if row else None)
                    if not name or name.casefold() in self.SKIP_NAMES:
                        continue
                    self._add_application({"name": name})
            else:
                ws = wb["Application_Inventory"] if "Application_Inventory" in wb.sheetnames else wb.worksheets[0]
                rows = ws.iter_rows(values_only=True)
                header = next(rows, None) or ()
                cols = self._map_headers(header)
                for row in rows:
                    if not row:
                        continue
                    record = {k: _cell_text(row[i]) if i is not None and i < len(row) else "" for k, i in cols.items()}
                    if not record.get("name") or record["name"].casefold() in self.SKIP_NAMES:
                        continue
                    self._add_application(record)
        finally:
            try:
                wb.close()
            except Exception:  # pragma: no cover
                pass
        self._compile()

    def _map_headers(self, header) -> Dict[str, Optional[int]]:
        mapping: Dict[str, Optional[int]] = {k: None for k in self.HEADER_KEYS}
        for index, value in enumerate(header):
            text = _cell_text(value).casefold()
            if not text:
                continue
            for key, needles in self.HEADER_KEYS.items():
                if mapping[key] is None and any(n in text for n in needles):
                    # Do not let "Telecom Domain / Role" be captured as name via "system" etc.
                    if key == "name" and any(n in text for n in self.HEADER_KEYS["domain"]):
                        continue
                    mapping[key] = index
                    break
        if mapping["name"] is None:
            mapping["name"] = 0
        return mapping

    def _register(self, term: str, app: Dict) -> None:
        term = re.sub(r"\s+", " ", (term or "").strip())
        if not is_usable_term(term, self.min_word_length):
            return
        key = term.casefold()
        existing = self.term_to_app_map.get(key)
        # Prefer the application whose own name equals the term.
        if existing is None or app["name"].casefold() == key:
            self.term_to_app_map[key] = app

    def _add_application(self, record: Dict) -> None:
        app = {
            "name": record.get("name", ""),
            "vendor": record.get("vendor", ""),
            "domain": record.get("domain", ""),
            "version": record.get("version", ""),
            "criticality": record.get("criticality", ""),
            "keywords": record.get("keywords", ""),
        }
        self.applications.append(app)
        name = app["name"]
        self._register(name, app)
        base_name = strip_version(name)
        if base_name and base_name != name:
            self._register(base_name, app)
        vendor = app["vendor"]
        if vendor and name.casefold().startswith(vendor.casefold() + " "):
            sub = name[len(vendor):].strip()
            self._register(sub, app)
            self._register(strip_version(sub), app)
        for keyword in re.split(r"[,;|\n]", app.get("keywords") or ""):
            self._register(keyword, app)
        # Improvement: "Kamailio / OpenSIPS" style names register each part.
        if "/" in name:
            for part in name.split("/"):
                self._register(part, app)

    def _compile(self) -> None:
        if not self.term_to_app_map:
            self._pattern = None
            self._rust_matcher = None
            return
        terms = sorted(self.term_to_app_map.keys(), key=len, reverse=True)
        escaped = [re.escape(t).replace(r"\ ", r"\s+") for t in terms]
        self._pattern = re.compile(r"(?<![\w-])(?:" + "|".join(escaped) + r")(?![\w-])", re.IGNORECASE)
        self._rust_matcher = None

    def _get_rust_matcher(self):
        core = get_cti_core()
        if core is None or not hasattr(core, "Stage1InventoryMatcher"):
            return None
        if getattr(self, "_rust_matcher", None) is None and self.term_to_app_map:
            items = []
            for term, app in self.term_to_app_map.items():
                items.append((
                    term,
                    {
                        "name": str(app.get("name") or ""),
                        "vendor": str(app.get("vendor") or ""),
                        "domain": str(app.get("domain") or ""),
                        "version": str(app.get("version") or ""),
                        "criticality": str(app.get("criticality") or ""),
                    },
                ))
            self._rust_matcher = core.Stage1InventoryMatcher(items)
        return self._rust_matcher

    # -- matching ----------------------------------------------------------
    def _lookup(self, matched_text: str) -> Optional[Dict]:
        return self.term_to_app_map.get(re.sub(r"\s+", " ", matched_text).casefold())

    @staticmethod
    def _context_ok(content: str, start: int, end: int) -> bool:
        window = content[max(0, start - CONTEXT_WINDOW): end + CONTEXT_WINDOW]
        if not has_security_signal(window):
            return False
        if _NON_SECURITY_RE.search(window):
            return False
        return True

    def _py_match(self, title: str, content: str = "") -> List[Dict]:
        title = title or ""
        content = content or ""
        full_text = title + "\n" + content
        if self._pattern is None:
            return []
        if not _py_has_security_signal(full_text):
            return []
        # Browser extension / add-on stories are never infrastructure advisories.
        # Improvement: body-only mentions are tolerated when a CVE is present, so a
        # trailing "see also: malicious Chrome extensions" link does not drop a real advisory.
        if BROWSER_EXTENSION_RE.search(title):
            return []
        if BROWSER_EXTENSION_RE.search(content) and not CVE_RE.search(full_text):
            return []

        results: Dict[str, Dict] = {}
        for m in self._pattern.finditer(title):
            app = self._lookup(m.group(0))
            if app and app["name"] not in results:
                results[app["name"]] = self._result(app, m.group(0), "title")
        for m in self._pattern.finditer(content):
            app = self._lookup(m.group(0))
            if not app or app["name"] in results:
                continue
            window = content[max(0, m.start() - CONTEXT_WINDOW): m.end() + CONTEXT_WINDOW]
            if _py_has_security_signal(window) and not _NON_SECURITY_RE.search(window):
                results[app["name"]] = self._result(app, m.group(0), "body_contextual")
        return list(results.values())

    def match(self, title: str, content: str = "") -> List[Dict]:
        rust_matcher = self._get_rust_matcher()
        if rust_matcher is not None:
            return [dict(item) for item in rust_matcher.match_article(title or "", content or "")]
        return self._py_match(title, content)

    @staticmethod
    def _result(app: Dict, matched_text: str, location: str) -> Dict:
        return {
            "app_name": app["name"],
            "vendor": app.get("vendor", ""),
            "domain": app.get("domain", ""),
            "version": app.get("version", ""),
            "criticality": app.get("criticality", ""),
            "matched_term": matched_text,
            "matched_location": location,
        }


# ---------------------------------------------------------------------------
# Watchlist matcher
# ---------------------------------------------------------------------------
def _normalize_header(value) -> str:
    return re.sub(r"[^a-z0-9]", "", _cell_text(value).casefold())


_TELECOM_CONTEXT_RE = re.compile(r"\b(?:telecom|operator|carrier|mobile|wireless|network|cellular)\b", re.IGNORECASE)


class NameListMatcher:
    def __init__(self, excel_path, header_aliases: Iterable[str]):
        self.excel_path = str(excel_path)
        if not Path(self.excel_path).exists():
            raise FileNotFoundError("Watchlist not found: %s" % self.excel_path)
        self.header_aliases = {_normalize_header(a) for a in header_aliases}
        self.names: List[str] = []
        self.priorities: Dict[str, str] = {}
        self._load()
        if not self.names:
            raise ValueError("No names extracted from %s" % self.excel_path)
        ordered = sorted(self.names, key=len, reverse=True)
        self._pattern = re.compile(
            r"(?<!\w)(?:" + "|".join(re.escape(n).replace(r"\ ", r"\s+") for n in ordered) + r")(?!\w)",
            re.IGNORECASE,
        )
        self._lookup = {re.sub(r"\s+", " ", n).casefold(): n for n in self.names}
        self._rust_matcher = None

    def _get_rust_matcher(self):
        core = get_cti_core()
        if core is None or not hasattr(core, "Stage1WatchlistMatcher"):
            return None
        if getattr(self, "_rust_matcher", None) is None and self.names:
            self._rust_matcher = core.Stage1WatchlistMatcher(list(self.names), sorted(AMBIGUOUS_NAME_TERMS))
        return self._rust_matcher

    def _load(self) -> None:
        wb = _safe_open_workbook(self.excel_path)
        seen = set()
        try:
            for ws in wb.worksheets:
                rows = ws.iter_rows(values_only=True)
                first_row = next(rows, None)
                if first_row is None:
                    continue
                col = None
                priority_col = None
                for index, value in enumerate(first_row):
                    norm = _normalize_header(value)
                    if col is None and norm in self.header_aliases:
                        col = index
                    if norm == "priority":
                        priority_col = index
                if col is None:
                    col = 0
                    rows = itertools.chain((first_row,), rows)
                for row in rows:
                    if not row or col >= len(row):
                        continue
                    name = re.sub(r"\s+", " ", _cell_text(row[col]))
                    if not name or name.casefold() in seen:
                        continue
                    seen.add(name.casefold())
                    self.names.append(name)
                    if priority_col is not None and priority_col < len(row):
                        self.priorities[name] = _cell_text(row[priority_col])
        finally:
            try:
                wb.close()
            except Exception:  # pragma: no cover
                pass

    def _py_match(self, text: str) -> List[str]:
        text = text or ""
        found: List[str] = []
        for m in self._pattern.finditer(text):
            matched_text = m.group(0)
            name = self._lookup.get(re.sub(r"\s+", " ", matched_text).casefold())
            if not name or name in found:
                continue
            stripped = name.strip()
            if len(stripped) < 3:
                if stripped.casefold() == "du":
                    window = text[max(0, m.start() - 48): m.end() + 48]
                    if not _TELECOM_CONTEXT_RE.search(window):
                        continue
                # Improvement: alphanumeric brand names such as "F5" are unambiguous when
                # they contain a digit and appear with the exact listed casing.
                elif not (re.search(r"\d", stripped) and re.search(r"[A-Za-z]", stripped) and matched_text == stripped):
                    continue
            elif " " not in stripped and stripped.casefold() in AMBIGUOUS_NAME_TERMS:
                if matched_text != stripped.upper():
                    continue
            found.append(name)
        return found

    def match(self, text: str) -> List[str]:
        rust_matcher = self._get_rust_matcher()
        if rust_matcher is not None:
            return list(rust_matcher.match_text(text or ""))
        return self._py_match(text)

    def priority_of(self, name: str) -> str:
        return self.priorities.get(name, "")
