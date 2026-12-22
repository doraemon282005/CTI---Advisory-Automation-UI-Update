"""Excel export: daily category workbooks, standalone informational workbook, master archives,
NVD / Tenable CVE enrichment, embedded report tabs and safe atomic saving."""
from __future__ import annotations

import copy
import json
import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import openpyxl
import requests
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation
from openpyxl.worksheet.hyperlink import Hyperlink

from .advisory_deduplicator import PENDING_DECISION, PREVIOUSLY_REPORTED, ensure_source_references, record_members
from .advisory_editor import is_approval_valid
from .ai_evaluator import extract_cvss_score, parse_score
from .intel_fetcher import _classify_vulnerability
from .relevance_model import RelevanceModel, normalize_decision
from .text_utils import (
    cve_list,
    cve_sort_key,
    defang,
    extract_cves,
    severity_from_score,
    split_links,
    split_sentences,
    unique_sentences,
)

logger = logging.getLogger(__name__)

EXCEL_CELL_TEXT_LIMIT = 30000
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_BATCH_SIZE = 100
NVD_HIT_TTL = 7 * 86400
NVD_MISS_TTL = 86400
RECOMMENDATION_FALLBACK = (
    "Review the vendor security advisory, confirm whether affected versions are deployed, apply the fixed "
    "release or vendor-recommended mitigations, restrict management-plane exposure, and monitor for "
    "exploitation indicators until remediation is verified."
)

SUMMARY_COLUMNS: List[Tuple[str, int, str]] = [
    ("Source Name", 24, "left"),
    ("Advisory Type", 16, "center"),
    ("Advisory Heading", 42, "left"),
    ("Review Decision", 22, "center"),
    ("Link of Advisory", 48, "left"),
    ("View Report", 16, "center"),
    ("View Detailed Report", 20, "center"),
    ("Other Sources", 48, "left"),
    ("Duplicate Check", 48, "left"),
    ("Severity", 14, "center"),
    ("CVSS", 10, "center"),
    ("Published Date & Time", 20, "center"),
    ("Security Impact / Summary", 65, "left"),
    ("Matched Application / Component", 32, "left"),
    ("CVE Details", 26, "left"),
    ("CVE Risk Score", 16, "center"),
    ("Attack Vector", 18, "center"),
    ("AV Type", 14, "center"),
    ("IOCs", 48, "left"),
]
REVIEW_COLUMNS: List[Tuple[str, int, str]] = [("Model Suggestion", 24, "center"), ("Relevance Score", 16, "center")]
STORAGE_COLUMNS = [
    "Article ID", "Advisory ID", "Detailed Report Path", "PDF Report Path", "Member Article IDs", "Duplicate Candidate IDs",
    "Summary Conflicts", "Delivery Status", "Update Summary", "Content Hash", "Initial Triage", "Triage Note",
    "Source References", "Recommendation", "Affected Products", "Affected Versions", "Report Summary",
    "Source Content", "CVE Metrics JSON", "Matched Vendor",
    "Recipient Teams", "Team Routing Reasons", "Email Content", "Approved Source Hash", "Approved By", "Approved At",
    "Published By", "Published At",
]
CHUNKED_COLUMNS = ("CVE Metrics JSON", "Source References", "Email Content")
RECORDED_DATE = "Recorded Date"

SUMMARY_SHEET = "Summary"
INFORMATIONAL_SHEET = "Informational"
PUBLISHED_SHEET = "Published Advisories"
REPORT_PREFIX = "Report - "
TEMPLATE_SHEETS = {"Actionable": "Actionable7", "Patching": "Patching4", "Information": "Information1"}

PUBLISHED_COLUMNS: List[Tuple[str, int, str]] = [
    ("Scan Date", 14, "center"),
    ("Published Date & Time", 20, "center"),
    ("Published By", 18, "center"),
    ("Approved By", 18, "center"),
    ("Approved At", 20, "center"),
    ("Advisory ID", 24, "center"),
    ("Category", 16, "center"),
    ("Advisory Type", 16, "center"),
    ("Advisory Heading", 44, "left"),
    ("Severity", 14, "center"),
    ("CVSS", 12, "center"),
    ("CVE Details", 26, "left"),
    ("Matched Application / Component", 30, "left"),
    ("Source Name", 22, "left"),
    ("Advisory Date & Time", 20, "center"),
    ("Link of Advisory", 44, "left"),
    ("Security Impact / Summary", 60, "left"),
    ("Recommendation", 50, "left"),
    ("Recipient Teams", 28, "left"),
    ("Delivery Status", 16, "center"),
    ("Word Report Path", 42, "left"),
    ("PDF Report Path", 42, "left"),
    ("Excel Report Tab", 28, "left"),
]

HEADER_FILL = PatternFill("solid", fgColor="1B365D")
HEADER_FONT = Font(bold=True, color="FFFFFF", name="Arial")
BODY_FONT = Font(name="Arial", size=10)
THIN = Side(style="thin", color="D0D7E2")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
SEVERITY_STYLES = {
    "CRITICAL": ("C00000", "FFFFFF"),
    "HIGH": ("F4B183", "7F2704"),
    "MEDIUM": ("FFE699", "7F6000"),
    "LOW": ("C6EFCE", "006100"),
    "UNASSESSED": ("D9D9D9", "404040"),
}
DECISION_STYLES = {
    "Pending": ("F2F2F2", "404040"),
    "Selected": ("C6EFCE", "006100"),
    "Rejected": ("FFC7CE", "9C0006"),
    "Previously Reported": ("DDEBF7", "1F4E78"),
}
AV_LABELS = {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _txt(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value if v not in (None, ""))
    return str(value)


def _known_metric_text(value) -> str:
    text = _txt(value).strip()
    return "" if text.casefold() in {"na", "n/a"} else text


def _clip(value: str, limit: int = EXCEL_CELL_TEXT_LIMIT) -> str:
    value = value or ""
    return value if len(value) <= limit else value[: limit - 15] + " …[truncated]"


def _safe_excel_text(value: str) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) on untrusted text values."""
    text = _txt(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _chunks(text: str, size: int = EXCEL_CELL_TEXT_LIMIT) -> List[str]:
    if not text:
        return [""]
    return [text[i:i + size] for i in range(0, len(text), size)]


def _format_ts(ts) -> str:
    try:
        ts = int(float(ts))
    except (TypeError, ValueError):
        return _txt(ts)
    if ts <= 0:
        return ""
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


def _parse_ts(value) -> int:
    if isinstance(value, datetime):
        return int(value.timestamp())
    text = _txt(value).strip()
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return int(datetime.strptime(text, fmt).timestamp())
        except ValueError:
            continue
    return 0


def _decision_label(value) -> str:
    norm = normalize_decision(value)
    return {"Selected": "\u2611 Selected", "Rejected": "\u2612 Rejected", "Pending": PENDING_DECISION,
            "Previously Reported": PREVIOUSLY_REPORTED}[norm]


def is_informational(record: Dict) -> bool:
    return str(record.get("advisory_type") or "").strip().title() == "Information"


def av_type_from_vector(vector: str) -> str:
    m = re.search(r"AV:([NALP])", vector or "")
    return AV_LABELS.get(m.group(1), "NA") if m else "NA"


def recover_cve_metrics(raw: str) -> Dict:
    """Decode CVE Metrics JSON even if chunk boundaries or trailing junk left a partial tail."""
    return _recover_cve_metrics(raw)


def _recover_cve_metrics(raw) -> Dict:
    if isinstance(raw, dict):
        return raw
    text = _txt(raw).strip()
    if not text:
        return {}
    decoder = json.JSONDecoder()
    try:
        value, _ = decoder.raw_decode(text)
        return value if isinstance(value, dict) else {}
    except json.JSONDecodeError:
        pass
    # Salvage complete per-CVE entries from a damaged blob.
    out: Dict = {}
    for m in re.finditer(r'"(CVE-\d{4}-\d+)"\s*:\s*', text):
        try:
            value, _ = decoder.raw_decode(text[m.end():])
            if isinstance(value, dict):
                out[m.group(1)] = value
        except json.JSONDecodeError:
            continue
    return out


def sanitize_sheet_title(text: str) -> str:
    text = re.sub(r"[\[\]:*?/\\]", " ", text or "Advisory")
    return re.sub(r"\s+", " ", text).strip()


def unique_report_title(heading: str, existing: Iterable[str]) -> str:
    existing_lower = {e.lower() for e in existing}
    base = (REPORT_PREFIX + sanitize_sheet_title(heading))[:31].rstrip()
    if base.lower() not in existing_lower:
        return base
    n = 2
    while True:
        suffix = " (%d)" % n
        candidate = base[: 31 - len(suffix)].rstrip() + suffix
        if candidate.lower() not in existing_lower:
            return candidate
        n += 1


def _bullets(items: Sequence[str], limit: Optional[int] = None) -> str:
    items = [str(i).strip() for i in items if str(i).strip()]
    if limit is not None:
        items = items[:limit]
    return "\n".join("\u2022 " + i for i in items)


def _numbered(items: Sequence[str], limit: Optional[int] = None) -> str:
    clean = [
        re.sub(r"^\s*(?:\d+[.)]\s*|[-*\u2022]\s*)", "", str(i)).strip()
        for i in items
        if str(i).strip()
    ]
    if limit is not None:
        clean = clean[:limit]
    return "\n".join("%d. %s" % (idx + 1, item) for idx, item in enumerate(clean))


# ---------------------------------------------------------------------------
# Exporter
# ---------------------------------------------------------------------------
class ExcelExporter:
    def __init__(self, formats_path=None, nvd_api_key: str = "", tenable_client=None, intel_fetcher=None,
                 nvd_cache_path="data/nvd_cve_cache.json", session: Optional[requests.Session] = None,
                 offline: bool = False, verify_ssl: bool = True,
                 report_tab_templates: Optional[Dict[str, str]] = None):
        self.formats_path = Path(formats_path) if formats_path else None
        self.nvd_api_key = nvd_api_key or ""
        self.tenable = tenable_client
        self.intel_fetcher = intel_fetcher
        self.nvd_cache_path = Path(nvd_cache_path)
        self.session = session or requests.Session()
        self.offline = offline
        self.verify_ssl = verify_ssl
        self.report_tab_templates = dict(TEMPLATE_SHEETS)
        if report_tab_templates:
            self.report_tab_templates.update({k: v for k, v in report_tab_templates.items() if v})
        self._lock = threading.RLock()
        self._nvd_cache = self._load_nvd_cache()
        self._template_wb = None
        self.save_warnings: List[str] = []

    # ------------------------------------------------------------------
    # NVD / Tenable enrichment
    # ------------------------------------------------------------------
    def _load_nvd_cache(self) -> Dict:
        try:
            with open(self.nvd_cache_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
                return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_nvd_cache(self) -> None:
        try:
            self.nvd_cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.nvd_cache_path.with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(self._nvd_cache, handle)
            tmp.replace(self.nvd_cache_path)
        except OSError as exc:
            logger.debug("NVD cache not saved: %s", exc)

    def _cache_fresh(self, entry: Dict) -> bool:
        age = time.time() - float(entry.get("fetched_at", 0))
        return age < (NVD_HIT_TTL if entry.get("data") else NVD_MISS_TTL)

    @staticmethod
    def _parse_nvd_metrics(vuln: Dict) -> Optional[Dict]:
        cve = vuln.get("cve") or {}
        metrics = cve.get("metrics") or {}
        for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
            entries = metrics.get(key) or []
            if not entries:
                continue
            primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = primary.get("cvssData") or {}
            score = data.get("baseScore")
            vector = data.get("vectorString", "")
            if version == "2.0":
                av = {"NETWORK": "N", "ADJACENT_NETWORK": "A", "LOCAL": "L"}.get(data.get("accessVector", ""), "")
                av_type = AV_LABELS.get(av, av_type_from_vector(vector))
            else:
                av_type = av_type_from_vector(vector)
            return {
                "score": score,
                "vector": vector,
                "version": version,
                "severity": (data.get("baseSeverity") or primary.get("baseSeverity") or severity_from_score(score) or "").upper(),
                "av_type": av_type,
                "source": "NVD",
            }
        return None

    def _nvd_fetch_one(self, cve: str) -> Optional[Dict]:
        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
        response = self.session.get(NVD_URL, params={"cveId": cve}, headers=headers, timeout=(4, 12), verify=self.verify_ssl)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        vulns = (response.json() or {}).get("vulnerabilities") or []
        return self._parse_nvd_metrics(vulns[0]) if vulns else None

    def fetch_nvd_metrics(self, cves: Sequence[str]) -> Dict[str, Dict]:
        """Batched lookup (100 CVEs per batch) with a disk cache.

        NVD API 2.0 accepts a single ``cveId`` per request, so each batch is a paced series of
        requests (0.7 s with an API key, 6.5 s without, per NVD's published rate limits)."""
        result: Dict[str, Dict] = {}
        todo: List[str] = []
        with self._lock:
            for cve in dict.fromkeys(c.upper() for c in cves if c):
                entry = self._nvd_cache.get(cve)
                if entry and self._cache_fresh(entry):
                    if entry.get("data"):
                        result[cve] = entry["data"]
                else:
                    todo.append(cve)
        if self.offline or not todo:
            return result
        delay = 0.7 if self.nvd_api_key else 6.5
        failures = 0
        for start in range(0, len(todo), NVD_BATCH_SIZE):
            for i, cve in enumerate(todo[start:start + NVD_BATCH_SIZE]):
                if failures >= 3:
                    logger.warning("NVD unreachable; skipping remaining %d CVE lookups", len(todo) - start - i)
                    self._save_nvd_cache()
                    return result
                try:
                    data = self._nvd_fetch_one(cve)
                    failures = 0
                except Exception as exc:
                    failures += 1
                    logger.debug("NVD lookup failed for %s: %s", cve, exc)
                    continue
                with self._lock:
                    self._nvd_cache[cve] = {"data": data, "fetched_at": time.time()}
                if data:
                    result[cve] = data
                if delay and (i + 1) < len(todo):
                    time.sleep(delay)
        self._save_nvd_cache()
        return result

    def _tenable_metrics(self, cve: str) -> Optional[Dict]:
        if self.tenable is None or not getattr(self.tenable, "is_configured", lambda: False)():
            return None
        try:
            plugin = self.tenable.lookup_cve(cve)
        except Exception as exc:
            logger.debug("Tenable lookup failed: %s", exc)
            return None
        if not plugin or plugin.get("cvss_base_score") is None:
            return None
        vector = plugin.get("cvss_vector") or ""
        return {
            "score": plugin["cvss_base_score"], "vector": vector, "version": "", "source": "Tenable",
            "severity": severity_from_score(plugin["cvss_base_score"]), "av_type": av_type_from_vector(vector),
            "tenable_plugin": "%s %s" % (plugin.get("id", ""), plugin.get("name", "")), "solution": plugin.get("solution", ""),
        }

    @staticmethod
    def _regex_metrics(cve: str, text: str) -> Optional[Dict]:
        idx = (text or "").upper().find(cve)
        if idx < 0:
            return None
        window = text[max(0, idx - 200): idx + 300]
        score = extract_cvss_score(window)
        if score is None:
            return None
        vec = re.search(r"CVSS:\d\.\d/[A-Z:/]+", window)
        vector = vec.group(0) if vec else ""
        return {"score": score, "vector": vector, "version": "", "source": "source text",
                "severity": severity_from_score(score), "av_type": av_type_from_vector(vector)}

    @staticmethod
    def _source_content_matches_record(text: str, record: Dict) -> bool:
        if not text:
            return False
        upper = text.upper()
        cves = cve_list(record.get("cve_details"))
        if cves and any(c in upper for c in cves):
            return True
        app = str(record.get("matched_app_name") or "").strip()
        if app and len(app) >= 3 and app.upper() in upper:
            return True
        heading_tokens = [t for t in re.findall(r"[A-Za-z][A-Za-z0-9-]{4,}", str(record.get("advisory_heading") or ""))][:8]
        hits = sum(1 for t in heading_tokens if t.upper() in upper)
        return bool(heading_tokens) and hits >= max(2, len(heading_tokens) // 2)

    def _recommendation_from_web(self, record: Dict) -> str:
        if self.intel_fetcher is None or self.offline:
            return ""
        for url in split_links(record.get("link"))[:2]:
            try:
                page = self.intel_fetcher.fetch_url_article(url, timeout=7)
            except Exception:
                continue
            text = page.get("text") or ""
            if not self._source_content_matches_record(text, record):
                continue
            sentences = [s for s in split_sentences(text) if re.search(
                r"\b(?:upgrade|update to|apply|patch|mitigat\w*|workaround|disable|restrict|fixed in)\b", s, re.I) and len(s) < 350]
            if sentences:
                return " ".join(sentences[:4])
        return ""

    def enrich_records(self, records: Sequence[Dict]) -> None:
        all_cves: List[str] = []
        for r in records:
            for c in cve_list(r.get("cve_details")):
                if c not in all_cves:
                    all_cves.append(c)
        nvd = self.fetch_nvd_metrics(all_cves) if all_cves else {}
        for record in records:
            metrics = dict(record.get("cve_metrics") or {})
            text = "%s\n%s" % (record.get("source_content") or record.get("content") or "", record.get("report_summary") or "")
            for cve in cve_list(record.get("cve_details")):
                if metrics.get(cve, {}).get("source") == "NVD":
                    continue
                data = nvd.get(cve) or self._tenable_metrics(cve) or self._regex_metrics(cve, text)
                if data:
                    metrics[cve] = data
                    # (KEV flag kept from intel enrichment)
            kev = ((record.get("advisory_intel") or {}).get("kev") or {})
            for cve in kev:
                if cve in metrics:
                    metrics[cve]["kev"] = True
            record["cve_metrics"] = metrics
            scores = [parse_score(m.get("score")) for m in metrics.values() if parse_score(m.get("score")) is not None]
            if scores:
                best = max(scores)
                current = record.get("cvss_score")
                if current in (None, "") or "(Base)" in str(current) or (parse_score(current) or 0) < best:
                    record["cvss_score"] = best
                ai_flagged = record.get("initial_triage") == "Flagged" and record.get("severity") == "UNASSESSED"
                if not ai_flagged and (not record.get("severity") or "(Base)" in str(current)):
                    record["severity"] = severity_from_score(best) or record.get("severity")
            primary = self._primary_metric(record)
            record["attack_vector"] = primary.get("vector", "") if primary else record.get("attack_vector", "")
            record["av_type"] = primary.get("av_type", "") if primary else (record.get("av_type") or "")
            solution = next((m.get("solution") for m in metrics.values() if m.get("solution")), "")
            if not record.get("recommendation") or record.get("recommendation") == RECOMMENDATION_FALLBACK:
                record["recommendation"] = self._recommendation_from_web(record) or solution or RECOMMENDATION_FALLBACK

    @staticmethod
    def _primary_metric(record: Dict) -> Optional[Dict]:
        metrics = record.get("cve_metrics") or {}
        best = None
        for cve in cve_list(record.get("cve_details")):
            m = metrics.get(cve)
            if m and (best is None or (parse_score(m.get("score")) or 0) > (parse_score(best.get("score")) or 0)):
                best = m
        return best

    def cve_risk_score(self, record: Dict) -> str:
        if str(record.get("advisory_type") or "").title() != "Patching":
            return ""
        metric = self._primary_metric(record)
        if metric and parse_score(metric.get("score")) is not None:
            return "%.1f" % parse_score(metric.get("score"))
        score = parse_score(record.get("cvss_score"))
        return "%.1f" % score if score is not None and "(Base)" not in str(record.get("cvss_score")) else ""

    # ------------------------------------------------------------------
    # Row mapping
    # ------------------------------------------------------------------
    @staticmethod
    def _matched_component(record: Dict) -> str:
        app = _txt(record.get("matched_app_name") or record.get("matched_app"))
        vendor = _txt(record.get("matched_vendor"))
        if vendor and app and not app.casefold().startswith(vendor.casefold()):
            return "%s - %s" % (vendor, app)
        return app

    @staticmethod
    def _other_sources(record: Dict) -> str:
        refs = ensure_source_references(record)
        lines = []
        for ref in refs[1:]:
            link = split_links(ref.get("link"))
            lines.append("%s: %s (%s)" % (ref.get("source_name") or "Source", link[0] if link else "", (ref.get("title") or ref.get("advisory_heading") or "")[:120]))
        return "\n".join(lines)

    def _summary_values(self, record: Dict) -> Dict[str, str]:
        links = split_links(record.get("link"))
        iocs = record.get("iocs") or []
        if isinstance(iocs, str):
            iocs = [i.strip() for i in re.split(r"[\n,]", iocs) if i.strip()]
        dup = _txt(record.get("duplicate_check")) or _txt(record.get("duplicate_note"))
        severity = (_txt(record.get("severity")) or "UNASSESSED").upper()
        cvss = record.get("cvss_score")
        score = parse_score(cvss)
        cvss_text = ("%.1f" % score if score is not None else "") + (" (Base)" if "(Base)" in _txt(cvss) else "")
        return {
            "Source Name": _txt(record.get("source_name")),
            "Advisory Type": _txt(record.get("advisory_type")) or "Patching",
            "Advisory Heading": _txt(record.get("advisory_heading") or record.get("title")),
            "Review Decision": _decision_label(record.get("review_decision")),
            "Link of Advisory": "\n".join(links),
            "View Report": "Open Report" if record.get("report_sheet") else "Not generated",
            "View Detailed Report": "Open Word Report" if record.get("detailed_report_path") and Path(record["detailed_report_path"]).exists() else "Not generated",
            "Other Sources": self._other_sources(record),
            "Duplicate Check": dup,
            "Severity": severity,
            "CVSS": cvss_text.strip(),
            "Published Date & Time": _txt(record.get("published_date")) or _format_ts(record.get("published_timestamp")),
            "Security Impact / Summary": _txt(record.get("impact_summary")),
            "Matched Application / Component": self._matched_component(record),
            "CVE Details": ", ".join(sorted(cve_list(record.get("cve_details")), key=cve_sort_key)),
            "CVE Risk Score": self.cve_risk_score(record),
            "Attack Vector": _known_metric_text(record.get("attack_vector")),
            "AV Type": _known_metric_text(record.get("av_type")),
            "IOCs": "\n".join(defang(i) for i in iocs[:50]),
            "Model Suggestion": _txt(record.get("model_suggestion")),
            "Relevance Score": ("%.2f" % record["relevance_score"]) if isinstance(record.get("relevance_score"), (int, float)) else _txt(record.get("relevance_score")),
        }

    @staticmethod
    def _storage_values(record: Dict) -> Dict[str, str]:
        refs = ensure_source_references(record)
        teams = record.get("recipient_teams") or []
        if isinstance(teams, (list, tuple)):
            teams_str = "; ".join(str(t) for t in teams if str(t).strip())
        else:
            teams_str = _txt(teams)
        reasons = record.get("recipient_team_reasons") or {}
        emails = record.get("email_content") or {}
        return {
            "Article ID": _txt(record.get("article_id")),
            "Advisory ID": _txt(record.get("advisory_id")),
            "Detailed Report Path": _txt(record.get("detailed_report_path")),
            "PDF Report Path": _txt(record.get("pdf_report_path")),
            "Member Article IDs": ", ".join(record_members(record)),
            "Duplicate Candidate IDs": ", ".join(record.get("duplicate_candidate_ids") or []) if isinstance(record.get("duplicate_candidate_ids"), list) else _txt(record.get("duplicate_candidate_ids")),
            "Summary Conflicts": _txt(record.get("summary_conflicts")) if not isinstance(record.get("summary_conflicts"), list) else "\n".join(record["summary_conflicts"]),
            "Delivery Status": _txt(record.get("delivery_status")),
            "Update Summary": _txt(record.get("update_summary")),
            "Content Hash": _txt(record.get("content_hash")),
            "Initial Triage": _txt(record.get("initial_triage")),
            "Triage Note": _txt(record.get("triage_note")),
            "Source References": json.dumps(refs, ensure_ascii=False, default=str),
            "Recommendation": _txt(record.get("recommendation")),
            "Affected Products": _txt(record.get("affected_products")),
            "Affected Versions": _txt(record.get("affected_versions")),
            "Report Summary": _txt(record.get("report_summary")),
            "Source Content": _txt(record.get("source_content") or record.get("content")),
            "CVE Metrics JSON": json.dumps(record.get("cve_metrics") or {}, ensure_ascii=False, default=str),
            "Matched Vendor": _txt(record.get("matched_vendor")),
            "Recipient Teams": teams_str,
            "Team Routing Reasons": json.dumps(reasons, ensure_ascii=False, default=str) if isinstance(reasons, dict) else _txt(reasons),
            "Email Content": json.dumps(emails, ensure_ascii=False, default=str) if isinstance(emails, dict) else _txt(emails),
            "Approved Source Hash": _txt(record.get("approved_source_hash")),
            "Approved By": _txt(record.get("approved_by")),
            "Approved At": _txt(record.get("approved_at")),
            "Published By": _txt(record.get("published_by")),
            "Published At": _txt(record.get("published_at")),
        }

    def _headers_for(self, records: Sequence[Dict], master: bool) -> List[str]:
        parts_needed = {c: 1 for c in CHUNKED_COLUMNS}
        for r in records:
            storage = self._storage_values(r)
            for c in CHUNKED_COLUMNS:
                parts_needed[c] = max(parts_needed[c], len(_chunks(storage[c])))
        headers: List[str] = ([RECORDED_DATE] if master else []) + [c[0] for c in SUMMARY_COLUMNS] + [c[0] for c in REVIEW_COLUMNS]
        for name in STORAGE_COLUMNS:
            headers.append(name)
            if name in CHUNKED_COLUMNS:
                headers.extend("%s Part %d" % (name, n) for n in range(2, parts_needed[name] + 1))
        return headers

    def _row_values(self, record: Dict, headers: Sequence[str]) -> List[str]:
        values = self._summary_values(record)
        storage = self._storage_values(record)
        for name in CHUNKED_COLUMNS:
            chunks = _chunks(storage[name])
            storage[name] = chunks[0]
            for n, chunk in enumerate(chunks[1:], start=2):
                storage["%s Part %d" % (name, n)] = chunk
        values.update(storage)
        values[RECORDED_DATE] = _txt(record.get("recorded_date"))
        out = []
        for h in headers:
            v = values.get(h, "")
            if h.startswith(CHUNKED_COLUMNS):
                out.append(v)
            elif h in ("Source Name", "Advisory Heading", "Security Impact / Summary", "Other Sources",
                       "Matched Application / Component", "IOCs", "Duplicate Check", "Recommendation"):
                out.append(_clip(_safe_excel_text(v)))
            else:
                out.append(_clip(v))
        return out

    def row_to_record(self, headers: Sequence[str], row, hyperlinks: Optional[Dict[str, str]] = None) -> Dict:
        cell = {h: (row[i] if i < len(row) else None) for i, h in enumerate(headers) if h}

        def get(name):
            return _txt(cell.get(name))

        def joined(name):
            parts = [get(name)]
            n = 2
            while ("%s Part %d" % (name, n)) in cell:
                parts.append(get("%s Part %d" % (name, n)))
                n += 1
            return "".join(parts)

        try:
            refs = json.loads(joined("Source References") or "[]")
        except json.JSONDecodeError:
            refs = []
        vendor = get("Matched Vendor")
        component = get("Matched Application / Component")
        app = component[len(vendor) + 3:] if vendor and component.startswith(vendor + " - ") else component
        dup = get("Duplicate Check")
        dup_choice = dup if dup.strip() in ("Same Event", "Keep Separate") else ""
        cvss = get("CVSS")
        try:
            teams = [t.strip() for t in get("Recipient Teams").split(";") if t.strip()]
        except Exception:
            teams = []
        try:
            reasons_raw = get("Team Routing Reasons")
            team_reasons = json.loads(reasons_raw) if reasons_raw.startswith("{") else {}
        except json.JSONDecodeError:
            team_reasons = {}
        try:
            email_raw = joined("Email Content")
            email_content = json.loads(email_raw) if email_raw.startswith("{") else {}
        except json.JSONDecodeError:
            email_content = {}
        record = {
            "article_id": get("Article ID"),
            "advisory_id": get("Advisory ID"),
            "source_name": get("Source Name"),
            "advisory_type": get("Advisory Type") or "Patching",
            "advisory_heading": get("Advisory Heading"),
            "title": get("Advisory Heading"),
            "review_decision": _decision_label(get("Review Decision")),
            "link": get("Link of Advisory"),
            "duplicate_check": dup_choice,
            "duplicate_note": "" if dup_choice else dup,
            "severity": get("Severity") or "UNASSESSED",
            "cvss_score": (parse_score(cvss) if "(Base)" not in cvss else cvss) if cvss else "",
            "published_date": get("Published Date & Time"),
            "published_timestamp": _parse_ts(get("Published Date & Time")),
            "impact_summary": get("Security Impact / Summary"),
            "matched_app_name": app,
            "matched_vendor": vendor,
            "cve_details": get("CVE Details"),
            "attack_vector": get("Attack Vector"),
            "av_type": get("AV Type"),
            "iocs": [i.replace("hxxp", "http").replace("[.]", ".") for i in get("IOCs").splitlines() if i.strip()],
            "model_suggestion": get("Model Suggestion"),
            "relevance_score": get("Relevance Score"),
            "detailed_report_path": get("Detailed Report Path"),
            "pdf_report_path": get("PDF Report Path"),
            "member_article_ids": [m.strip() for m in get("Member Article IDs").split(",") if m.strip()],
            "duplicate_candidate_ids": [m.strip() for m in get("Duplicate Candidate IDs").split(",") if m.strip()],
            "summary_conflicts": get("Summary Conflicts"),
            "delivery_status": get("Delivery Status"),
            "update_summary": get("Update Summary"),
            "content_hash": get("Content Hash"),
            "initial_triage": get("Initial Triage"),
            "triage_note": get("Triage Note"),
            "source_references": refs if isinstance(refs, list) else [],
            "recommendation": get("Recommendation"),
            "affected_products": get("Affected Products"),
            "affected_versions": get("Affected Versions"),
            "report_summary": get("Report Summary"),
            "source_content": get("Source Content"),
            "cve_metrics": _recover_cve_metrics(joined("CVE Metrics JSON")),
            "recorded_date": get(RECORDED_DATE),
            "recipient_teams": teams,
            "recipient_team_reasons": team_reasons,
            "email_content": email_content,
            "approved_source_hash": get("Approved Source Hash"),
            "approved_by": get("Approved By"),
            "approved_at": get("Approved At"),
            "published_by": get("Published By"),
            "published_at": get("Published At"),
        }
        if hyperlinks and hyperlinks.get("View Report"):
            record["report_sheet"] = hyperlinks["View Report"]
        record["content"] = record["source_content"]
        return record

    # ------------------------------------------------------------------
    # Reading
    # ------------------------------------------------------------------
    def read_sheet(self, path, sheet_name: str = SUMMARY_SHEET) -> List[Dict]:
        path = Path(path)
        if not path.exists():
            return []
        wb = openpyxl.load_workbook(path, data_only=True)
        try:
            if sheet_name not in wb.sheetnames:
                return []
            return self._read_ws(wb[sheet_name], sheet_name)
        finally:
            wb.close()

    def _read_ws(self, ws, sheet_name: str) -> List[Dict]:
        rows = list(ws.iter_rows())
        if not rows:
            return []
        headers = [_txt(c.value) for c in rows[0]]
        out = []
        try:
            view_idx = headers.index("View Report")
        except ValueError:
            view_idx = None
        for r_idx, row in enumerate(rows[1:], start=2):
            values = [c.value for c in row]
            if not any(v not in (None, "") for v in values):
                continue
            links = {}
            if view_idx is not None and view_idx < len(row) and row[view_idx].hyperlink is not None:
                loc = row[view_idx].hyperlink.location or ""
                links["View Report"] = loc.split("!")[0].strip("'") if loc else ""
            record = self.row_to_record(headers, values, links)
            record["_sheet"] = sheet_name
            record["_row"] = r_idx
            out.append(record)
        return out

    def read_all(self, path) -> List[Dict]:
        return self.read_sheet(path, SUMMARY_SHEET) + self.read_sheet(path, INFORMATIONAL_SHEET)

    # ------------------------------------------------------------------
    # Writing
    # ------------------------------------------------------------------
    def _write_table(self, ws, records: Sequence[Dict], master: bool, freeze: str) -> None:
        headers = self._headers_for(records, master)
        ws.append(headers)
        for record in records:
            ws.append(self._row_values(record, headers))
        self._style_table(ws, headers, records, master, freeze)

    def _style_table(self, ws, headers: Sequence[str], records: Sequence[Dict], master: bool, freeze: str) -> None:
        widths = {name: (w, a) for name, w, a in SUMMARY_COLUMNS + REVIEW_COLUMNS}
        widths[RECORDED_DATE] = (18, "center")
        visible = set([RECORDED_DATE] if master else []) | {c[0] for c in SUMMARY_COLUMNS}
        for idx, name in enumerate(headers, start=1):
            letter = get_column_letter(idx)
            width, align = widths.get(name, (20, "left"))
            ws.column_dimensions[letter].width = width
            if name not in visible:
                ws.column_dimensions[letter].hidden = True
            head = ws.cell(row=1, column=idx)
            head.font = HEADER_FONT
            head.fill = HEADER_FILL
            head.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            head.border = BORDER
            for r in range(2, len(records) + 2):
                cell = ws.cell(row=r, column=idx)
                cell.font = BODY_FONT
                cell.alignment = Alignment(horizontal=align, vertical="top", wrap_text=name in visible)
                cell.border = BORDER
        ws.row_dimensions[1].height = 30
        ws.freeze_panes = freeze
        col = {name: i + 1 for i, name in enumerate(headers)}
        for r, record in enumerate(records, start=2):
            sev = ws.cell(row=r, column=col["Severity"])
            fill, font = SEVERITY_STYLES.get(_txt(sev.value).upper(), SEVERITY_STYLES["UNASSESSED"])
            sev.fill = PatternFill("solid", fgColor=fill)
            sev.font = Font(bold=True, color=font, name="Arial", size=10)
            dec = ws.cell(row=r, column=col["Review Decision"])
            fill, font = DECISION_STYLES[normalize_decision(dec.value)]
            dec.fill = PatternFill("solid", fgColor=fill)
            dec.font = Font(bold=True, color=font, name="Arial", size=10)
            link_cell = ws.cell(row=r, column=col["Link of Advisory"])
            links = split_links(link_cell.value)
            if links:
                link_cell.hyperlink = links[0]
                link_cell.font = Font(color="0000EE", underline="single", name="Arial", size=10)
            view = ws.cell(row=r, column=col["View Report"])
            if record.get("report_sheet"):
                view.hyperlink = Hyperlink(ref=view.coordinate, location="'%s'!A1" % record["report_sheet"])
                view.fill = PatternFill("solid", fgColor="1B365D")
                view.font = Font(bold=True, color="FFFFFF", underline="single", name="Arial", size=10)
            else:
                view.fill = PatternFill("solid", fgColor="E2E3E5")
            word = ws.cell(row=r, column=col["View Detailed Report"])
            path = record.get("detailed_report_path")
            if path and Path(path).exists():
                word.hyperlink = Path(path).resolve().as_uri()
                word.fill = PatternFill("solid", fgColor="1B365D")
                word.font = Font(bold=True, color="FFFFFF", underline="single", name="Arial", size=10)
            else:
                word.fill = PatternFill("solid", fgColor="E2E3E5")
            if record.get("initial_triage") == "Flagged" or record.get("duplicate_note"):
                ws.cell(row=r, column=col["Duplicate Check"]).fill = PatternFill("solid", fgColor="FFF2CC")
        last = max(len(records) + 1, 2) + 500  # allow reviewer-added rows to keep validation
        dv_review = DataValidation(type="list", formula1='"\u2610 Pending,\u2611 Selected,\u2612 Rejected"', allow_blank=False)
        dv_review.add("%s2:%s%d" % (get_column_letter(col["Review Decision"]), get_column_letter(col["Review Decision"]), last))
        dv_dup = DataValidation(type="list", formula1='"Same Event,Keep Separate"', allow_blank=True, showErrorMessage=False)
        dv_dup.add("%s2:%s%d" % (get_column_letter(col["Duplicate Check"]), get_column_letter(col["Duplicate Check"]), last))
        ws.add_data_validation(dv_review)
        ws.add_data_validation(dv_dup)
        ws.auto_filter.ref = "A1:%s%d" % (get_column_letter(len([h for h in headers if h in visible])), len(records) + 1)

    @staticmethod
    def _order_sheets(wb) -> None:
        summary = [ws for ws in wb.worksheets if ws.title == SUMMARY_SHEET]
        reports = [ws for ws in wb.worksheets if ws.title.startswith(REPORT_PREFIX)]
        others = [ws for ws in wb.worksheets if ws not in summary and ws not in reports]
        wb._sheets = summary + reports + others
        wb.active = 0
        for ws in wb.worksheets:
            ws.sheet_view.tabSelected = ws is wb.worksheets[0]

    def _safe_save(self, wb, path, replace_existing: bool = True) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name("~tmp_%d_%s" % (os.getpid(), path.name))
        wb.save(tmp)
        try:
            os.replace(tmp, path)
            return path
        except PermissionError:
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            alt = path.with_name("%s_%s%s" % (path.stem, ("retry_" + stamp) if replace_existing else stamp, path.suffix))
            os.replace(tmp, alt)
            msg = "%s is locked (open in Excel?) — saved to %s instead" % (path.name, alt.name)
            logger.warning(msg)
            self.save_warnings.append(msg)
            return alt

    def _load_or_new(self, path: Path):
        if path.exists():
            try:
                return openpyxl.load_workbook(path)
            except Exception as exc:
                logger.error("Could not open %s (%s); rebuilding", path, exc)
        wb = openpyxl.Workbook()
        wb.active.title = SUMMARY_SHEET
        return wb

    @staticmethod
    def _reset_sheet(wb, name: str, index: Optional[int] = None):
        if name in wb.sheetnames:
            del wb[name]
        return wb.create_sheet(name, index) if index is not None else wb.create_sheet(name)

    # -- daily -------------------------------------------------------------
    def export_daily(self, records: Sequence[Dict], output_path, informational_only: bool = False,
                     preserve_existing: bool = True, generate_documents: bool = False, enrich: bool = True,
                     report_generator=None, report_output_dir=None,
                     pdf_exporter=None, pdf_output_dir=None,
                     require_approval: bool = False, preserve_report_tabs: bool = False) -> Path:
        output_path = Path(output_path)
        records = [copy.deepcopy(r) for r in records]
        existing: List[Dict] = self.read_all(output_path) if (preserve_existing and output_path.exists()) else []
        records = self._merge_with_existing(records, existing)
        if enrich and records:
            self.enrich_records(records)
        wb = self._load_or_new(output_path)
        if generate_documents or not preserve_report_tabs:
            for title in list(wb.sheetnames):
                if title.startswith(REPORT_PREFIX):
                    del wb[title]
        if informational_only:
            rows = records  # Rule B: everything here is informational
            if INFORMATIONAL_SHEET in wb.sheetnames:
                del wb[INFORMATIONAL_SHEET]
            summary_rows, info_rows = rows, []
        else:
            info_rows = [r for r in records if is_informational(r)]  # Rule A
            summary_rows = [r for r in records if not is_informational(r)]
        if generate_documents:
            self.embed_report_tabs(
                wb, summary_rows + info_rows, report_generator, report_output_dir,
                pdf_exporter=pdf_exporter, pdf_output_dir=pdf_output_dir,
                require_approval=require_approval,
            )
        ws = self._reset_sheet(wb, SUMMARY_SHEET, 0)
        self._write_table(ws, summary_rows, master=False, freeze="A2")
        if info_rows:
            ws_info = self._reset_sheet(wb, INFORMATIONAL_SHEET)
            self._write_table(ws_info, info_rows, master=False, freeze="A2")
        elif INFORMATIONAL_SHEET in wb.sheetnames:
            del wb[INFORMATIONAL_SHEET]
        for title in list(wb.sheetnames):
            if title.startswith("Sheet") and wb[title].max_row <= 1 and wb[title].max_column <= 1 and len(wb.sheetnames) > 1:
                del wb[title]
        self._order_sheets(wb)
        return self._safe_save(wb, output_path)

    @staticmethod
    def _merge_with_existing(incoming: List[Dict], existing: List[Dict]) -> List[Dict]:
        """Same-day rebuild: keep reviewer decisions / duplicate choices and rows not re-produced."""
        by_key: Dict[str, Dict] = {}
        for e in existing:
            for key in [e.get("advisory_id")] + record_members(e):
                if key:
                    by_key.setdefault(key, e)
        used = set()
        for record in incoming:
            match = None
            for key in [record.get("advisory_id")] + record_members(record):
                if key and key in by_key:
                    match = by_key[key]
                    break
            if match is None:
                continue
            used.add(id(match))
            # The workbook copy reflects the reviewer's latest choice; it always wins on rebuild.
            if match.get("review_decision"):
                record["review_decision"] = match.get("review_decision")
            if match.get("duplicate_check") and not record.get("duplicate_check"):
                record["duplicate_check"] = match["duplicate_check"]
            for key in (
                "detailed_report_path", "report_sheet", "pdf_report_path",
                "approved_source_hash", "approved_by", "approved_at",
                "published_by", "published_at",
                "recipient_teams", "recipient_team_reasons", "email_content",
            ):
                if match.get(key) and not record.get(key):
                    record[key] = match[key]
        kept = [e for e in existing if id(e) not in used]
        return kept + incoming

    # -- master ------------------------------------------------------------
    def append_to_master(self, records: Sequence[Dict], master_path, workbook_date: str,
                         replace_recorded_date: bool = True, model: Optional[RelevanceModel] = None,
                         enrich: bool = False) -> Path:
        master_path = Path(master_path)
        incoming = [copy.deepcopy(r) for r in records if normalize_decision(r.get("review_decision")) != "Previously Reported"]
        if enrich and incoming:
            self.enrich_records(incoming)
        for r in incoming:
            r["recorded_date"] = workbook_date
            r["report_sheet"] = ""  # report tabs live in the daily workbook
        existing = self.read_all(master_path)
        incoming_ids = {r.get("advisory_id") for r in incoming if r.get("advisory_id")}
        kept = []
        for e in existing:
            if replace_recorded_date and e.get("recorded_date") == workbook_date:
                continue
            if e.get("advisory_id") and e.get("advisory_id") in incoming_ids:
                continue
            if normalize_decision(e.get("review_decision")) == "Previously Reported":
                continue
            kept.append(e)
        combined = kept + incoming
        info_rows = [r for r in combined if is_informational(r)]  # Rule C
        summary_rows = [r for r in combined if not is_informational(r)]
        wb = self._load_or_new(master_path)
        ws = self._reset_sheet(wb, SUMMARY_SHEET, 0)
        self._write_table(ws, summary_rows, master=True, freeze="B2")
        ws_info = self._reset_sheet(wb, INFORMATIONAL_SHEET)
        self._write_table(ws_info, info_rows, master=True, freeze="B2")
        for title in list(wb.sheetnames):
            if title.startswith("Sheet") and title not in (SUMMARY_SHEET, INFORMATIONAL_SHEET) and wb[title].max_row <= 1:
                del wb[title]
        if model is not None:
            model.update_tracker_sheet(wb)
        self._order_sheets(wb)
        return self._safe_save(wb, master_path)

    def mark_previously_reported(self, path, article_ids: Iterable[str]) -> int:
        path = Path(path)
        ids = {i for i in article_ids if i}
        if not path.exists() or not ids:
            return 0
        wb = openpyxl.load_workbook(path)
        changed = 0
        for sheet in (SUMMARY_SHEET, INFORMATIONAL_SHEET):
            if sheet not in wb.sheetnames:
                continue
            ws = wb[sheet]
            headers = [_txt(c.value) for c in ws[1]]
            if "Review Decision" not in headers:
                continue
            dcol = headers.index("Review Decision") + 1
            aid = headers.index("Article ID") + 1 if "Article ID" in headers else None
            mid = headers.index("Member Article IDs") + 1 if "Member Article IDs" in headers else None
            for r in range(2, ws.max_row + 1):
                members = set()
                if aid:
                    members.add(_txt(ws.cell(row=r, column=aid).value))
                if mid:
                    members |= {m.strip() for m in _txt(ws.cell(row=r, column=mid).value).split(",") if m.strip()}
                if members & ids:
                    cell = ws.cell(row=r, column=dcol)
                    cell.value = PREVIOUSLY_REPORTED
                    fill, font = DECISION_STYLES["Previously Reported"]
                    cell.fill = PatternFill("solid", fgColor=fill)
                    cell.font = Font(bold=True, color=font, name="Arial", size=10)
                    changed += 1
        if changed:
            self._safe_save(wb, path)
        wb.close()
        return changed

    # -- published advisories (daily + master list) -------------------------
    def _published_row_dict(self, record: Dict, workbook_date: str) -> Dict[str, str]:
        links = split_links(record.get("link"))
        cvss = record.get("cvss_score")
        score = parse_score(cvss)
        cvss_text = ("%.1f" % score if score is not None else "") + (" (Base)" if "(Base)" in _txt(cvss) else "")
        teams = record.get("recipient_teams") or []
        if isinstance(teams, (list, tuple)):
            teams_str = "; ".join(str(t).strip() for t in teams if str(t).strip())
        else:
            teams_str = _txt(teams)
        return {
            "Scan Date": _txt(record.get("recorded_date") or record.get("workbook_date") or workbook_date),
            "Published Date & Time": _txt(record.get("published_at")),
            "Published By": _txt(record.get("published_by")),
            "Approved By": _txt(record.get("approved_by")),
            "Approved At": _txt(record.get("approved_at")),
            "Advisory ID": _txt(record.get("advisory_id")),
            "Category": _txt(record.get("route") or record.get("category")),
            "Advisory Type": _txt(record.get("advisory_type") or "Patching"),
            "Advisory Heading": _txt(record.get("advisory_heading") or record.get("title")),
            "Severity": (_txt(record.get("severity")) or "UNASSESSED").upper(),
            "CVSS": cvss_text.strip(),
            "CVE Details": ", ".join(sorted(cve_list(record.get("cve_details")), key=cve_sort_key)),
            "Matched Application / Component": self._matched_component(record),
            "Source Name": _txt(record.get("source_name")),
            "Advisory Date & Time": _txt(record.get("published_date")) or _format_ts(record.get("published_timestamp")),
            "Link of Advisory": "\n".join(links),
            "Security Impact / Summary": _txt(record.get("impact_summary")),
            "Recommendation": _txt(record.get("recommendation")),
            "Recipient Teams": teams_str,
            "Delivery Status": _txt(record.get("delivery_status") or "NEW"),
            "Word Report Path": _txt(record.get("detailed_report_path")),
            "PDF Report Path": _txt(record.get("pdf_report_path")),
            "Excel Report Tab": _txt(record.get("report_sheet")),
        }

    def _write_published_table(self, ws, records: Sequence[Dict], workbook_date: str, freeze: str = "C2") -> None:
        headers = [col[0] for col in PUBLISHED_COLUMNS]
        ws.append(headers)
        safe_cols = {
            "Advisory Heading", "Matched Application / Component", "Source Name",
            "Security Impact / Summary", "Recommendation", "Recipient Teams",
        }
        for rec in records:
            row_map = self._published_row_dict(rec, workbook_date)
            ws.append([
                _clip(_safe_excel_text(row_map[h])) if h in safe_cols else _clip(row_map[h])
                for h in headers
            ])

        widths = {name: (w, a) for name, w, a in PUBLISHED_COLUMNS}
        col = {name: i + 1 for i, name in enumerate(headers)}
        for idx, name in enumerate(headers, start=1):
            letter = get_column_letter(idx)
            width, align = widths.get(name, (20, "left"))
            ws.column_dimensions[letter].width = width
            head = ws.cell(row=1, column=idx)
            head.font = HEADER_FONT
            head.fill = HEADER_FILL
            head.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            head.border = BORDER
            for r in range(2, len(records) + 2):
                cell = ws.cell(row=r, column=idx)
                cell.font = BODY_FONT
                cell.alignment = Alignment(horizontal=align, vertical="top", wrap_text=True)
                cell.border = BORDER
        ws.row_dimensions[1].height = 30
        ws.freeze_panes = freeze

        for r, rec in enumerate(records, start=2):
            sev = ws.cell(row=r, column=col["Severity"])
            fill, font = SEVERITY_STYLES.get(_txt(sev.value).upper(), SEVERITY_STYLES["UNASSESSED"])
            sev.fill = PatternFill("solid", fgColor=fill)
            sev.font = Font(bold=True, color=font, name="Arial", size=10)

            link_cell = ws.cell(row=r, column=col["Link of Advisory"])
            links = split_links(link_cell.value)
            if links:
                link_cell.hyperlink = links[0]
                link_cell.font = Font(color="0000EE", underline="single", name="Arial", size=10)

            for path_col, raw_val in (
                ("Word Report Path", rec.get("detailed_report_path")),
                ("PDF Report Path", rec.get("pdf_report_path")),
            ):
                p_str = _txt(raw_val)
                if p_str and Path(p_str).exists():
                    c = ws.cell(row=r, column=col[path_col])
                    c.hyperlink = Path(p_str).resolve().as_uri()
                    c.font = Font(color="0000EE", underline="single", name="Arial", size=10)

        ws.auto_filter.ref = "A1:%s%d" % (get_column_letter(len(headers)), len(records) + 1)

    def read_published_sheet(self, path, sheet_name: str = PUBLISHED_SHEET) -> List[Dict]:
        path = Path(path)
        if not path.exists():
            return []
        wb = openpyxl.load_workbook(path, data_only=True)
        try:
            if sheet_name not in wb.sheetnames:
                return []
            ws = wb[sheet_name]
            rows = list(ws.iter_rows(values_only=True))
            if not rows:
                return []
            headers = [_txt(v) for v in rows[0]]
            out: List[Dict] = []
            for row in rows[1:]:
                if not any(v not in (None, "") for v in row):
                    continue
                cell = {h: (row[i] if i < len(row) else None) for i, h in enumerate(headers) if h}
                get = lambda name: _txt(cell.get(name))
                teams = [t.strip() for t in get("Recipient Teams").split(";") if t.strip()]
                cvss = get("CVSS")
                out.append({
                    "recorded_date": get("Scan Date"),
                    "workbook_date": get("Scan Date"),
                    "published_at": get("Published Date & Time"),
                    "published_by": get("Published By"),
                    "approved_by": get("Approved By"),
                    "approved_at": get("Approved At"),
                    "advisory_id": get("Advisory ID"),
                    "route": get("Category"),
                    "advisory_type": get("Advisory Type") or "Patching",
                    "advisory_heading": get("Advisory Heading"),
                    "title": get("Advisory Heading"),
                    "severity": get("Severity") or "UNASSESSED",
                    "cvss_score": (parse_score(cvss) if "(Base)" not in cvss else cvss) if cvss else "",
                    "cve_details": get("CVE Details"),
                    "matched_app": get("Matched Application / Component"),
                    "matched_app_name": get("Matched Application / Component"),
                    "source_name": get("Source Name"),
                    "published_date": get("Advisory Date & Time"),
                    "link": get("Link of Advisory"),
                    "impact_summary": get("Security Impact / Summary"),
                    "recommendation": get("Recommendation"),
                    "recipient_teams": teams,
                    "delivery_status": get("Delivery Status") or "NEW",
                    "detailed_report_path": get("Word Report Path"),
                    "pdf_report_path": get("PDF Report Path"),
                    "report_sheet": get("Excel Report Tab"),
                })
            return out
        finally:
            wb.close()

    def export_published_daily(self, records: Sequence[Dict], output_path, workbook_date: str) -> Path:
        output_path = Path(output_path)
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = PUBLISHED_SHEET
        self._write_published_table(ws, records, workbook_date=workbook_date, freeze="D2")
        return self._safe_save(wb, output_path)

    def append_to_published_master(self, records: Sequence[Dict], master_path, workbook_date: str,
                                   replace_recorded_date: bool = True) -> Path:
        master_path = Path(master_path)
        incoming = [copy.deepcopy(r) for r in records]
        for r in incoming:
            r["recorded_date"] = workbook_date
        existing = self.read_published_sheet(master_path)
        incoming_ids = {r.get("advisory_id") for r in incoming if r.get("advisory_id")}
        kept = []
        for e in existing:
            if replace_recorded_date and e.get("recorded_date") == workbook_date:
                continue
            if e.get("advisory_id") and e.get("advisory_id") in incoming_ids:
                continue
            kept.append(e)
        combined = kept + incoming
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = PUBLISHED_SHEET
        self._write_published_table(ws, combined, workbook_date=workbook_date, freeze="D2")
        return self._safe_save(wb, master_path)

    # ------------------------------------------------------------------
    # Embedded report tabs
    # ------------------------------------------------------------------
    def _template_workbook(self):
        if self._template_wb is None:
            if not self.formats_path or not self.formats_path.exists():
                raise FileNotFoundError("Advisory Formats workbook not found: %s" % self.formats_path)
            self._template_wb = openpyxl.load_workbook(self.formats_path)
        return self._template_wb

    @staticmethod
    def _copy_sheet(src, wb, title):
        dst = wb.create_sheet(title)
        for row in src.iter_rows():
            for cell in row:
                if cell.__class__.__name__ == "MergedCell":
                    continue
                new = dst.cell(row=cell.row, column=cell.column, value=cell.value)
                if cell.has_style:
                    new.font = copy.copy(cell.font)
                    new.fill = copy.copy(cell.fill)
                    new.border = copy.copy(cell.border)
                    new.alignment = copy.copy(cell.alignment)
                    new.number_format = cell.number_format
                    new.protection = copy.copy(cell.protection)
        for rng in src.merged_cells.ranges:
            dst.merge_cells(str(rng))
        for key, dim in src.column_dimensions.items():
            dst.column_dimensions[key].width = dim.width
            dst.column_dimensions[key].hidden = dim.hidden
        for key, dim in src.row_dimensions.items():
            if dim.height:
                dst.row_dimensions[key].height = dim.height
        dst.sheet_view.showGridLines = src.sheet_view.showGridLines
        dst.sheet_properties.tabColor = copy.copy(src.sheet_properties.tabColor)
        return dst

    @staticmethod
    def _set(ws, coord: str, value) -> None:
        cell = ws[coord]
        if cell.__class__.__name__ == "MergedCell":
            for rng in ws.merged_cells.ranges:
                if coord in rng:
                    cell = ws.cell(row=rng.min_row, column=rng.min_col)
                    break
        cell.value = _clip(_txt(value))
        cell.alignment = Alignment(wrap_text=True, vertical="top", horizontal=cell.alignment.horizontal)

    def _report_facts(self, record: Dict) -> Dict:
        intel = record.get("advisory_intel") or {}
        text = "%s\n%s" % (record.get("report_summary") or "", record.get("source_content") or "")
        classification = intel.get("vulnerability_class") or _classify_vulnerability(
            text[:4000], headline="%s %s" % (record.get("advisory_heading", ""), record.get("impact_summary", "")))
        metric = self._primary_metric(record) or {}
        score = parse_score(record.get("cvss_score"))
        severity = (_txt(record.get("severity")) or "UNASSESSED").upper()
        sev_text = "%s (CVSS %s)" % (severity, ("%.1f" % score) if score is not None else "N/A")
        details = []
        impact_txt = _txt(record.get("impact_summary")).strip()
        if impact_txt:
            details.append("Impact: %s" % impact_txt)
        scenario_txt = _txt(record.get("attack_scenarios")).strip()
        if not scenario_txt and (metric.get("vector") or record.get("attack_vector")):
            scenario_txt = "Exploitable via CVSS vector %s" % (metric.get("vector") or record.get("attack_vector"))
        if scenario_txt:
            details.append("Attack Scenarios: %s" % scenario_txt)
        if record.get("affected_versions"):
            details.extend("Affected Version: %s" % s for s in re.split(r"\s*;\s*|\n", _txt(record["affected_versions"])) if s.strip())
        for cve in cve_list(record.get("cve_details")):
            m = (record.get("cve_metrics") or {}).get(cve) or {}
            details.append("%s — CVSS %s %s%s" % (cve, m.get("score", "N/A"), m.get("vector", ""), " · CISA KEV (known exploited)" if m.get("kev") else ""))
        details.extend(unique_sentences(split_sentences(_txt(record.get("report_summary"))))[:6])
        details = unique_sentences(details)
        toolkit = ["Inventory exposure check: %s" % (self._matched_component(record) or "affected component")]
        if any(m.get("tenable_plugin") for m in (record.get("cve_metrics") or {}).values()):
            toolkit.append("Tenable plugin(s): " + ", ".join(m["tenable_plugin"] for m in record["cve_metrics"].values() if m.get("tenable_plugin")))
        elif cve_list(record.get("cve_details")):
            toolkit.append("Vulnerability scanner: search plugins/checks for %s" % ", ".join(cve_list(record.get("cve_details"))[:5]))
        if record.get("iocs"):
            toolkit.append("SIEM / EDR: sweep listed IOCs across the last 30 days of logs")
        toolkit.append("Firewall / WAF: confirm management interfaces are not internet-exposed")
        if metric.get("kev"):
            toolkit.append("CISA KEV listed — treat remediation as priority")
        raw_products = [p for p in re.split(r"\s*;\s*|\n", _txt(record.get("affected_products"))) if p.strip()] or [self._matched_component(record)]
        ver_note = _txt(record.get("affected_versions")).strip() or "Not specified in source"
        products = ["%s (Affected Versions: %s)" % (p, ver_note) for p in raw_products if p]
        raw_reco_lines = [s for ln in re.split(r"\n+", _txt(record.get("recommendation")) or RECOMMENDATION_FALLBACK) for s in split_sentences(ln)]
        reco = unique_sentences([re.sub(r"^\s*(?:\d+[.)]\s*|[-*\u2022]\s*)", "", s).strip() for s in raw_reco_lines if s.strip()])
        iocs = record.get("iocs") or []
        if isinstance(iocs, str):
            iocs = [i for i in iocs.splitlines() if i.strip()]
        return {
            "heading": _txt(record.get("advisory_heading")),
            "summary": _txt(record.get("impact_summary")),
            "report_summary": _txt(record.get("report_summary")) or _txt(record.get("impact_summary")),
            "classification": classification,
            "attack_vector": "%s%s" % (
                _known_metric_text(metric.get("av_type") or record.get("av_type")),
                (" — " + _known_metric_text(metric.get("vector"))) if _known_metric_text(metric.get("vector")) else "",
            ),
            "severity": sev_text,
            "details": details,
            "toolkit": toolkit,
            "products": products,
            "iocs": [defang(i) for i in iocs],
            "recommendation": reco,
            "links": split_links(record.get("link")),
        }

    @staticmethod
    def _col_a_label_rows(ws, start_row: int = 1) -> Dict[str, List[int]]:
        """Map normalized column-A labels to row numbers (supports duplicate labels like 'Summary')."""
        mapping: Dict[str, List[int]] = {}
        for r in range(start_row, ws.max_row + 1):
            label = re.sub(r"[^a-z0-9]+", " ", _txt(ws.cell(row=r, column=1).value).casefold()).strip()
            if label:
                mapping.setdefault(label, []).append(r)
        return mapping

    def _set_by_label_or_coord(self, ws, labels_map: Dict[str, List[int]], label_keys: Sequence[str],
                               fallback_coord: str, value, occurrence: int = 0) -> bool:
        for key in label_keys:
            rows = labels_map.get(key)
            if rows and occurrence < len(rows):
                self._set(ws, "B%d" % rows[occurrence], value)
                return True
        if fallback_coord:
            self._set(ws, fallback_coord, value)
            return True
        return False

    def _append_footer_blocks(self, ws, f: Dict, record: Dict, include_iocs_block: bool = True) -> None:
        """Append defanged IOCs (when not inline) and Distribution block below the report tab."""
        row = ws.max_row + 2
        if include_iocs_block and f.get("iocs"):
            ws.cell(row=row, column=1, value="IOCs (Defanged)").font = Font(bold=True, name="Arial", color="1B365D")
            ws.cell(row=row, column=1).fill = PatternFill("solid", fgColor="EAF0F8")
            self._set(ws, "B%d" % row, _bullets(f["iocs"], 30))
            row += 1
        teams = record.get("recipient_teams") or []
        reasons = record.get("recipient_team_reasons") or {}
        emails = record.get("email_content") or {}
        if teams or record.get("route"):
            ws.cell(row=row, column=1, value="Distribution").font = Font(bold=True, color="FFFFFF", name="Arial")
            ws.cell(row=row, column=1).fill = PatternFill("solid", fgColor="1B365D")
            ws.cell(row=row, column=2, value="Routing & Team Notification Summary").font = Font(bold=True, color="FFFFFF", name="Arial")
            ws.cell(row=row, column=2).fill = PatternFill("solid", fgColor="1B365D")
            row += 1
            ws.cell(row=row, column=1, value="Route").font = Font(bold=True, name="Arial", color="1B365D")
            self._set(ws, "B%d" % row, _txt(record.get("route_label") or record.get("route") or ""))
            row += 1
            ws.cell(row=row, column=1, value="Recipient Teams").font = Font(bold=True, name="Arial", color="1B365D")
            self._set(ws, "B%d" % row, "; ".join(str(t) for t in teams) if isinstance(teams, (list, tuple)) else _txt(teams))
            row += 1
            if reasons:
                ws.cell(row=row, column=1, value="Routing Reasons").font = Font(bold=True, name="Arial", color="1B365D")
                reason_lines = ["%s: %s" % (t, "; ".join(r) if isinstance(r, list) else r) for t, r in reasons.items()]
                self._set(ws, "B%d" % row, "\n".join(reason_lines))
                row += 1
            if isinstance(emails, dict) and emails:
                first_email = next(iter(emails.values()), {})
                if isinstance(first_email, dict) and first_email.get("subject"):
                    ws.cell(row=row, column=1, value="Email Subject").font = Font(bold=True, name="Arial", color="1B365D")
                    self._set(ws, "B%d" % row, first_email["subject"])

    def _fill_actionable(self, ws, f: Dict, record: Optional[Dict] = None) -> None:
        self._set(ws, "A2", f["heading"])
        labels = self._col_a_label_rows(ws, start_row=3)
        self._set_by_label_or_coord(ws, labels, ("summary",), "B3", f["summary"], occurrence=0)
        self._set_by_label_or_coord(ws, labels, ("classification",), "B4", f["classification"])
        self._set_by_label_or_coord(ws, labels, ("attack vector",), "B6", f["attack_vector"])
        self._set_by_label_or_coord(ws, labels, ("severity",), "B8", f["severity"])
        self._set_by_label_or_coord(ws, labels, ("details", "technical analysis"), "B10", _bullets(f["details"], 12))
        self._set_by_label_or_coord(ws, labels, ("narrative", "summary"), "B12", f["report_summary"], occurrence=1 if len(labels.get("summary", [])) > 1 else 0)
        self._set_by_label_or_coord(ws, labels, ("toolkit", "detection"), "B14", _bullets(f["toolkit"], 8))
        self._set_by_label_or_coord(ws, labels, ("affected products", "exposure"), "B16", _bullets(f["products"]))
        self._set_by_label_or_coord(ws, labels, ("iocs", "indicators"), "B19", _bullets(f["iocs"], 20) or "No IOCs published by the source(s).")
        self._set_by_label_or_coord(ws, labels, ("recommendation",), "B20", _numbered(f["recommendation"], 8))
        self._set_by_label_or_coord(ws, labels, ("links", "references"), "B21", "\n".join(f["links"]))
        if record is not None:
            self._append_footer_blocks(ws, f, record, include_iocs_block=True)

    def _fill_information(self, ws, f: Dict, record: Optional[Dict] = None) -> None:
        self._set(ws, "A2", f["heading"])
        labels = self._col_a_label_rows(ws, start_row=3)
        self._set_by_label_or_coord(ws, labels, ("summary",), "B3", f["summary"])
        self._set_by_label_or_coord(ws, labels, ("classification",), "B4", f["classification"])
        self._set_by_label_or_coord(ws, labels, ("toolkit",), "B6", _bullets(f["toolkit"], 8))
        self._set_by_label_or_coord(ws, labels, ("severity",), "B7", f["severity"])
        self._set_by_label_or_coord(ws, labels, ("affected products details", "affected products", "details"), "B8", _bullets(f["products"] + f["details"], 12))
        self._set_by_label_or_coord(ws, labels, ("recommendation",), "B9", _numbered(f["recommendation"], 8))
        self._set_by_label_or_coord(ws, labels, ("links", "references"), "B10", "\n".join(f["links"]))
        if record is not None:
            self._append_footer_blocks(ws, f, record, include_iocs_block=True)

    def _fill_patching(self, ws, f: Dict, record: Dict) -> None:
        self._set(ws, "A2", f["heading"])
        labels = self._col_a_label_rows(ws, start_row=3)
        self._set_by_label_or_coord(ws, labels, ("summary",), "B3", f["summary"])
        self._set_by_label_or_coord(ws, labels, ("classification",), "B4", f["classification"])
        self._set_by_label_or_coord(ws, labels, ("severity",), "B6", f["severity"].strip())
        self._set_by_label_or_coord(ws, labels, ("affected products",), "B7", _bullets(f["products"]))
        self._set_by_label_or_coord(ws, labels, ("details",), "B8", _bullets(f["details"], 12))
        cves = sorted(cve_list(record.get("cve_details")), key=cve_sort_key)
        start, template_rows = 10, 3
        rec_row, ref_row = None, None
        for r in range(start, ws.max_row + 1):
            label = _txt(ws.cell(row=r, column=1).value).lower()
            if rec_row is None and "recommend" in label:
                rec_row = r
            elif rec_row is not None and ref_row is None and ("reference" in label or "link" in label):
                ref_row = r
        table_end_template = (rec_row - 1) if rec_row else start + template_rows - 1
        template_rows = table_end_template - start + 1
        target_rows = max(len(cves), 1)
        delta = target_rows - template_rows
        if delta > 0:
            affected = [rng for rng in list(ws.merged_cells.ranges) if rng.max_row >= start - 1]
            saved = [(rng.min_row, rng.min_col, rng.max_row, rng.max_col) for rng in affected]
            for rng in affected:
                ws.unmerge_cells(str(rng))
            ws.insert_rows(table_end_template + 1, delta)
            for r in range(table_end_template + 1, table_end_template + 1 + delta):
                for c in range(1, 7):
                    src = ws.cell(row=table_end_template, column=c)
                    dst = ws.cell(row=r, column=c)
                    if src.has_style:
                        dst.font = copy.copy(src.font)
                        dst.border = copy.copy(src.border)
                        dst.alignment = copy.copy(src.alignment)
                        dst.fill = copy.copy(src.fill)
            for (r1, c1, r2, c2) in saved:
                if r1 <= start - 1 and r2 >= table_end_template:
                    r2 += delta
                elif r1 > table_end_template:
                    r1 += delta
                    r2 += delta
                ws.merge_cells(start_row=r1, start_column=c1, end_row=r2, end_column=c2)
            rec_row = (rec_row or table_end_template + 1) + delta
            ref_row = (ref_row or rec_row + 1) + (delta if ref_row else 0)
        elif delta < 0:
            remove_count = -delta
            del_start = start + target_rows
            affected = [rng for rng in list(ws.merged_cells.ranges) if rng.max_row >= start - 1]
            saved = [(rng.min_row, rng.min_col, rng.max_row, rng.max_col) for rng in affected]
            for rng in affected:
                ws.unmerge_cells(str(rng))
            ws.delete_rows(del_start, remove_count)
            for (r1, c1, r2, c2) in saved:
                if r1 <= start - 1 and r2 >= table_end_template:
                    r2 -= remove_count
                elif r1 > table_end_template:
                    r1 -= remove_count
                    r2 -= remove_count
                if r2 >= r1:
                    ws.merge_cells(start_row=r1, start_column=c1, end_row=r2, end_column=c2)
            rec_row = (rec_row or table_end_template + 1) - remove_count
            ref_row = (ref_row or rec_row + 1) - (remove_count if ref_row else 0)
        table_end = table_end_template + delta
        rec_row = rec_row or table_end + 1
        ref_row = ref_row or rec_row + 1
        metrics = record.get("cve_metrics") or {}
        for i in range(start, table_end + 1):
            for c in range(2, 6):
                cell = ws.cell(row=i, column=c)
                if cell.__class__.__name__ != "MergedCell":
                    cell.value = None
        for i, cve in enumerate(cves):
            m = metrics.get(cve) or {}
            r = start + i
            score = parse_score(m.get("score"))
            ws.cell(row=r, column=2, value=cve)
            ws.cell(row=r, column=3, value="%.1f" % score if score is not None else "")
            ws.cell(row=r, column=4, value=_known_metric_text(m.get("av_type") or record.get("av_type")))
            ws.cell(row=r, column=5, value="%.1f" % score if score is not None else "")
        self._set(ws, "B%d" % rec_row, _numbered(f["recommendation"], 8))
        self._set(ws, "B%d" % ref_row, "\n".join(f["links"]))
        self._append_footer_blocks(ws, f, record, include_iocs_block=True)

    @staticmethod
    def _resolve_template_sheet(template, desired: str) -> Optional[str]:
        if desired in template.sheetnames:
            return desired
        compact = desired.replace(" ", "")
        for name in template.sheetnames:
            if name.replace(" ", "").casefold() == compact.casefold():
                return name
        return None

    def embed_report_tabs(self, wb, records: Sequence[Dict], report_generator=None, report_output_dir=None,
                          pdf_exporter=None, pdf_output_dir=None, require_approval: bool = False) -> int:
        count = 0
        try:
            template = self._template_workbook()
        except FileNotFoundError as exc:
            logger.warning("%s — report tabs skipped", exc)
            return 0
        eligible: List[Dict] = []
        for record in records:
            if normalize_decision(record.get("review_decision")) != "Selected":
                record["report_sheet"] = ""
                continue
            if require_approval and not is_approval_valid(record):
                record["report_sheet"] = ""
                continue
            if (_txt(record.get("severity")) or "").upper() == "LOW":
                record["report_sheet"] = ""
                continue
            adv_type = str(record.get("advisory_type") or "Patching").title()
            desired = self.report_tab_templates.get(adv_type) or TEMPLATE_SHEETS.get(adv_type, "Patching4")
            src_name = self._resolve_template_sheet(template, desired)
            if not src_name:
                logger.warning("Template sheet %s missing", desired)
                continue
            title = unique_report_title(record.get("advisory_heading") or record.get("title") or "Advisory", wb.sheetnames)
            ws = self._copy_sheet(template[src_name], wb, title)
            facts = self._report_facts(record)
            if adv_type == "Actionable":
                self._fill_actionable(ws, facts, record)
            elif adv_type == "Information":
                self._fill_information(ws, facts, record)
            else:
                self._fill_patching(ws, facts, record)
            record["report_sheet"] = title
            count += 1
            eligible.append(record)

        if eligible and (
            (report_generator is not None and report_output_dir is not None)
            or (pdf_exporter is not None and pdf_output_dir is not None)
        ):
            def _build_docs(rec: Dict) -> None:
                if report_generator is not None and report_output_dir is not None:
                    try:
                        path = report_generator.generate(rec, report_output_dir)
                        rec["detailed_report_path"] = str(path)
                    except Exception as exc:
                        logger.error("Detailed report failed for %s: %s", rec.get("advisory_id"), exc)
                if pdf_exporter is not None and pdf_output_dir is not None:
                    try:
                        pdf_path = pdf_exporter.generate(rec, pdf_output_dir)
                        rec["pdf_report_path"] = str(pdf_path)
                    except Exception as exc:
                        logger.error("PDF export failed for %s: %s", rec.get("advisory_id"), exc)

            if len(eligible) == 1:
                _build_docs(eligible[0])
            else:
                with ThreadPoolExecutor(max_workers=min(4, len(eligible))) as pool:
                    list(pool.map(_build_docs, eligible))
        return count
