"""OSINT enrichment: full article fetch, NVD CVE lookup, CISA KEV, vulnerability classing."""
from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import re
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter

from .net import concurrent_fetch_urls
from .rust_bridge import get_cti_core
from .text_utils import cve_list, extract_cves, extract_iocs, max_severity, severity_from_score, split_links

logger = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_BULK_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_TTL_SECONDS = 86400
EPSS_TTL_SECONDS = 86400
NVD_HIT_TTL_SECONDS = 7 * 86400
NVD_STABLE_TTL_SECONDS = 30 * 86400
NVD_MISS_TTL_SECONDS = 86400
ARTICLE_TEXT_CAP = 12000

OFFICIAL_VENDOR_DOMAINS = (
    "sec.cloudapps.cisco.com",
    "tools.cisco.com",
    "msrc.microsoft.com",
    "access.redhat.com",
    "bugzilla.redhat.com",
    "support.f5.com",
    "my.f5.com",
    "security.paloaltonetworks.com",
    "supportportal.juniper.net",
    "kb.juniper.net",
    "fortiguard.com",
    "fortiguard.fortinet.com",
    "support.broadcom.com",
    "vmware.com",
    "oracle.com",
    "ubuntu.com",
    "debian.org",
    "support.apple.com",
    "chromereleases.googleblog.com",
    "cisa.gov",
    "nvd.nist.gov",
    "github.com/advisories",
)

_CWE_TITLES = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-77": "Command Injection",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting",
    "CWE-89": "SQL Injection",
    "CWE-94": "Code Injection",
    "CWE-119": "Improper Restriction of Operations within Memory Buffer",
    "CWE-120": "Classic Buffer Overflow",
    "CWE-121": "Stack-based Buffer Overflow",
    "CWE-122": "Heap-based Buffer Overflow",
    "CWE-125": "Out-of-bounds Read",
    "CWE-134": "Format String",
    "CWE-190": "Integer Overflow",
    "CWE-200": "Exposure of Sensitive Information",
    "CWE-269": "Improper Privilege Management",
    "CWE-284": "Improper Access Control",
    "CWE-287": "Improper Authentication",
    "CWE-288": "Authentication Bypass Using an Alternate Path",
    "CWE-290": "Authentication Bypass by Spoofing",
    "CWE-295": "Improper Certificate Validation",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-312": "Cleartext Storage of Sensitive Information",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-352": "Cross-Site Request Forgery",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-416": "Use After Free",
    "CWE-434": "Unrestricted File Upload",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-522": "Insufficiently Protected Credentials",
    "CWE-611": "XML External Entity",
    "CWE-787": "Out-of-bounds Write",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-918": "Server-Side Request Forgery",
    "CWE-1321": "Prototype Pollution",
}

VULNERABILITY_CLASSES = [
    ("Telecom Signaling / Interconnect Interception",
     r"\b(?:ss7|diameter|gtp(?:-c|-u)?|sigtran|sip trunk|interconnect|smpp|sms (?:interception|spoofing)|"
     r"signal(?:l)?ing (?:firewall|attack)|imsi|location tracking|sim swap)\b", ()),
    ("Credential & Secret Exposure",
     r"\b(?:hard-?coded (?:credential|password|key)s?|credential (?:leak|exposure|theft)|secret(?:s)? exposed|"
     r"api key(?:s)? (?:leak|exposed)|cleartext password|password disclosure|token leak)\b",
     ("CWE-798", "CWE-522", "CWE-312", "CWE-319")),
    ("Remote Code Execution (RCE)",
     r"\b(?:remote code execution|rce|arbitrary code execution|execute arbitrary (?:code|commands)|"
     r"command injection|deserialization)\b", ("CWE-94", "CWE-77", "CWE-78", "CWE-502", "CWE-434")),
    ("Authentication & Access Control Bypass",
     r"\b(?:authentication bypass|auth bypass|bypass authentication|access control bypass|"
     r"unauthenticated access|privilege escalation|missing authori[sz]ation|improper access control)\b",
     ("CWE-287", "CWE-288", "CWE-290", "CWE-306", "CWE-284", "CWE-862", "CWE-863", "CWE-269")),
    ("Memory Corruption & Denial of Service",
     r"\b(?:buffer overflow|heap overflow|stack overflow|use[- ]after[- ]free|out[- ]of[- ]bounds (?:write|read)|"
     r"memory corruption|double free)\b", ("CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-787", "CWE-416", "CWE-125")),
    ("Path Traversal & Arbitrary File Access",
     r"\b(?:path traversal|directory traversal|arbitrary file (?:read|write|access|download|upload)|local file inclusion)\b",
     ("CWE-22",)),
    ("Denial of Service (DoS)",
     r"\b(?:denial[- ]of[- ]service|dos condition|crash|resource exhaustion|reload|ddos)\b", ("CWE-400", "CWE-476")),
    ("Injection Vulnerability",
     r"\b(?:sql injection|sqli|cross-site scripting|xss|xxe|ldap injection|template injection|ssrf|crlf injection)\b",
     ("CWE-89", "CWE-79", "CWE-611", "CWE-918")),
]
DEFAULT_CLASS = "Vulnerability Exploitation"

_STRIP_TAGS = ("script", "style", "nav", "footer", "header", "aside", "noscript", "form", "svg", "iframe", "button")


def _classify_vulnerability(text: str, cwes: Optional[List[str]] = None, headline: str = "") -> str:
    """CWE evidence first, then the headline (most specific), then the body text."""
    text = text or ""
    cwes = set(cwes or [])
    for name, pattern, cwe_ids in VULNERABILITY_CLASSES:
        if cwes & set(cwe_ids):
            return name
    for name, pattern, _ in VULNERABILITY_CLASSES:
        if headline and re.search(pattern, headline, re.IGNORECASE):
            return name
    for name, pattern, _ in VULNERABILITY_CLASSES:
        if re.search(pattern, text, re.IGNORECASE):
            return name
    return DEFAULT_CLASS


class AdvisoryIntelFetcher:
    def __init__(self, cache_dir="data/intel_cache", nvd_api_key: str = "", session: Optional[requests.Session] = None,
                 verify_ssl: bool = True, offline: bool = False):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.nvd_api_key = nvd_api_key or ""
        self._custom_session = session is not None
        if session is not None:
            self.session = session
        else:
            self.session = requests.Session()
            adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
            self.session.mount("https://", adapter)
            self.session.mount("http://", adapter)
        self.verify_ssl = verify_ssl
        self.offline = offline
        self._lock = threading.RLock()
        self._nvd_cache_path = self.cache_dir / "nvd_cves.json"
        self._kev_cache_path = self.cache_dir / "cisa_kev.json"
        self._epss_cache_path = self.cache_dir / "epss.json"
        self._epss_bulk_cache_path = self.cache_dir / "epss_bulk.json"
        self._nvd_cache: Dict[str, Dict] = self._read_json(self._nvd_cache_path, {})
        self._epss_cache: Dict[str, Dict] = self._read_json(self._epss_cache_path, {})
        self._epss_bulk_index: Optional[Dict[str, Dict]] = None
        self._kev_index: Optional[Dict[str, Dict]] = None
        self._url_cache: Dict[str, Dict] = {}

    # -- disk helpers ------------------------------------------------------
    @staticmethod
    def _read_json(path: Path, default):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, json.JSONDecodeError):
            return default

    @staticmethod
    def _write_json(path: Path, data) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(data, handle)
            tmp.replace(path)
        except OSError as exc:
            logger.debug("Could not persist %s: %s", path, exc)

    # -- articles ----------------------------------------------------------
    @staticmethod
    def _extract_main_text(html_text: str) -> str:
        try:
            import lxml.html

            doc = lxml.html.fromstring(html_text)
            for el in list(doc.iter(*_STRIP_TAGS)):
                if el.getparent() is not None:
                    el.drop_tree()
            for xpath in ("//article", "//main", "//div[contains(@class,'content')]", "//body"):
                nodes = doc.xpath(xpath)
                if nodes:
                    text = "\n".join(n.text_content() for n in nodes)
                    text = re.sub(r"[ \t]+", " ", text)
                    text = re.sub(r"\n\s*\n+", "\n", text).strip()
                    if len(text) > 200 or xpath == "//body":
                        return text
            return re.sub(r"\s+", " ", doc.text_content()).strip()
        except Exception:
            cleaned = re.sub(r"<(%s)\b.*?</\1>" % "|".join(_STRIP_TAGS), " ", html_text or "", flags=re.I | re.S)
            cleaned = re.sub(r"<[^>]+>", " ", cleaned)
            return re.sub(r"\s+", " ", cleaned).strip()

    @staticmethod
    def _is_official_vendor_url(url: str) -> bool:
        low = (url or "").lower()
        return any(dom in low for dom in OFFICIAL_VENDOR_DOMAINS) or bool(
            re.search(r"(?:cisco-sa-|rhsa-\d{4}|vmsa-\d{4}|pan-sa-|fg-ir-|icsa-|ghsa-)", low)
        )

    @staticmethod
    def _extract_page_metadata(html_text: str, base_url: str = "") -> Dict:
        from urllib.parse import urljoin, urlsplit

        meta: Dict = {"title": "", "site_name": "", "publish_date": "", "outbound_links": []}
        if not html_text:
            return meta
        try:
            import lxml.html

            doc = lxml.html.fromstring(html_text)
            title_nodes = doc.xpath("//meta[@property='og:title']/@content | //title/text()")
            if title_nodes:
                meta["title"] = re.sub(r"\s+", " ", str(title_nodes[0])).strip()[:300]
            site_nodes = doc.xpath("//meta[@property='og:site_name']/@content")
            if site_nodes:
                meta["site_name"] = re.sub(r"\s+", " ", str(site_nodes[0])).strip()[:120]
            elif base_url:
                meta["site_name"] = (urlsplit(base_url).hostname or "").replace("www.", "")
            date_nodes = doc.xpath(
                "//meta[@property='article:published_time']/@content | "
                "//meta[@name='pubdate']/@content | //meta[@name='date']/@content | //time/@datetime"
            )
            if date_nodes:
                meta["publish_date"] = str(date_nodes[0]).strip()[:64]
            links: List[str] = []
            for href in doc.xpath("//a[@href]/@href"):
                abs_url = urljoin(base_url, str(href).strip()) if base_url else str(href).strip()
                if abs_url.lower().startswith(("http://", "https://")) and abs_url not in links:
                    links.append(abs_url)
                if len(links) >= 40:
                    break
            meta["outbound_links"] = links
        except Exception:
            m = re.search(r"<title[^>]*>(.*?)</title>", html_text, re.I | re.S)
            if m:
                meta["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:300]
            if base_url:
                meta["site_name"] = (urlsplit(base_url).hostname or "").replace("www.", "")
        return meta

    def _parse_fetched_html(self, url: str, html_body: str) -> Dict:
        text = self._extract_main_text(html_body)[:ARTICLE_TEXT_CAP]
        meta = self._extract_page_metadata(html_body, base_url=url)
        return {
            "url": url,
            "ok": bool(text),
            "text": text,
            "cves": extract_cves(text),
            "iocs": extract_iocs(text, 10),
            "error": "",
            "title": meta["title"],
            "site_name": meta["site_name"],
            "publish_date": meta["publish_date"],
            "outbound_links": meta["outbound_links"],
        }

    def prefetch_urls(self, urls: List[str], timeout: int = 7) -> None:
        if self.offline or self._custom_session or not urls:
            return
        with self._lock:
            uncached = [u for u in dict.fromkeys(urls) if u and u not in self._url_cache]
        if not uncached:
            return
        rows = concurrent_fetch_urls(uncached, session=None, timeout=float(timeout), verify_ssl=self.verify_ssl)
        with self._lock:
            for row in rows:
                u = row.get("url") or ""
                if not u:
                    continue
                if row.get("ok"):
                    self._url_cache[u] = self._parse_fetched_html(row.get("final_url") or u, row.get("body") or "")
                    self._url_cache[u]["url"] = u
                else:
                    self._url_cache[u] = {
                        "url": u, "ok": False, "text": "", "cves": [], "iocs": [],
                        "error": str(row.get("error") or "")[:200],
                        "title": "", "site_name": "", "publish_date": "", "outbound_links": [],
                    }

    def fetch_url_article(self, url: str, timeout: int = 8) -> Dict:
        if url in self._url_cache:
            return self._url_cache[url]
        result = {
            "url": url, "ok": False, "text": "", "cves": [], "iocs": [], "error": "",
            "title": "", "site_name": "", "publish_date": "", "outbound_links": [],
        }
        if self.offline or not url:
            result["error"] = "offline"
            return result
        try:
            response = self.session.get(url, timeout=timeout, verify=self.verify_ssl,
                                        headers={"User-Agent": "Mozilla/5.0 (CTI Advisory Surveillance)"})
            response.raise_for_status()
            html_body = response.text or ""
            result.update(self._parse_fetched_html(url, html_body))
        except Exception as exc:
            result["error"] = str(exc)[:200]
        self._url_cache[url] = result
        return result

    # -- NVD -------------------------------------------------------------
    @staticmethod
    def _parse_nvd_vuln(vuln: Dict) -> Dict:
        cve = vuln.get("cve") or {}
        description = ""
        for d in cve.get("descriptions") or []:
            if d.get("lang") == "en":
                description = d.get("value", "")
                break
        metrics = cve.get("metrics") or {}
        score = None
        vector = ""
        severity = ""
        version = ""
        for key, label in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
            entries = metrics.get(key) or []
            if entries:
                primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
                data = primary.get("cvssData") or {}
                score = data.get("baseScore")
                vector = data.get("vectorString", "")
                severity = (data.get("baseSeverity") or primary.get("baseSeverity") or "").upper()
                version = label
                break
        cwes: List[str] = []
        for weakness in cve.get("weaknesses") or []:
            for d in weakness.get("description") or []:
                value = d.get("value", "")
                if value.startswith("CWE-") and value not in cwes:
                    cwes.append(value)
        refs = [r.get("url") for r in (cve.get("references") or []) if r.get("url")][:6]
        cpes: List[str] = []
        affected_ranges: List[str] = []
        for conf in cve.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    if match.get("vulnerable") and match.get("criteria"):
                        crit = str(match["criteria"])
                        if len(cpes) < 8:
                            cpes.append(crit)
                        parts = crit.split(":")
                        vendor = parts[3].replace("_", " ") if len(parts) > 3 and parts[3] != "*" else ""
                        product = parts[4].replace("_", " ") if len(parts) > 4 and parts[4] != "*" else ""
                        ver = parts[5] if len(parts) > 5 and parts[5] not in ("*", "-", "") else ""
                        bounds = []
                        if match.get("versionStartIncluding"):
                            bounds.append(">= %s" % match["versionStartIncluding"])
                        if match.get("versionStartExcluding"):
                            bounds.append("> %s" % match["versionStartExcluding"])
                        if match.get("versionEndIncluding"):
                            bounds.append("<= %s" % match["versionEndIncluding"])
                        if match.get("versionEndExcluding"):
                            bounds.append("< %s" % match["versionEndExcluding"])
                        label = (" ".join(p for p in (vendor, product) if p)).strip()
                        if bounds:
                            rng = "%s (%s)" % (label or "affected", ", ".join(bounds))
                            if rng not in affected_ranges and len(affected_ranges) < 8:
                                affected_ranges.append(rng)
                        elif ver:
                            rng = "%s %s" % (label or "affected", ver)
                            if rng not in affected_ranges and len(affected_ranges) < 8:
                                affected_ranges.append(rng)
        return {
            "cve_id": cve.get("id", ""),
            "description": description,
            "cvss_score": score,
            "cvss_vector": vector,
            "cvss_version": version,
            "severity": severity or severity_from_score(score),
            "cwes": [{"id": c, "title": _CWE_TITLES.get(c, "")} for c in cwes],
            "references": refs,
            "cpes": cpes,
            "affected_versions": "; ".join(affected_ranges),
            "published": cve.get("published", ""),
            "vuln_status": cve.get("vulnStatus", ""),
        }

    @staticmethod
    def _nvd_entry_fresh(entry, now: Optional[float] = None) -> Tuple[bool, Optional[Dict]]:
        """Check whether an NVD cache entry is still within TTL (30d analyzed / 7d hit / 24h miss)."""
        if not isinstance(entry, dict):
            return False, None
        # Legacy flat format (no 'fetched_at' wrapper)
        if "fetched_at" not in entry and "data" not in entry:
            return True, (entry or None)
        ts = float(entry.get("fetched_at") or 0)
        data = entry.get("data")
        if data:
            status = str(data.get("vuln_status") or "").strip().lower()
            ttl = NVD_STABLE_TTL_SECONDS if status in ("analyzed", "modified") else NVD_HIT_TTL_SECONDS
        else:
            ttl = NVD_MISS_TTL_SECONDS
        cur = now if now is not None else time.time()
        if (cur - ts) < ttl:
            return True, (data or None)
        return False, None

    def fetch_nvd_cve(self, cve_id: str) -> Optional[Dict]:
        cve_id = (cve_id or "").upper()
        now = time.time()
        with self._lock:
            if cve_id in self._nvd_cache:
                fresh, cached = self._nvd_entry_fresh(self._nvd_cache[cve_id], now=now)
                if fresh:
                    return cached
        if self.offline:
            return None
        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
        try:
            response = self.session.get(NVD_URL, params={"cveId": cve_id}, headers=headers, timeout=10, verify=self.verify_ssl)
            response.raise_for_status()
            vulns = (response.json() or {}).get("vulnerabilities") or []
        except Exception as exc:
            logger.debug("NVD lookup failed for %s: %s", cve_id, exc)
            return None
        parsed = self._parse_nvd_vuln(vulns[0]) if vulns else {}
        with self._lock:
            self._nvd_cache[cve_id] = {"data": parsed, "fetched_at": now}
            self._write_json(self._nvd_cache_path, self._nvd_cache)
        return parsed or None

    def fetch_nvd_cves_batch(self, cve_ids: List[str]) -> Dict[str, Dict]:
        """Batch-fetch uncached NVD CVEs using Rust paced HTTP client when enabled."""
        clean = [str(c or "").upper() for c in dict.fromkeys(cve_ids) if c]
        out: Dict[str, Dict] = {}
        todo: List[str] = []
        now = time.time()
        with self._lock:
            for cve in clean:
                if cve in self._nvd_cache:
                    fresh, cached = self._nvd_entry_fresh(self._nvd_cache[cve], now=now)
                    if fresh:
                        if cached:
                            out[cve] = cached
                        continue
                todo.append(cve)
        if self.offline or not todo:
            return out
        core = get_cti_core()
        if core is not None and not self._custom_session and self.verify_ssl and hasattr(core, "fetch_nvd_batch"):
            rows = core.fetch_nvd_batch(todo, NVD_URL, self.nvd_api_key, 10.0, None)
            with self._lock:
                for row in rows:
                    cve_id = str(row.get("cve_id") or "").upper()
                    if not cve_id or not row.get("ok"):
                        continue
                    try:
                        payload = json.loads(row.get("json_text") or "{}")
                        vulns = payload.get("vulnerabilities") or []
                        parsed = self._parse_nvd_vuln(vulns[0]) if vulns else {}
                        self._nvd_cache[cve_id] = {"data": parsed, "fetched_at": now}
                        if parsed:
                            out[cve_id] = parsed
                    except Exception:
                        continue
                self._write_json(self._nvd_cache_path, self._nvd_cache)
            return out
        for cve in todo:
            info = self.fetch_nvd_cve(cve)
            if info:
                out[cve] = info
        return out

    def refresh_nvd_modified_since(self, last_mod_start: str, last_mod_end: str) -> int:
        """Incremental NVD sync: update locally cached CVEs modified in [last_mod_start, last_mod_end]."""
        if self.offline or not last_mod_start or not last_mod_end:
            return 0
        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
        updated = 0
        start_idx = 0
        now = time.time()
        while True:
            try:
                resp = self.session.get(
                    NVD_URL,
                    params={
                        "lastModStartDate": last_mod_start,
                        "lastModEndDate": last_mod_end,
                        "startIndex": start_idx,
                        "resultsPerPage": 200,
                    },
                    headers=headers,
                    timeout=15,
                    verify=self.verify_ssl,
                )
                resp.raise_for_status()
                payload = resp.json() or {}
            except Exception as exc:
                logger.debug("Incremental NVD sync failed: %s", exc)
                break
            vulns = payload.get("vulnerabilities") or []
            if not vulns:
                break
            with self._lock:
                for v in vulns:
                    parsed = self._parse_nvd_vuln(v)
                    cid = str(parsed.get("cve_id") or "").upper()
                    if cid:
                        self._nvd_cache[cid] = {"data": parsed, "fetched_at": now}
                        updated += 1
            total = int(payload.get("totalResults") or 0)
            start_idx += len(vulns)
            if start_idx >= total or len(vulns) == 0:
                break
        if updated:
            with self._lock:
                self._write_json(self._nvd_cache_path, self._nvd_cache)
        return updated

    # -- CISA KEV ---------------------------------------------------------
    def load_cisa_kev(self) -> Dict[str, Dict]:
        with self._lock:
            if self._kev_index is not None:
                return self._kev_index
            fresh = self._kev_cache_path.exists() and (time.time() - self._kev_cache_path.stat().st_mtime) < KEV_TTL_SECONDS
            data = self._read_json(self._kev_cache_path, None) if fresh else None
            if data is None and not self.offline:
                try:
                    response = self.session.get(CISA_KEV_URL, timeout=8, verify=self.verify_ssl)
                    response.raise_for_status()
                    data = response.json()
                    self._write_json(self._kev_cache_path, data)
                except Exception as exc:
                    logger.debug("CISA KEV fetch failed: %s", exc)
                    data = self._read_json(self._kev_cache_path, None)  # stale is better than nothing
            index: Dict[str, Dict] = {}
            for vuln in (data or {}).get("vulnerabilities", []) or []:
                cve = (vuln.get("cveID") or "").upper()
                if cve:
                    index[cve] = vuln
            self._kev_index = index
            return index

    # -- FIRST EPSS -------------------------------------------------------
    def load_bulk_epss(self) -> Dict[str, Dict]:
        """Download and cache the daily FIRST EPSS bulk CSV.gz index (24h TTL)."""
        with self._lock:
            if self._epss_bulk_index is not None:
                return self._epss_bulk_index
            fresh = (
                self._epss_bulk_cache_path.exists()
                and (time.time() - self._epss_bulk_cache_path.stat().st_mtime) < EPSS_TTL_SECONDS
            )
            data = self._read_json(self._epss_bulk_cache_path, None) if fresh else None
            if data is None and not self.offline:
                try:
                    resp = self.session.get(EPSS_BULK_URL, timeout=20, verify=self.verify_ssl)
                    resp.raise_for_status()
                    raw_bytes = getattr(resp, "content", None)
                    if not raw_bytes:
                        raw_bytes = (resp.text or "").encode("utf-8")
                    try:
                        csv_text = gzip.decompress(raw_bytes).decode("utf-8", errors="replace")
                    except OSError:
                        csv_text = raw_bytes.decode("utf-8", errors="replace")
                    parsed: Dict[str, Dict] = {}
                    score_date = ""
                    lines = csv_text.splitlines()
                    for line in lines:
                        if line.startswith("#"):
                            m_dt = re.search(r"score_date:([^\s,]+)", line)
                            if m_dt:
                                score_date = m_dt.group(1)
                            continue
                        break
                    reader = csv.DictReader(l for l in lines if l and not l.startswith("#"))
                    for row in reader:
                        cve = str(row.get("cve") or "").strip().upper()
                        if not cve:
                            continue
                        try:
                            parsed[cve] = {
                                "cve": cve,
                                "epss": float(row["epss"]),
                                "percentile": float(row["percentile"]),
                                "date": score_date,
                            }
                        except (KeyError, TypeError, ValueError):
                            continue
                    if parsed:
                        data = parsed
                        self._write_json(self._epss_bulk_cache_path, data)
                except Exception as exc:
                    logger.debug("Bulk EPSS fetch failed: %s", exc)
                    data = self._read_json(self._epss_bulk_cache_path, None)
            self._epss_bulk_index = data if isinstance(data, dict) else {}
            return self._epss_bulk_index

    def fetch_epss(self, cves: List[str]) -> Dict[str, Dict]:
        """Query FIRST EPSS scores using bulk 24h index (if loaded/cached) or API fallback."""
        clean = [str(c).upper() for c in dict.fromkeys(cves) if c]
        out: Dict[str, Dict] = {}
        todo: List[str] = []
        now = time.time()
        with self._lock:
            bulk = self._epss_bulk_index
            if bulk is None and self._epss_bulk_cache_path.exists():
                if (now - self._epss_bulk_cache_path.stat().st_mtime) < EPSS_TTL_SECONDS:
                    bulk = self._read_json(self._epss_bulk_cache_path, None)
                    if isinstance(bulk, dict):
                        self._epss_bulk_index = bulk
            for cve in clean:
                if isinstance(bulk, dict) and cve in bulk:
                    out[cve] = bulk[cve]
                    continue
                entry = self._epss_cache.get(cve)
                if entry and (now - float(entry.get("fetched_at", 0))) < EPSS_TTL_SECONDS:
                    if entry.get("data"):
                        out[cve] = entry["data"]
                else:
                    todo.append(cve)
        if self.offline or not todo:
            return out
        try:
            resp = self.session.get(EPSS_URL, params={"cve": ",".join(todo[:30])}, timeout=8, verify=self.verify_ssl)
            resp.raise_for_status()
            rows = (resp.json() or {}).get("data") or []
            by_cve = {str(r.get("cve") or "").upper(): r for r in rows if r.get("cve")}
            with self._lock:
                for cve in todo[:30]:
                    row = by_cve.get(cve)
                    data = {
                        "cve": cve,
                        "epss": float(row["epss"]) if row and row.get("epss") is not None else None,
                        "percentile": float(row["percentile"]) if row and row.get("percentile") is not None else None,
                        "date": (row or {}).get("date", ""),
                    } if row else None
                    self._epss_cache[cve] = {"data": data, "fetched_at": now}
                    if data:
                        out[cve] = data
                self._write_json(self._epss_cache_path, self._epss_cache)
        except Exception as exc:
            logger.debug("FIRST EPSS lookup failed: %s", exc)
        return out

    def _search_nvd_cves_for_record(self, record: Dict, base_text: str) -> List[str]:
        """Cautiously search NVD by product + keyword when no CVE was found in source text/pages.

        Accepts a CVE ONLY if both the target product name AND at least one distinguishing technical
        keyword from the advisory title/summary appear in the NVD description or CPEs.
        """
        if self.offline:
            return []
        product = str(record.get("matched_app_name") or record.get("matched_app") or record.get("affected_products") or "").strip()
        if not product or len(product) < 3:
            return []
        adv_type = str(record.get("advisory_type") or "").strip().lower()
        if adv_type == "information":
            return []
        title = str(record.get("advisory_heading") or record.get("title") or "").strip()
        tech_terms = [
            t for t in re.findall(r"[A-Za-z0-9][A-Za-z0-9._-]{3,}", title)
            if t.lower() not in {"security", "advisory", "vulnerability", "critical", "high", "medium", "update", "patch", "flaw"}
            and t.lower() not in product.lower()
        ][:3]
        query = " ".join([product] + tech_terms[:2]).strip()
        if not query:
            return []
        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
        try:
            resp = self.session.get(
                NVD_URL,
                params={"keywordSearch": query, "resultsPerPage": 5},
                headers=headers,
                timeout=8,
                verify=self.verify_ssl,
            )
            resp.raise_for_status()
            vulns = (resp.json() or {}).get("vulnerabilities") or []
        except Exception as exc:
            logger.debug("NVD keyword search failed for %r: %s", query, exc)
            return []

        matched: List[str] = []
        prod_low = product.lower()
        now = time.time()
        for v in vulns:
            parsed = self._parse_nvd_vuln(v)
            cid = str(parsed.get("cve_id") or "").upper()
            if not cid:
                continue
            haystack = " ".join([
                parsed.get("description") or "",
                " ".join(parsed.get("cpes") or []),
                parsed.get("affected_versions") or "",
            ]).lower()
            if prod_low not in haystack:
                continue
            if tech_terms and not any(t.lower() in haystack for t in tech_terms):
                continue
            with self._lock:
                self._nvd_cache[cid] = {"data": parsed, "fetched_at": now}
            matched.append(cid)
            if len(matched) >= 3:
                break
        if matched:
            with self._lock:
                self._write_json(self._nvd_cache_path, self._nvd_cache)
        return matched

    # -- enrichment -------------------------------------------------------
    def enrich_record_with_intel(self, record: Dict) -> Dict:
        links = split_links(record.get("link"))
        for ref in record.get("source_references") or []:
            for l in split_links(ref.get("link")):
                if l not in links:
                    links.append(l)
        self.prefetch_urls(links[:6], timeout=7)
        pages = [self.fetch_url_article(url, timeout=7) for url in links[:6]]
        official_links: List[str] = [u for u in links if self._is_official_vendor_url(u)]
        discovered_official: List[str] = []
        for page in pages:
            for out_url in page.get("outbound_links") or []:
                if self._is_official_vendor_url(out_url) and out_url not in links and out_url not in discovered_official:
                    discovered_official.append(out_url)
        self.prefetch_urls(discovered_official[:4], timeout=7)
        for out_url in discovered_official[:4]:
            official_links.append(out_url)
            pages.insert(0, self.fetch_url_article(out_url, timeout=7))
        # Prioritize official vendor pages first in pages & evidence
        pages.sort(key=lambda p: 0 if self._is_official_vendor_url(p.get("url", "")) else 1)

        base_text = "\n".join(filter(None, [
            record.get("title", ""),
            record.get("advisory_heading", ""),
            record.get("impact_summary", ""),
            record.get("report_summary", ""),
            record.get("source_content") or record.get("content", ""),
        ]))
        cves = cve_list(record.get("cve_details")) or []
        for c in extract_cves(base_text + "\n" + "\n".join(links)):
            if c not in cves:
                cves.append(c)
        for page in pages:
            page_cves = list(page.get("cves") or []) + extract_cves(
                " ".join([page.get("url", ""), page.get("title", ""), " ".join(page.get("outbound_links") or [])])
            )
            for c in page_cves:
                if c not in cves:
                    cves.append(c)
        if not cves:
            for c in self._search_nvd_cves_for_record(record, base_text):
                if c not in cves:
                    cves.append(c)
        nvd = self.fetch_nvd_cves_batch(cves[:5])
        kev_index = self.load_cisa_kev()
        kev = {c: kev_index[c] for c in cves if c in kev_index}
        epss = self.fetch_epss(cves[:10]) if cves else {}

        iocs: List[str] = list(record.get("iocs") or []) if isinstance(record.get("iocs"), list) else []
        for page in pages:
            for ioc in page.get("iocs") or []:
                if ioc not in iocs:
                    iocs.append(ioc)
        all_cwes = [w["id"] for info in nvd.values() for w in info.get("cwes", [])]
        class_text = base_text + "\n" + "\n".join(i.get("description", "") for i in nvd.values())
        vuln_class = _classify_vulnerability(class_text, all_cwes, headline=record.get("advisory_heading") or record.get("title", ""))

        evidence: List[str] = []
        for page in pages:
            if page.get("ok") and self._is_official_vendor_url(page.get("url", "")):
                evidence.append("[Official vendor advisory: %s]\n%s" % (page["url"], page["text"][:4000]))
        evidence.append(base_text)
        for page in pages:
            if page.get("ok") and not self._is_official_vendor_url(page.get("url", "")):
                evidence.append("[Source page: %s]\n%s" % (page["url"], page["text"][:4000]))
        for cve, info in nvd.items():
            ver_note = (" | Affected versions (NVD CPE): %s" % info["affected_versions"]) if info.get("affected_versions") else ""
            evidence.append("[NVD %s] CVSS %s %s — %s%s" % (
                cve, info.get("cvss_score"), info.get("cvss_vector"), info.get("description"), ver_note))
        for cve, info in kev.items():
            evidence.append("[CISA KEV %s] %s added %s; due %s; ransomware use: %s" % (
                cve, info.get("vulnerabilityName", ""), info.get("dateAdded", ""), info.get("dueDate", ""),
                info.get("knownRansomwareCampaignUse", "Unknown")))
        for cve, info in epss.items():
            if info.get("epss") is not None:
                evidence.append("[FIRST EPSS %s] score %.4f (percentile %.2f%%)" % (
                    cve, float(info["epss"]), float(info.get("percentile") or 0.0) * 100.0))

        record["advisory_intel"] = {
            "fetched_pages": [{"url": p["url"], "ok": p["ok"], "title": p.get("title", ""), "site_name": p.get("site_name", ""),
                               "publish_date": p.get("publish_date", ""), "error": p.get("error", "")} for p in pages],
            "official_vendor_links": list(dict.fromkeys(official_links)),
            "cves": cves,
            "nvd": nvd,
            "kev": kev,
            "epss": epss,
            "known_exploited": bool(kev),
            "iocs": iocs[:10],
            "vulnerability_class": vuln_class,
            "cwes": sorted(set(all_cwes)),
            "full_evidence_text": "\n\n".join(e for e in evidence if e).strip(),
        }
        # Backfill missing facts (strictly from real NVD/source data, never fake)
        if cves and not cve_list(record.get("cve_details")):
            record["cve_details"] = ", ".join(cves)
        nvd_versions = [info.get("affected_versions") for info in nvd.values() if info.get("affected_versions")]
        if nvd_versions and not str(record.get("affected_versions") or "").strip():
            record["affected_versions"] = "; ".join(dict.fromkeys(nvd_versions))
        scores = [i.get("cvss_score") for i in nvd.values() if i.get("cvss_score") is not None]
        if scores and not record.get("cvss_score"):
            record["cvss_score"] = max(scores)
        if not record.get("severity") or record.get("severity") == "UNASSESSED":
            sev = max_severity([i.get("severity", "") for i in nvd.values()])
            if sev:
                record["severity"] = sev
        if iocs and not record.get("iocs"):
            record["iocs"] = iocs[:10]
        return record
