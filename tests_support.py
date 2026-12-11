"""Shared helpers for the unit test suites (no network: every HTTP call is faked)."""
from __future__ import annotations

import json
import shutil
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from openpyxl import Workbook

from src.config import Config
from src.create_sample_inventory import generate_inventory


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text if text is not None else (json.dumps(payload) if payload is not None else "")

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError("HTTP %s" % self.status_code)


class FakeSession:
    """Queue-based fake: responses are popped per method; callables receive (url, kwargs)."""

    def __init__(self, get=None, post=None):
        self.get_queue = list(get or [])
        self.post_queue = list(post or [])
        self.get_calls: List[Dict] = []
        self.post_calls: List[Dict] = []

    def _next(self, queue, url, kwargs):
        if not queue:
            raise AssertionError("Unexpected HTTP call to %s" % url)
        item = queue[0] if callable(queue[0]) and len(queue) == 1 else queue.pop(0)
        if callable(item):
            item = item(url, kwargs)
        if isinstance(item, Exception):
            raise item
        return item

    def get(self, url, **kwargs):
        self.get_calls.append(dict(url=url, **kwargs))
        return self._next(self.get_queue, url, kwargs)

    def post(self, url, **kwargs):
        self.post_calls.append(dict(url=url, **kwargs))
        return self._next(self.post_queue, url, kwargs)


def make_workspace() -> Path:
    return Path(tempfile.mkdtemp(prefix="cti_test_"))


def cleanup(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


def write_watchlists(root: Path, telecom=("Vodafone", "du", "Etisalat"), vendors=("Cisco", "F5", "Juniper")) -> None:
    wb = Workbook()
    ws = wb.active
    ws.title = "CTI Watchlist"
    ws.append(["Priority", "Company / Operator"])
    for i, name in enumerate(telecom):
        ws.append(["P%d" % (i + 1), name])
    wb.save(root / "Global Telecom List.xlsx")
    wb = Workbook()
    ws = wb.active
    ws.title = "Sheet1"
    ws.append(["Vendor"])
    for name in vendors:
        ws.append([name])
    wb.save(root / "Vendor List.xlsx")


def make_config(root: Path, gemini_key: str = "") -> Config:
    cfg = Config("__no_such_config__.json")
    cfg.data["paths"].update({
        "inventory_excel": str(root / "inventory.xlsx"),
        "master_excel": str(root / "reports" / "Master_Advisories.xlsx"),
        "daily_reports_dir": str(root / "reports" / "daily"),
        "cache_db": str(root / "data" / "advisory_cache.db"),
        "log_dir": str(root / "logs"),
        "telecom_list_excel": str(root / "Global Telecom List.xlsx"),
        "vendor_list_excel": str(root / "Vendor List.xlsx"),
        "master_telecom_excel": str(root / "reports" / "Master_Telecom_Advisories.xlsx"),
        "master_vendor_excel": str(root / "reports" / "Master_Vendor_Advisories.xlsx"),
        "master_miscellaneous_excel": str(root / "reports" / "Master_Miscellaneous_Advisories.xlsx"),
        "master_published_excel": str(root / "reports" / "Master_Published_Advisories.xlsx"),
        "advisory_formats_excel": str(root / "Advisory Formats.xlsx"),
        "detailed_report_template": str(root / "Detailed Advisory Report Format.docx"),
    })
    cfg.data["gemini"]["api_key"] = gemini_key
    cfg.data["openai"]["enabled"] = False
    return cfg


def setup_workspace(root: Path) -> Config:
    generate_inventory(root / "inventory.xlsx")
    write_watchlists(root)
    return make_config(root)


class FakeInoreader:
    def __init__(self, articles: Optional[List[Dict]] = None):
        self.articles = articles or []
        self.web_fetch_failures = 0

    def fetch_articles(self, count=None, since_timestamp=None):
        return [dict(a) for a in self.articles]

    def enrich_article_content(self, article):
        return article


def article(article_id, title, content, ts, link=None, source="Feed"):
    return {
        "article_id": article_id, "title": title, "content": content, "source_name": source,
        "link": link or "https://example.com/%s" % article_id, "published_timestamp": int(ts), "scan_timestamp": int(ts),
    }


def ts(year, month, day, hour=10, minute=0) -> int:
    return int(datetime(year, month, day, hour, minute).timestamp())


def base_record(article_id="a1", **overrides) -> Dict:
    record = {
        "article_id": article_id,
        "title": "Cisco IOS XR flaw CVE-2026-20001 allows remote code execution",
        "advisory_heading": "Cisco IOS XR flaw CVE-2026-20001 allows remote code execution",
        "link": "https://example.com/%s" % article_id,
        "source_name": "Source %s" % article_id,
        "content": "Cisco disclosed CVE-2026-20001 in IOS XR allowing remote code execution. Versions before 7.11.2 are affected.",
        "source_content": "Cisco disclosed CVE-2026-20001 in IOS XR allowing remote code execution. Versions before 7.11.2 are affected.",
        "impact_summary": "Remote code execution in Cisco IOS XR via CVE-2026-20001.",
        "report_summary": "Cisco disclosed CVE-2026-20001 in IOS XR allowing remote code execution.",
        "recommendation": "Upgrade to 7.11.2.",
        "cve_details": "CVE-2026-20001",
        "severity": "CRITICAL",
        "cvss_score": 9.8,
        "advisory_type": "Patching",
        "affected_versions": "before 7.11.2",
        "affected_products": "Cisco IOS XR",
        "matched_app_name": "Cisco IOS XR",
        "matched_vendor": "Cisco",
        "matched_app": "Cisco IOS XR",
        "route": "vendor",
        "published_timestamp": ts(2026, 11, 24),
        "review_decision": "\u2611 Selected",
        "iocs": [],
        "cve_metrics": {},
    }
    record.update(overrides)
    return record
