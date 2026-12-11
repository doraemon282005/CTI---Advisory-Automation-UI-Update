"""Tenable.io plugin lookup used as a CVSS / solution fallback after NVD."""
from __future__ import annotations

import logging
import threading
from typing import Dict, List, Optional

import requests

logger = logging.getLogger(__name__)


class TenableClient:
    PAGE_SIZE = 10000

    def __init__(self, access_key: str = "", secret_key: str = "", base_url: str = "https://cloud.tenable.com",
                 session: Optional[requests.Session] = None, verify_ssl: bool = True, max_pages: int = 200):
        self.access_key = (access_key or "").strip()
        self.secret_key = (secret_key or "").strip()
        self.base_url = (base_url or "https://cloud.tenable.com").rstrip("/")
        self.session = session or requests.Session()
        self.verify_ssl = verify_ssl
        self.max_pages = max_pages
        self._index: Optional[Dict[str, List[Dict]]] = None
        self._plugin_load_error: Optional[str] = None
        self._lock = threading.Lock()

    @classmethod
    def from_config(cls, config) -> "TenableClient":
        return cls(
            access_key=config.get("tenable", "access_key", default=""),
            secret_key=config.get("tenable", "secret_key", default=""),
            base_url=config.get("tenable", "base_url", default="https://cloud.tenable.com"),
        )

    def is_configured(self) -> bool:
        return bool(self.access_key and self.secret_key)

    def _headers(self) -> Dict[str, str]:
        return {
            "X-ApiKeys": "accessKey=%s; secretKey=%s" % (self.access_key, self.secret_key),
            "Accept": "application/json",
        }

    @staticmethod
    def _normalize_plugin(plugin: Dict) -> Dict:
        attrs = plugin.get("attributes") or {}
        if isinstance(attrs, list):  # older API shape: [{"attribute_name":..,"attribute_value":..}]
            flat: Dict = {}
            for a in attrs:
                flat.setdefault(a.get("attribute_name"), []).append(a.get("attribute_value"))
            attrs = {k: (v[0] if len(v) == 1 else v) for k, v in flat.items()}

        def pick(*names):
            for n in names:
                v = attrs.get(n) if n in attrs else plugin.get(n)
                if v not in (None, "", []):
                    return v
            return None

        score = pick("cvss4_base_score", "cvss3_base_score", "cvss_base_score")
        vector = pick("cvss4_vector", "cvss3_vector", "cvss_vector")
        if isinstance(vector, dict):
            vector = vector.get("raw") or ""
        cves = pick("cve") or []
        if isinstance(cves, str):
            cves = [c.strip() for c in cves.replace(";", ",").split(",") if c.strip()]
        try:
            score = float(score) if score is not None else None
        except (TypeError, ValueError):
            score = None
        return {
            "id": plugin.get("id"),
            "name": plugin.get("name") or attrs.get("plugin_name") or "",
            "solution": pick("solution") or "",
            "cvss_base_score": score,
            "cvss_vector": vector or "",
            "cves": [str(c).upper() for c in cves],
        }

    def _load_plugins(self) -> Dict[str, List[Dict]]:
        with self._lock:
            if self._index is not None:
                return self._index
            if self._plugin_load_error:
                raise RuntimeError(self._plugin_load_error)
            index: Dict[str, List[Dict]] = {}
            page = 1
            try:
                while page <= self.max_pages:
                    response = self.session.get(
                        "%s/plugins/plugin" % self.base_url,
                        params={"size": self.PAGE_SIZE, "page": page},
                        headers=self._headers(), timeout=30, verify=self.verify_ssl,
                    )
                    response.raise_for_status()
                    payload = response.json() or {}
                    plugins = (payload.get("data") or {}).get("plugin_details") or payload.get("plugins") or []
                    for raw in plugins:
                        normalized = self._normalize_plugin(raw)
                        for cve in normalized["cves"]:
                            index.setdefault(cve, []).append(normalized)
                    total_pages = int(payload.get("total_page_count") or payload.get("pages") or 0)
                    if not plugins or (total_pages and page >= total_pages):
                        break
                    page += 1
            except Exception as exc:
                self._plugin_load_error = "Tenable plugin load failed: %s" % exc
                raise RuntimeError(self._plugin_load_error)
            self._index = index
            return index

    def lookup_cve(self, cve_id: str) -> Optional[Dict]:
        if not self.is_configured() or not cve_id:
            return None
        index = self._load_plugins()
        matches = index.get(str(cve_id).strip().upper()) or []
        if not matches:
            return None
        best = max(matches, key=lambda p: p.get("cvss_base_score") or 0)
        return dict(best, plugin_count=len(matches))
