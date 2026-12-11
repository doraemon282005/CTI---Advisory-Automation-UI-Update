"""Inoreader API client: authentication, paginated stream fetch, HTML cleanup."""
from __future__ import annotations

import hashlib
import html
import logging
import re
import time
from typing import Dict, List, Optional

import requests
from requests.adapters import HTTPAdapter
import urllib3

from .net import concurrent_fetch_urls

logger = logging.getLogger(__name__)

_NOISE_TAG_RE = re.compile(r"<(script|style|noscript|template)\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
_NOISE_LINE_RE = re.compile(r"^.*(?:window\.ytcfg|ytcfg\.set|window\.yterr|yterr|unhandledErrorMessages).*$", re.MULTILINE)
_BLOCK_TAG_RE = re.compile(r"</?(?:p|div|br|li|ul|ol|h[1-6]|tr|table|section|article|blockquote|pre)\b[^>]*>", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")
_P_RE = re.compile(r"<p\b[^>]*>(.*?)</p\s*>", re.IGNORECASE | re.DOTALL)

FULL_WEB_THRESHOLD = 300
FULL_WEB_CAP = 15000


class InoreaderClient:
    BASE_URL = "https://www.inoreader.com/reader/api/0"
    LOGIN_URL = "https://www.inoreader.com/accounts/ClientLogin"
    MAX_RETRIES = 3

    def __init__(self, config, session: Optional[requests.Session] = None):
        cfg = config.get("inoreader", default={}) if hasattr(config, "get") else (config or {})
        if not isinstance(cfg, dict):
            cfg = {}
        self.email = cfg.get("email", "")
        self.password = cfg.get("password", "")
        self.app_id = cfg.get("app_id", "")
        self.app_key = cfg.get("app_key", "")
        self.token = cfg.get("token", "")
        self.stream_id = cfg.get("stream_id", "user/-/state/com.google/reading-list")
        self.fetch_full_web = bool(cfg.get("fetch_full_web", True))
        self.verify_ssl = bool(cfg.get("verify_ssl", True))
        self.use_mock_if_missing = bool(cfg.get("use_mock_if_missing", False))
        self._custom_session = session is not None
        if session is not None:
            self.session = session
        else:
            self.session = requests.Session()
            adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
            self.session.mount("https://", adapter)
            self.session.mount("http://", adapter)
        self.auth_mode = "bearer" if self.token else "googlelogin"
        self.web_fetch_failures = 0
        if not self.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # -- auth --------------------------------------------------------------
    def authenticate(self, force: bool = False) -> bool:
        if self.token and not force:
            return True
        if not (self.email and self.password):
            return False
        try:
            response = self.session.post(
                self.LOGIN_URL,
                headers={"AppId": self.app_id, "AppKey": self.app_key},
                data={"Email": self.email, "Passwd": self.password, "service": "reader"},
                timeout=15,
                verify=self.verify_ssl,
            )
        except requests.RequestException as exc:
            logger.error("Inoreader ClientLogin failed: %s", exc)
            return False
        if response.status_code != 200:
            logger.error("Inoreader ClientLogin HTTP %s", response.status_code)
            return False
        for line in (response.text or "").splitlines():
            if line.startswith("Auth="):
                self.token = line[5:].strip()
                self.auth_mode = "googlelogin"
                return True
        return False

    def _headers(self) -> Dict[str, str]:
        headers = {"AppId": self.app_id, "AppKey": self.app_key}
        if self.token:
            if self.auth_mode == "googlelogin":
                headers["Authorization"] = "GoogleLogin auth=%s" % self.token
            else:
                headers["Authorization"] = "Bearer %s" % self.token
        return headers

    # -- fetch -------------------------------------------------------------
    def _get_with_retry(self, url: str, params: Dict) -> requests.Response:
        refreshed = False
        attempt = 0
        while True:
            attempt += 1
            try:
                response = self.session.get(url, headers=self._headers(), params=params, timeout=30, verify=self.verify_ssl)
            except (requests.ConnectionError, requests.Timeout) as exc:
                if attempt >= self.MAX_RETRIES:
                    raise RuntimeError("Inoreader request failed after %d attempts: %s" % (attempt, exc))
                time.sleep(2 ** (attempt - 1))  # 1s, 2s
                continue
            if response.status_code in (401, 403):
                can_refresh = bool(self.email and self.password)
                if not refreshed and can_refresh and self.authenticate(force=True):
                    refreshed = True
                    continue
                raise RuntimeError("Inoreader authorization failed (HTTP %s)" % response.status_code)
            if response.status_code >= 400:
                raise RuntimeError("Inoreader HTTP %s: %s" % (response.status_code, (response.text or "")[:200]))
            return response

    def fetch_articles(self, count: Optional[int] = None, since_timestamp: Optional[int] = None) -> List[Dict]:
        if not self.authenticate():
            if not self.use_mock_if_missing:
                raise RuntimeError(
                    "Inoreader credentials missing or invalid. Configure INOREADER_* environment variables "
                    "or config.json (sample data substitution is disabled)."
                )
            logger.warning("Inoreader unauthenticated; use_mock_if_missing=True so returning no live data.")
            return []
        url = "%s/stream/contents/%s" % (self.BASE_URL, requests.utils.quote(self.stream_id, safe=""))
        articles: List[Dict] = []
        continuation: Optional[str] = None
        seen_tokens = set()
        while True:
            page_size = 100 if count is None else min(max(count - len(articles), 1), 100)
            params: Dict = {"n": page_size}
            if since_timestamp:
                params["ot"] = int(since_timestamp)
            if continuation:
                params["c"] = continuation
            payload = self._get_with_retry(url, params).json()
            for item in payload.get("items", []) or []:
                articles.append(self._normalize_item(item))
                if count is not None and len(articles) >= count:
                    return articles
            continuation = payload.get("continuation")
            if not continuation:
                break
            if continuation in seen_tokens:
                raise RuntimeError("Inoreader returned a repeated continuation token: %s" % continuation)
            seen_tokens.add(continuation)
        return articles

    # -- normalisation -----------------------------------------------------
    @staticmethod
    def _clean_html(raw: str) -> str:
        if not raw:
            return ""
        text = html.unescape(str(raw))
        text = _NOISE_TAG_RE.sub(" ", text)
        text = _BLOCK_TAG_RE.sub("\n", text)
        text = _NOISE_LINE_RE.sub(" ", text)
        text = _TAG_RE.sub(" ", text)
        text = html.unescape(text)
        text = re.sub(r"[ \t\r\f\v\u00a0]+", " ", text)
        text = re.sub(r" *\n *", "\n", text)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()

    def _normalize_item(self, item: Dict) -> Dict:
        def first_href(key):
            value = item.get(key)
            if isinstance(value, list) and value and isinstance(value[0], dict):
                return value[0].get("href") or ""
            return ""

        link = first_href("canonical") or first_href("alternate") or item.get("href") or ""
        origin = item.get("origin") or {}
        source_name = origin.get("title") or item.get("author") or "Inoreader Feed"
        summary = (item.get("summary") or {}).get("content", "") if isinstance(item.get("summary"), dict) else ""
        content = (item.get("content") or {}).get("content", "") if isinstance(item.get("content"), dict) else ""
        parts = [self._clean_html(summary), self._clean_html(content)]
        combined = "\n\n".join(p for p in parts if p)
        if parts[0] and parts[1] and (parts[0] in parts[1]):
            combined = parts[1]
        published = int(item.get("published") or 0)
        if item.get("timestampUsec"):
            scan_ts = int(int(item["timestampUsec"]) / 1e6)
        elif item.get("crawlTimeMsec"):
            scan_ts = int(int(item["crawlTimeMsec"]) / 1000)
        else:
            scan_ts = published
        article_id = str(item.get("id") or hashlib.sha256((link or item.get("title", "")).encode()).hexdigest()[:24])
        return {
            "article_id": article_id,
            "title": self._clean_html(item.get("title") or ""),
            "link": link,
            "source_name": source_name,
            "content": combined,
            "published_timestamp": published or scan_ts,
            "scan_timestamp": scan_ts or published,
            "categories": item.get("categories") or [],
            "_full_page_fetched": False,
        }

    def enrich_article_content(self, article: Dict) -> Dict:
        if not self.fetch_full_web or article.get("_full_page_fetched"):
            return article
        if len(article.get("content") or "") >= FULL_WEB_THRESHOLD or not article.get("link"):
            return article
        try:
            response = self.session.get(
                article["link"], timeout=4, verify=self.verify_ssl,
                headers={"User-Agent": "Mozilla/5.0 (CTI Advisory Surveillance)"},
            )
            response.raise_for_status()
            paragraphs = [self._clean_html(p) for p in _P_RE.findall(response.text or "")]
            page_text = "\n".join(p for p in paragraphs if len(p) > 30)[:FULL_WEB_CAP]
            if page_text:
                existing = article.get("content") or ""
                article["content"] = (existing + "\n\n" + page_text).strip() if existing not in page_text else page_text
            article["_full_page_fetched"] = True
        except Exception as exc:  # network errors must never abort the run
            self.web_fetch_failures += 1
            logger.debug("Full-page fetch failed for %s: %s", article.get("link"), exc)
        return article

    def prefetch_article_pages(self, articles: List[Dict]) -> None:
        """Batch-fetch full article pages concurrently via Rust Tokio/reqwest (or Python pool) when live."""
        if not self.fetch_full_web or self._custom_session or not articles:
            return
        pending = [
            a for a in articles
            if not a.get("_full_page_fetched")
            and len(a.get("content") or "") < FULL_WEB_THRESHOLD
            and a.get("link")
        ]
        if not pending:
            return
        rows = concurrent_fetch_urls(
            [a["link"] for a in pending],
            session=None,
            timeout=4.0,
            concurrency=8,
            per_host_delay_ms=100,
            verify_ssl=self.verify_ssl,
        )
        by_url = {r.get("url"): r for r in rows if r.get("url")}
        for article in pending:
            res = by_url.get(article.get("link"))
            if not res:
                continue
            if not res.get("ok"):
                self.web_fetch_failures += 1
                continue
            paragraphs = [self._clean_html(p) for p in _P_RE.findall(res.get("body") or "")]
            page_text = "\n".join(p for p in paragraphs if len(p) > 30)[:FULL_WEB_CAP]
            if page_text:
                existing = article.get("content") or ""
                article["content"] = (existing + "\n\n" + page_text).strip() if existing not in page_text else page_text
            article["_full_page_fetched"] = True
