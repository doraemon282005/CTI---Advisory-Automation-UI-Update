"""Network helpers: Windows OS truststore TLS injection, SSRF URL guard, and bounded HTTP fetch."""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

import requests

from .rust_bridge import get_cti_core

logger = logging.getLogger(__name__)

_TLS_LOCK_INITIALIZED = False
_DEFAULT_MAX_BYTES = 2 * 1024 * 1024

_SECRET_QUERY_RE = re.compile(
    r"([?&](?:key|api_key|apikey|token|access_token|secret|password|passwd|auth)=)([^&\s]+)",
    re.IGNORECASE,
)


def configure_tls() -> bool:
    """Inject the OS certificate store (Windows Corporate HTTPS inspection) into Python SSL."""
    global _TLS_LOCK_INITIALIZED
    if _TLS_LOCK_INITIALIZED:
        return True
    try:
        import truststore

        truststore.inject_into_ssl()
        _TLS_LOCK_INITIALIZED = True
        return True
    except Exception as exc:  # pragma: no cover - environment dependent
        logger.debug("truststore injection skipped: %s", exc)
        return False


def redact_url(url: str) -> str:
    """Redact secret-like query parameters from URLs before logging."""
    return _SECRET_QUERY_RE.sub(r"\1[REDACTED]", str(url or ""))


def _is_disallowed_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_safe_url(url: str, allow_private: bool = False, resolve_dns: bool = False) -> Tuple[bool, str]:
    """Validate HTTP/HTTPS URLs and block localhost, file://, link-local, and private IP targets."""
    raw = str(url or "").strip()
    if not raw:
        return False, "Empty URL"
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        return False, "Malformed URL: %s" % exc
    if parts.scheme.lower() not in ("http", "https"):
        return False, "Unsupported URL scheme '%s' (only http/https allowed)" % parts.scheme
    host = (parts.hostname or "").strip().lower()
    if not host:
        return False, "URL missing host"
    if not allow_private:
        if host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
            return False, "Localhost/local hostnames are blocked (%s)" % host
        try:
            ip = ipaddress.ip_address(host)
            if _is_disallowed_ip(str(ip)):
                return False, "Private, loopback, or link-local IP address blocked (%s)" % host
        except ValueError:
            pass
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80))
                for info in infos:
                    addr = info[4][0]
                    if _is_disallowed_ip(addr):
                        return False, "Host %s resolves to disallowed IP %s" % (host, addr)
            except OSError:
                pass
    return True, ""


def bounded_get(
    session: requests.Session,
    url: str,
    *,
    timeout: float = 8.0,
    verify_ssl: bool = True,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    headers: Optional[dict] = None,
    allow_private: bool = False,
) -> Tuple[str, int, str]:
    """Fetch an HTTP/HTTPS URL safely with SSRF checks and response size cap.

    Returns ``(text, status_code, final_url)``.
    """
    ok, reason = validate_safe_url(url, allow_private=allow_private)
    if not ok:
        raise ValueError(reason)
    req_headers = {"User-Agent": "Mozilla/5.0 (CTI Advisory Surveillance)"}
    if headers:
        req_headers.update(headers)
    resp = session.get(url, timeout=timeout, verify=verify_ssl, headers=req_headers, allow_redirects=True, stream=True)
    final_url = getattr(resp, "url", None) or url
    if final_url and final_url != url:
        ok_final, reason_final = validate_safe_url(final_url, allow_private=allow_private)
        if not ok_final:
            raise ValueError("Redirect blocked: %s" % reason_final)
    resp.raise_for_status()
    if hasattr(resp, "iter_content") and callable(resp.iter_content):
        chunks = []
        total = 0
        try:
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8", errors="replace")
                total += len(chunk)
                chunks.append(chunk)
                if total >= max_bytes:
                    break
            raw_bytes = b"".join(chunks)[:max_bytes]
            encoding = getattr(resp, "encoding", None) or "utf-8"
            text = raw_bytes.decode(encoding, errors="replace") if raw_bytes else (getattr(resp, "text", "") or "")
        except TypeError:
            text = (getattr(resp, "text", "") or "")[:max_bytes]
    else:
        text = (getattr(resp, "text", "") or "")[:max_bytes]
    return text, int(getattr(resp, "status_code", 200)), final_url


def redact_secrets(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Redact known secrets and bearer/API-key patterns from diagnostic text."""
    out = redact_url(text or "")
    out = re.sub(r"(?i)(Authorization\s*:\s*(?:Bearer|GoogleLogin\s+auth=|Basic)\s+)[^\s,;\"']+", r"\1[REDACTED]", out)
    out = re.sub(r"(?i)(X-ApiKeys\s*:\s*accessKey=)[^;\s]+(;\s*secretKey=)[^\s,;\"']+", r"\1[REDACTED]\2[REDACTED]", out)
    out = re.sub(r"\bAIza[0-9A-Za-z\-_]{20,}\b", "[REDACTED_GEMINI_KEY]", out)
    out = re.sub(r"\bsk-[0-9A-Za-z\-_]{20,}\b", "[REDACTED_OPENAI_KEY]", out)
    for sec in extra_secrets:
        val = str(sec or "").strip()
        if len(val) >= 4:
            out = out.replace(val, "[REDACTED]")
    return out


def _py_concurrent_fetch_urls(
    urls: Sequence[str],
    *,
    session: Optional[requests.Session] = None,
    timeout: float = 8.0,
    concurrency: int = 8,
    per_host_delay_ms: int = 100,
    verify_ssl: bool = True,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    allow_private: bool = False,
    retry_delays: Sequence[float] = (1.0, 2.0),
) -> List[Dict]:
    """Pure-Python concurrent URL fetcher with 1s/2s retries and per-host pacing."""
    configure_tls()
    own_session = session is None
    sess = session or requests.Session()
    host_lock = threading.Lock()
    host_next: Dict[str, float] = {}
    min_delay = max(float(per_host_delay_ms), 0.0) / 1000.0

    def _pace(host: str) -> None:
        if min_delay <= 0 or not host:
            return
        with host_lock:
            now = time.monotonic()
            nxt = host_next.get(host, now)
            if nxt > now:
                wait = nxt - now
                host_next[host] = nxt + min_delay
            else:
                wait = 0.0
                host_next[host] = now + min_delay
        if wait > 0:
            time.sleep(wait)

    def _fetch_one(url: str) -> Dict:
        ok, reason = validate_safe_url(url, allow_private=allow_private)
        if not ok:
            return {"url": url, "final_url": "", "status_code": 0, "ok": False, "body": "", "error": reason}
        host = (urlsplit(url).hostname or "").lower()
        last_err = ""
        last_status = 0
        for attempt in range(len(retry_delays) + 1):
            _pace(host)
            try:
                text, status_code, final_url = bounded_get(
                    sess,
                    url,
                    timeout=timeout,
                    verify_ssl=verify_ssl,
                    max_bytes=max_bytes,
                    allow_private=allow_private,
                )
                return {
                    "url": url,
                    "final_url": final_url,
                    "status_code": status_code,
                    "ok": True,
                    "body": text,
                    "error": "",
                }
            except requests.HTTPError as exc:
                resp = getattr(exc, "response", None)
                status = int(getattr(resp, "status_code", 0) or 0)
                last_status = status
                last_err = str(exc)[:200]
                if status not in (429,) and status < 500:
                    break
            except ValueError as exc:
                return {"url": url, "final_url": "", "status_code": 0, "ok": False, "body": "", "error": str(exc)[:200]}
            except Exception as exc:
                last_err = str(exc)[:200]
            if attempt < len(retry_delays):
                time.sleep(float(retry_delays[attempt]))
        return {
            "url": url,
            "final_url": "",
            "status_code": last_status,
            "ok": False,
            "body": "",
            "error": last_err,
        }

    url_list = list(urls)
    if not url_list:
        return []
    ordered: Dict[int, Dict] = {}
    try:
        with ThreadPoolExecutor(max_workers=max(1, min(int(concurrency), len(url_list)))) as pool:
            futs = {pool.submit(_fetch_one, u): idx for idx, u in enumerate(url_list)}
            for fut in as_completed(futs):
                ordered[futs[fut]] = fut.result()
    finally:
        if own_session:
            try:
                sess.close()
            except Exception:
                pass
    return [ordered[i] for i in range(len(url_list))]


def concurrent_fetch_urls(
    urls: Sequence[str],
    *,
    session: Optional[requests.Session] = None,
    timeout: float = 8.0,
    concurrency: int = 8,
    per_host_delay_ms: int = 100,
    verify_ssl: bool = True,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    allow_private: bool = False,
) -> List[Dict]:
    """Fetch multiple URLs concurrently using Rust (`tokio + reqwest + OS rustls`) when active, or Python fallback."""
    url_list = [str(u) for u in urls if u]
    if not url_list:
        return []
    core = get_cti_core()
    if core is not None and session is None and verify_ssl and hasattr(core, "fetch_urls_concurrent"):
        return [
            dict(r)
            for r in core.fetch_urls_concurrent(
                url_list,
                float(timeout),
                int(concurrency),
                int(per_host_delay_ms),
                bool(allow_private),
            )
        ]
    return _py_concurrent_fetch_urls(
        url_list,
        session=session,
        timeout=timeout,
        concurrency=concurrency,
        per_host_delay_ms=per_host_delay_ms,
        verify_ssl=verify_ssl,
        max_bytes=max_bytes,
        allow_private=allow_private,
    )
