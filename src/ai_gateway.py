"""Isolated AI boundary: minimal AI-only config, pre-LLM DLP scrubbing, and worker/container client.

Security invariant:
    Nothing in ``ai_gateway``, ``ai_worker``, or ``ai_evaluator`` ever imports, reads, or receives
    paths to ``inventory.xlsx``, ``Global Telecom List.xlsx``, ``Vendor List.xlsx``,
    ``Team Mapping.xlsx``, ``auth.db``, or ``advisory_cache.db``.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import requests

from .net import redact_secrets

_INTERNAL_HOST_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:local|internal|corp|lan|intranet|home\.arpa)\b",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_WIN_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|\\\\[A-Za-z0-9_.-]+\\)[^\s\"'<>|]+")
_SENSITIVE_FILENAMES_RE = re.compile(
    r"\b(?:inventory\.xlsx|Global Telecom List\.xlsx|Vendor List\.xlsx|Team Mapping\.xlsx|"
    r"auth\.db|advisory_cache\.db|Unique Application Names\.xlsx)\b",
    re.IGNORECASE,
)


def _scrub_internal_ips(text: str) -> str:
    def _repl(match: re.Match) -> str:
        raw = match.group(0)
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
            return "[REDACTED_INTERNAL_IP]"
        return raw

    return _IPV4_RE.sub(_repl, text)


def scrub_confidential_text(
    text: str,
    *,
    extra_secrets: Iterable[str] = (),
    confidential_terms: Iterable[str] = (),
) -> str:
    """Scrub internal network indicators, file paths, emails, secrets, and optional confidential terms before LLM egress."""
    out = str(text or "")
    if not out:
        return ""
    out = redact_secrets(out, extra_secrets=extra_secrets)
    out = _WIN_PATH_RE.sub("[REDACTED_PATH]", out)
    out = _SENSITIVE_FILENAMES_RE.sub("[REDACTED_FILE]", out)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = _INTERNAL_HOST_RE.sub("[REDACTED_INTERNAL_HOST]", out)
    out = _scrub_internal_ips(out)
    for term in confidential_terms:
        clean = str(term or "").strip()
        if len(clean) >= 3:
            out = re.sub(r"(?<!\w)%s(?!\w)" % re.escape(clean), "[INTERNAL_ASSET]", out, flags=re.IGNORECASE)
    return out


_CRITICAL_OVERRIDE_RE = re.compile(
    r"\b(?:cisa\s+kev|known\s+exploited|actively\s+exploited|in\s+the\s+wild|zero[- ]day|0[- ]day)\b",
    re.IGNORECASE,
)


def wrap_untrusted_content(text: str) -> str:
    """Delimit untrusted external advisory text and neutralize closing-tag injection attempts."""
    cleaned = str(text or "").replace("</untrusted_advisory>", "[escaped_tag]")
    return "<untrusted_advisory>\n%s\n</untrusted_advisory>" % cleaned


def enforce_severity_guardrail(source_text: str, predicted_severity: str, cvss_score: Any = None) -> str:
    """Prevent LLM prompt injection from downgrading critical/high exploited vulnerabilities."""
    sev = str(predicted_severity or "UNASSESSED").strip().upper()
    rank = {"UNASSESSED": 0, "INFORMATIONAL": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
    floor = "UNASSESSED"
    try:
        raw = str(cvss_score or "").replace("(Base)", "").strip()
        if raw:
            score = float(raw)
            if score >= 9.0:
                floor = "CRITICAL"
            elif score >= 7.0:
                floor = "HIGH"
    except ValueError:
        pass
    if _CRITICAL_OVERRIDE_RE.search(str(source_text or "")):
        floor = "CRITICAL"
    if rank.get(floor, 0) > rank.get(sev, 0):
        return floor
    return sev


class AIConfigView:
    """Minimal read-only configuration slice containing ONLY LLM provider settings (zero workspace/asset paths)."""

    def __init__(self, gemini: Optional[Dict[str, Any]] = None, openai: Optional[Dict[str, Any]] = None):
        g = dict(gemini or {})
        o = dict(openai or {})
        self.data: Dict[str, Dict[str, Any]] = {
            "gemini": {
                "api_key": str(g.get("api_key") or ""),
                "model": str(g.get("model") or "gemini-3.5-flash-lite"),
                "triage_model": str(g.get("triage_model") or ""),
                "report_model": str(g.get("report_model") or ""),
                "triage_batch_size": int(g.get("triage_batch_size") or 5),
                "requests_per_minute": int(g.get("requests_per_minute") or 12),
                "verify_ssl": bool(g.get("verify_ssl", True)),
                "use_fallback_if_missing": bool(g.get("use_fallback_if_missing", True)),
                "isolated_worker": bool(g.get("isolated_worker", False)),
                "ai_gateway_url": str(g.get("ai_gateway_url") or ""),
            },
            "openai": {
                "api_key": str(o.get("api_key") or ""),
                "model": str(o.get("model") or "gpt-4o-mini"),
                "enabled": bool(o.get("enabled", False)),
            },
        }

    @classmethod
    def from_config(cls, config: Any) -> "AIConfigView":
        if isinstance(config, AIConfigView):
            return config
        if config is None:
            return cls()
        get = getattr(config, "get", None)
        if callable(get):
            return cls(gemini=get("gemini", default={}), openai=get("openai", default={}))
        if isinstance(config, dict):
            return cls(gemini=config.get("gemini"), openai=config.get("openai"))
        return cls()

    def get(self, *keys: str, default: Any = None) -> Any:
        if len(keys) == 1 and isinstance(keys[0], str) and "." in keys[0]:
            keys = tuple(keys[0].split("."))
        node: Any = self.data
        for key in keys:
            if isinstance(node, dict) and key in node:
                node = node[key]
            else:
                return default
        return node


def build_isolated_worker_env(ai_cfg: AIConfigView) -> Dict[str, str]:
    """Build a stripped OS environment for the isolated AI worker containing ONLY LLM credentials and runtime basics."""
    env: Dict[str, str] = {}
    for var in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "PATH", "TEMP", "TMP", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        if os.environ.get(var):
            env[var] = os.environ[var]
    g_key = str(ai_cfg.get("gemini", "api_key", default="") or "").strip()
    o_key = str(ai_cfg.get("openai", "api_key", default="") or "").strip()
    if g_key:
        env["GEMINI_API_KEY"] = g_key
    if o_key:
        env["OPENAI_API_KEY"] = o_key
    # Deliberately omit INOREADER_*, TENABLE_*, NVD_API_KEY, DATABASE_URL, LOCALAPPDATA, etc.
    return env


class IsolatedAIGatewayClient:
    """Client executing AI evaluation inside a separate zero-asset subprocess or remote container (`ai_gateway_url`).

    The host pipeline never exposes ``inventory.xlsx`` or workspace paths across this boundary.
    """

    def __init__(
        self,
        ai_cfg: AIConfigView,
        *,
        allow_openai: bool = False,
        cache_db=None,
        gateway_url: str = "",
        timeout: int = 90,
        python_exe: Optional[str] = None,
    ):
        self.ai_cfg = AIConfigView.from_config(ai_cfg)
        self.allow_openai = bool(allow_openai)
        self.cache_db = cache_db
        self.gateway_url = (
            gateway_url
            or str(self.ai_cfg.get("gemini", "ai_gateway_url", default="") or "")
            or os.environ.get("CTI_AI_GATEWAY_URL", "")
        ).strip().rstrip("/")
        self.gateway_token = os.environ.get("CTI_AI_GATEWAY_TOKEN", "").strip()
        self.timeout = int(timeout)
        self.python_exe = python_exe or sys.executable
        self.stats = {
            "gemini_calls": 0, "gemini_failures": 0, "openai_calls": 0,
            "fallback": 0, "triage_cache_hits": 0, "isolated_dispatches": 0,
        }
        self.gemini_disabled_reason = ""

    def _safe_cfg_payload(self) -> Dict[str, Any]:
        # When talking to an external container gateway, do not even ship API keys in payload if container already owns them
        g = dict(self.ai_cfg.data["gemini"])
        o = dict(self.ai_cfg.data["openai"])
        if self.gateway_url:
            g["api_key"] = ""
            o["api_key"] = ""
        return {"gemini": g, "openai": o, "allow_openai": self.allow_openai}

    def _invoke(self, op: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.stats["isolated_dispatches"] += 1
        req_body = {"op": op, "config": self._safe_cfg_payload(), "payload": payload}
        if self.gateway_url:
            headers = {"X-AI-Gateway-Token": self.gateway_token} if self.gateway_token else None
            resp = requests.post(f"{self.gateway_url}/v1/ai/{op}", json=req_body, headers=headers, timeout=self.timeout)
            resp.raise_for_status()
            out = resp.json()
        else:
            code_root = str(Path(__file__).resolve().parent.parent)
            env = build_isolated_worker_env(self.ai_cfg)
            env["PYTHONPATH"] = code_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            with tempfile.TemporaryDirectory(prefix="cti_ai_jail_") as jail_dir:
                proc = subprocess.run(
                    [self.python_exe, "-m", "src.ai_worker"],
                    input=json.dumps(req_body, ensure_ascii=False),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    cwd=jail_dir,
                    env=env,
                    timeout=self.timeout,
                    check=False,
                )
            if proc.returncode != 0:
                raise RuntimeError("Isolated AI worker failed (%s): %s" % (proc.returncode, (proc.stderr or "")[:300]))
            out = json.loads(proc.stdout)
        worker_stats = out.get("stats") or {}
        for k in ("gemini_calls", "gemini_failures", "openai_calls", "fallback"):
            self.stats[k] = self.stats.get(k, 0) + int(worker_stats.get(k, 0) or 0)
        if out.get("gemini_disabled_reason"):
            self.gemini_disabled_reason = str(out["gemini_disabled_reason"])
        return out

    def evaluate_advisory(self, advisory: Dict, matched_app: str = "") -> Dict:
        clean_adv = {
            "title": scrub_confidential_text(advisory.get("title") or ""),
            "content": scrub_confidential_text(advisory.get("content") or ""),
            "link": advisory.get("link") or "",
        }
        res = self._invoke("evaluate_advisory", {"advisory": clean_adv})
        return res["result"]

    def evaluate_batch(self, items: List[Tuple[Dict, str]], batch_size: Optional[int] = None) -> List[Dict]:
        sanitized = [
            {
                "title": scrub_confidential_text(adv.get("title") or ""),
                "content": scrub_confidential_text(adv.get("content") or ""),
                "link": adv.get("link") or "",
            }
            for adv, _ in items
        ]
        res = self._invoke("evaluate_batch", {"items": sanitized, "batch_size": batch_size})
        return list(res["results"])

    def adjudicate_duplicate_pair(self, left: Dict, right: Dict) -> Optional[Dict]:
        def _clean_pair(rec: Dict) -> Dict:
            return {
                "advisory_heading": scrub_confidential_text(rec.get("advisory_heading") or rec.get("title") or ""),
                "source_name": rec.get("source_name") or "",
                "published_date": rec.get("published_date") or rec.get("published_timestamp") or "",
                "cve_details": rec.get("cve_details") or "",
                "affected_products": scrub_confidential_text(rec.get("affected_products") or ""),
                "affected_versions": scrub_confidential_text(rec.get("affected_versions") or ""),
                "impact_summary": scrub_confidential_text(rec.get("impact_summary") or ""),
                "report_summary": scrub_confidential_text((rec.get("report_summary") or rec.get("content") or "")[:2500]),
            }

        res = self._invoke("adjudicate_pair", {"left": _clean_pair(left), "right": _clean_pair(right)})
        return res.get("result")

    def summarize_merged_advisory(self, record: Dict) -> Optional[Dict]:
        sources = [
            {
                "source_name": s.get("source_name") or "",
                "published": s.get("published") or s.get("published_date") or "",
                "title": scrub_confidential_text(s.get("title") or ""),
                "content": scrub_confidential_text((s.get("content") or "")[:3000]),
            }
            for s in (record.get("source_references") or [])
            if isinstance(s, dict)
        ]
        clean_rec = {
            "advisory_heading": scrub_confidential_text(record.get("advisory_heading") or ""),
            "source_content": scrub_confidential_text((record.get("source_content") or "")[:9000]),
            "source_references": sources,
        }
        res = self._invoke("summarize_merged", {"record": clean_rec})
        return res.get("result")

    def generate_detailed_advisory_report(self, record: Dict) -> Dict:
        intel = record.get("advisory_intel") or {}
        clean_rec = {
            "advisory_heading": scrub_confidential_text(record.get("advisory_heading") or ""),
            "source_content": scrub_confidential_text((record.get("source_content") or record.get("content") or "")[:6000]),
            "advisory_intel": {
                "full_evidence_text": scrub_confidential_text((intel.get("full_evidence_text") or "")[:6000]),
            },
        }
        res = self._invoke("detailed_report", {"record": clean_rec})
        return dict(res.get("result") or {})

    def _rule_based_fallback(self, advisory: Dict, matched_app: str = "") -> Dict:
        """Purely deterministic local fallback (zero network or LLM calls)."""
        from .ai_evaluator import SecurityAIEvaluator

        rule_cfg = AIConfigView(gemini={"api_key": ""}, openai={"api_key": "", "enabled": False})
        ev = SecurityAIEvaluator(rule_cfg, allow_openai=False, cache_db=self.cache_db)
        out = ev._rule_based_fallback(advisory, matched_app=matched_app)
        self.stats["fallback"] = self.stats.get("fallback", 0) + 1
        return out
