"""AI triage, translation, duplicate adjudication, merged summarisation and detailed-report
generation, with a deterministic rule-based fallback when no LLM is available."""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from typing import Any, Dict, List, Optional

import requests
from requests.adapters import HTTPAdapter
import urllib3

from .ai_gateway import AIConfigView, scrub_confidential_text
from .text_utils import (
    SEVERITY_ORDER,
    canonical_url,
    cve_list,
    extract_cves,
    extract_iocs,
    normalize_title,
    severity_from_score,
    sha256_text,
    split_sentences,
    unique_sentences,
)

logger = logging.getLogger(__name__)

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
OPENAI_URL = "https://api.openai.com/v1/chat/completions"
GEMINI_429_RETRY_DELAY_SECONDS = 8
GEMINI_429_MAX_RETRIES = 2
GEMINI_MAX_CONSECUTIVE_429 = 3
SEVERITY_DEFAULT_SCORES = {"CRITICAL": "9.8 (Base)", "HIGH": "8.2 (Base)", "MEDIUM": "5.5 (Base)", "LOW": "3.5 (Base)"}
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
ADVISORY_TYPES = ("Actionable", "Patching", "Information")

PLACEHOLDER_VALUES = {
    "na", "n/a", "none", "unknown", "see vendor advisory", "see vendor bulletin", "check vendor bulletin",
    "not specified", "not available", "", "-", "tbd",
}

# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------
def limit_summary_words(text: str, limit: int = 500) -> str:
    words = (text or "").split()
    if len(words) <= limit:
        return (text or "").strip()
    clipped = " ".join(words[:limit])
    last_stop = max(clipped.rfind(". "), clipped.rfind(".\n"))
    if last_stop > len(clipped) * 0.6:
        clipped = clipped[: last_stop + 1]
    return clipped.rstrip() + ("" if clipped.endswith(".") else " …")


_CVSS_PATTERNS = [
    re.compile(r"cvss(?:\s*v?\d(?:\.\d)?)?\s*(?:base\s*)?score\s*(?:of|is|:|=|was)?\s*(\d{1,2}(?:\.\d)?)", re.I),
    re.compile(r"cvss(?:\s*v?\d(?:\.\d)?)?\s*[:=]\s*(\d{1,2}(?:\.\d)?)(?!\s*/\s*AV)", re.I),
    re.compile(r"(\d{1,2}\.\d)\s*(?:/\s*10(?:\.0)?)?\s*(?:on the\s*)?cvss", re.I),
    re.compile(r"cvss[^.\n]{0,40}?\b(\d{1,2}\.\d)\b", re.I),
    re.compile(r"(?:severity|risk)\s*(?:rating|score)?\s*(?:of)?\s*(\d{1,2}\.\d)\s*(?:/|out of)\s*10", re.I),
]


def extract_cvss_score(text: str) -> Optional[float]:
    for pattern in _CVSS_PATTERNS:
        for match in pattern.finditer(text or ""):
            try:
                value = float(match.group(1))
            except (TypeError, ValueError):
                continue
            if 0.0 < value <= 10.0:
                return value
    return None


def parse_score(value) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    m = re.search(r"\d{1,2}(?:\.\d+)?", str(value))
    if not m:
        return None
    v = float(m.group(0))
    return v if 0 <= v <= 10 else None


def _strip_json_fences(text: str) -> str:
    text = (text or "").strip()
    text = re.sub(r"^```(?:json)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    return text.strip()


def _parse_json(text: str) -> Optional[Dict]:
    try:
        data = json.loads(_strip_json_fences(text))
        return data if isinstance(data, dict) else None
    except (json.JSONDecodeError, TypeError):
        m = re.search(r"\{.*\}", text or "", re.S)
        if m:
            try:
                data = json.loads(m.group(0))
                return data if isinstance(data, dict) else None
            except json.JSONDecodeError:
                return None
    return None


# ---------------------------------------------------------------------------
# Text sanitisation
# ---------------------------------------------------------------------------
_SCRIPT_NOISE_RE = re.compile(r"<(script|style|noscript|template)\b[^>]*>.*?</\1\s*>", re.I | re.S)
_YT_NOISE_RE = re.compile(r"^.*(?:ytcfg|yterr|unhandledErrorMessages).*$", re.M)

_CLAIM_PATTERNS = {
    "rce": r"remote code execution|\brce\b|arbitrary code execution|execute arbitrary code",
    "dos": r"denial[- ]of[- ]service|\bdos\b",
    "privilege_escalation": r"privilege escalation|escalate (?:their )?privileges|elevat\w* (?:of )?privileges?",
    "auth_bypass": r"authentication bypass|bypass (?:the )?authentication|auth(?:entication)? bypass",
    "sql_injection": r"sql injection|\bsqli\b",
    "command_injection": r"command injection",
    "code_injection": r"code injection",
    "information_disclosure": r"information disclosure|disclos\w+ (?:of )?sensitive information|information leak",
}

_NON_ACTIONABLE_RULES = [
    (r"\b(?:chrome|browser|edge|firefox)\s+(?:extension|extensions|add-?ons?|web store)\b",
     "Browser extension / add-on story, not an infrastructure advisory"),
    (r"\bgpus? (?:sit|sitting) idle\b|\bidle gpus?\b|\bdata cent(?:er|re) (?:capacity|expansion|build)",
     "GPU / data-center capacity news, not a vulnerability"),
]
_FEATURE_UPDATE_RE = re.compile(r"\b(?:new feature|launches|rolls out|now available|introduces|announces general availability|updated its)\b", re.I)
_VULN_SIGNAL_RE = re.compile(
    r"\b(?:vulnerab\w+|flaw|exploit\w*|cve-\d{4}-\d+|zero-day|0-day|security (?:update|advisory|bulletin|fix)|"
    r"patch(?:ed|es)?|bypass|injection|overflow|rce|denial of service|malware|ransomware|backdoor|breach|compromise)\b",
    re.I,
)
_STRONG_VULN_RE = re.compile(
    r"\b(?:exploit\w*|flaws?|zero-day|0-day|patch(?:ed|es)|security (?:update|advisory|bulletin|fix)|bypass|"
    r"injection|overflow|rce|remote code execution|denial of service|privilege escalation|malware|ransomware|backdoor|"
    r"vulnerabilit(?:y|ies) (?:in|affecting|allows?|could|was|has been|tracked)|(?:critical|high|severe)[- ]severity)\b",
    re.I,
)
_UNIT_RE = re.compile(r"\b\d+(?:\.\d+)?\s*(?:ghz|mhz|gb|mb|tb|kb|cores?|%|percent)\b", re.I)
_VERSION_SENTENCE_RE = re.compile(
    r"(?:\bversions?\b|\bprior to\b|\bbefore\b|\bthrough\b|\bearlier\b|\bup to\b|\bfixed in\b|\b<=?\s*)"
    r"[^.]{0,80}?\b\d+\.\d+(?:\.\d+)*[a-z]?\b|\b\d+\.\d+(?:\.\d+)+\b",
    re.I,
)
_DIGEST_RE = re.compile(
    r"\b(?:week in review|weekly (?:roundup|recap|digest|newsletter)|this week in|roundup|recap|newsletter|"
    r"digest|top \d+ (?:vulnerabilities|stories))\b",
    re.I,
)
_EXPLOITED_RE = re.compile(
    r"\b(?:actively exploited|exploited in the wild|under active exploitation|in-the-wild exploitation|"
    r"known exploited|zero-day attacks?|exploitation attempts|mass exploitation|threat actors? (?:are )?exploit\w*|"
    r"ransomware|campaign|botnet|backdoor|malware|indicators of compromise|iocs?)\b",
    re.I,
)
_PATCH_RE = re.compile(
    r"\b(?:patch(?:es|ed)?|security update|fixed in|upgrade to|update to|hotfix|security advisory|bulletin|psirt|"
    r"released fixes|addresses|remediat\w+)\b",
    re.I,
)


def _clean_source_content(text: str) -> str:
    text = _SCRIPT_NOISE_RE.sub(" ", text or "")
    text = re.sub(r"</?(?:p|div|br|li)\b[^>]*>", "\n", text, flags=re.I)
    text = _YT_NOISE_RE.sub(" ", text)
    text = re.sub(r"[ \t]+", " ", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def _reject_non_actionable_context(title: str, content: str, matched_app: str = "") -> str:
    """Return a rejection reason, or '' when the item looks like a genuine advisory."""
    combined = "%s\n%s" % (title or "", content or "")
    has_cve = bool(extract_cves(combined))
    for pattern, reason in _NON_ACTIONABLE_RULES:
        if re.search(pattern, title or "", re.I) or (not has_cve and re.search(pattern, combined, re.I)):
            return reason
    # Feature-launch headline with no CVE and no strong vulnerability claim (the bare word
    # "vulnerability" in "vulnerability dashboards" is not enough).
    if _FEATURE_UPDATE_RE.search(title or "") and not has_cve and not _STRONG_VULN_RE.search(combined):
        return "Feature / product update without CVE or vulnerability signal"
    if not _VULN_SIGNAL_RE.search(combined):
        if _FEATURE_UPDATE_RE.search(combined):
            return "Feature / product update without CVE or vulnerability signal"
        return "No vulnerability or threat signal in source text"
    if matched_app:
        # Incidental mention: app appears only once in a long body with no security sentence near it.
        app_re = re.compile(re.escape(matched_app.split(" - ")[-1]), re.I)
        mentions = list(app_re.finditer(combined))
        if mentions and not app_re.search(title or "") and len(combined) > 1500 and len(mentions) == 1:
            m = mentions[0]
            window = combined[max(0, m.start() - 250): m.end() + 250]
            if not _VULN_SIGNAL_RE.search(window):
                return "Incidental application mention, unrelated to the reported vulnerability"
    return ""


def _sanitize_generated_security_text(generated: str, source_text: str) -> str:
    """Drop sentences that assert a vulnerability class the source never mentions."""
    if not generated:
        return ""
    source = (source_text or "").lower()
    absent = [name for name, pat in _CLAIM_PATTERNS.items() if not re.search(pat, source, re.I)]
    if not absent:
        return generated.strip()
    kept = []
    for sentence in split_sentences(generated):
        if any(re.search(_CLAIM_PATTERNS[name], sentence, re.I) for name in absent):
            continue
        kept.append(sentence)
    return " ".join(kept).strip()


def _is_placeholder(value) -> bool:
    if value is None:
        return True
    if isinstance(value, (list, tuple)):
        return all(_is_placeholder(v) for v in value) if value else True
    return str(value).strip().strip(".").casefold() in PLACEHOLDER_VALUES


_ATTACK_SCENARIO_RE = re.compile(
    r"\b(?:attack\w*\s+can|threat\s+actor|exploit\w*|sending\s+(?:a\s+)?crafted|crafted\s+(?:request|packet|payload|file|input)|"
    r"unauthenticated|remote(?:ly)?\s+(?:execute|trigger|exploit)|phishing|man-in-the-middle|mitm|"
    r"adjacent\s+network|local\s+access|social\s+engineering|supply[- ]chain|lateral\s+movement|"
    r"privilege\s+escalation|bypass\w*\s+auth|inject\w*|deserializ\w+|path\s+traversal|buffer\s+overflow)\b",
    re.IGNORECASE,
)


def _extract_attack_scenarios(text: str, limit: int = 4) -> List[str]:
    out: List[str] = []
    for sentence in split_sentences(text):
        if len(sentence) > 450:
            continue
        if _ATTACK_SCENARIO_RE.search(sentence) and sentence not in out:
            out.append(sentence)
        if len(out) >= limit:
            break
    return out


def _format_numbered_recommendations(items: List[str], limit: int = 8) -> str:
    clean: List[str] = []
    for item in items:
        s = re.sub(r"^\s*(?:\d+[.)]\s*|[-*\u2022]\s*)", "", str(item or "")).strip()
        if s and s not in clean:
            clean.append(s)
        if len(clean) >= limit:
            break
    return "\n".join("%d. %s" % (i + 1, s) for i, s in enumerate(clean))


def _extract_affected_details(text: str, limit: int = 4) -> List[str]:
    out: List[str] = []
    for sentence in split_sentences(text):
        if len(sentence) > 400:
            continue
        if not _VERSION_SENTENCE_RE.search(sentence):
            continue
        if _UNIT_RE.search(sentence):
            continue
        if re.search(r"\bcvss\b", sentence, re.I) and not re.search(r"\bversions?\b|prior to|before|fixed in", sentence, re.I):
            continue
        if sentence not in out:
            out.append(sentence)
        if len(out) >= limit:
            break
    return out


def _get_affected_details(value, source_text: str) -> str:
    if not _is_placeholder(value):
        if isinstance(value, (list, tuple)):
            return "; ".join(str(v).strip() for v in value if not _is_placeholder(v))
        return str(value).strip()
    return " ".join(_extract_affected_details(source_text))


def _looks_non_english(text: str) -> bool:
    sample = (text or "")[:1500]
    letters = [c for c in sample if c.isalpha()]
    if len(letters) < 20:
        return False
    non_ascii = sum(1 for c in letters if ord(c) > 0x24F)
    return non_ascii / len(letters) > 0.3


def is_newsletter_digest(title: str, content: str = "") -> bool:
    if _DIGEST_RE.search(title or ""):
        return True
    return len(extract_cves(content or "")) >= 12 and bool(_DIGEST_RE.search((content or "")[:600]))


def classify_advisory_type(title: str, content: str, known_exploited: bool = False, has_iocs: bool = False) -> str:
    text = "%s\n%s" % (title or "", content or "")
    if is_newsletter_digest(title, content):
        return "Information"
    if known_exploited or has_iocs or _EXPLOITED_RE.search(text):
        return "Actionable"
    if extract_cves(text) or _PATCH_RE.search(text):
        return "Patching"
    return "Information"


def normalize_advisory_type(value: str, default: str = "Patching") -> str:
    v = (value or "").strip().title()
    return v if v in ADVISORY_TYPES else default


# ---------------------------------------------------------------------------
# Evaluator
# ---------------------------------------------------------------------------
DETAILED_REPORT_STRING_FIELDS = (
    "threat_actors", "why_it_matters", "scope_note", "severity", "confidence", "ioc_limitations",
    "content_pattern", "attack_mapping_note", "detection_summary", "yara_content", "sigma_content",
    "tooling_notes", "controls_intro",
)
DETAILED_REPORT_LIST_FIELDS = (
    "summary_points", "products", "versions", "cves", "user_agents", "hunt_tools", "iocs", "ttps",
    "hunt_enterprise", "hunt_technical", "tooling_checks", "compensating_controls", "secops_instructions",
    "incident_response", "immediate_actions", "short_term_actions", "source_limitations",
)
DETAILED_REPORT_FIELDS = DETAILED_REPORT_STRING_FIELDS + DETAILED_REPORT_LIST_FIELDS
MAX_LIST_ITEMS = 12


class SecurityAIEvaluator:
    def __init__(self, config=None, session: Optional[requests.Session] = None, allow_openai: bool = False,
                 cache_db=None):
        ai_cfg = AIConfigView.from_config(config)
        self.ai_config = ai_cfg  # Never retains workspace paths or asset registry config
        get = ai_cfg.get
        self.gemini_key = str(get("gemini", "api_key", default="") or "").strip()
        self.gemini_model = get("gemini", "model", default="gemini-3.5-flash-lite")
        self.triage_model = str(get("gemini", "triage_model", default="") or "").strip() or self.gemini_model
        self.report_model = str(get("gemini", "report_model", default="") or "").strip() or self.gemini_model
        self.triage_batch_size = max(1, int(get("gemini", "triage_batch_size", default=5) or 5))
        self.cache_db = cache_db
        self.verify_ssl = bool(get("gemini", "verify_ssl", default=True))
        self.use_fallback = bool(get("gemini", "use_fallback_if_missing", default=True))
        rpm = get("gemini", "requests_per_minute", default=12) or 12
        self.min_interval = 60.0 / max(float(rpm), 0.1)
        self.openai_key = str(get("openai", "api_key", default="") or "").strip()
        self.openai_model = get("openai", "model", default="gpt-4o-mini")
        self.openai_enabled = bool(allow_openai and get("openai", "enabled", default=False) is True and self.openai_key)
        self._custom_session = session is not None
        self.session = session or requests.Session()
        self._thread_local = threading.local()
        self.gemini_disabled = not bool(self.gemini_key)
        self.gemini_disabled_reason = "" if self.gemini_key else "no API key"
        self.retry_delay = GEMINI_429_RETRY_DELAY_SECONDS
        self._rate_lock = threading.Lock()
        self._next_allowed = 0.0
        self._state_lock = threading.Lock()
        self._consecutive_429 = 0
        self._stop_event = threading.Event()
        self.stats = {
            "gemini_calls": 0, "gemini_failures": 0, "openai_calls": 0,
            "fallback": 0, "triage_cache_hits": 0,
        }
        if not self.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # -- provider plumbing -------------------------------------------------
    @property
    def llm_available(self) -> bool:
        return (not self.gemini_disabled) or self.openai_enabled

    def _disable_gemini(self, reason: str) -> None:
        with self._state_lock:
            if not self.gemini_disabled:
                logger.warning("Gemini disabled for the rest of this run: %s", reason)
            self.gemini_disabled = True
            self.gemini_disabled_reason = reason

    def _http_session(self) -> requests.Session:
        """Return the injected test session or a thread-local pooled Session."""
        if self._custom_session:
            return self.session
        sess = getattr(self._thread_local, "session", None)
        if sess is None:
            sess = requests.Session()
            adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
            sess.mount("https://", adapter)
            sess.mount("http://", adapter)
            self._thread_local.session = sess
        return sess

    def _pace(self) -> None:
        with self._rate_lock:
            now = time.monotonic()
            wait = self._next_allowed - now
            if wait > 0:
                self._stop_event.wait(wait)
            self._next_allowed = max(now, self._next_allowed) + self.min_interval

    def _gemini_call(self, prompt: str, timeout: int = 30, model: Optional[str] = None) -> Optional[Dict]:
        if self.gemini_disabled:
            return None
        target_model = model or self.gemini_model
        url = GEMINI_URL.format(model=target_model)
        body = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
        }
        retries = 0
        while True:
            if self.gemini_disabled:
                return None
            self._pace()
            self.stats["gemini_calls"] += 1
            try:
                response = self._http_session().post(
                    url, json=body, timeout=timeout, verify=self.verify_ssl,
                    headers={"Content-Type": "application/json", "x-goog-api-key": self.gemini_key},
                )
            except requests.RequestException as exc:
                self.stats["gemini_failures"] += 1
                self._disable_gemini("request error: %s" % exc.__class__.__name__)
                return None
            if response.status_code == 429:
                self.stats["gemini_failures"] += 1
                with self._state_lock:
                    self._consecutive_429 += 1
                    too_many = self._consecutive_429 >= GEMINI_MAX_CONSECUTIVE_429
                if too_many:
                    self._disable_gemini("%d consecutive HTTP 429 responses" % GEMINI_MAX_CONSECUTIVE_429)
                    return None
                if retries >= GEMINI_429_MAX_RETRIES:
                    return None
                retries += 1
                self._stop_event.wait(self.retry_delay)
                continue
            if response.status_code == 404:
                self.stats["gemini_failures"] += 1
                self._disable_gemini("HTTP 404 (model %s not found)" % target_model)
                return None
            if response.status_code >= 400:
                self.stats["gemini_failures"] += 1
                logger.warning("Gemini HTTP %s", response.status_code)
                return None
            with self._state_lock:
                self._consecutive_429 = 0
            try:
                payload = response.json()
                parts = payload["candidates"][0]["content"]["parts"]
                text = "".join(p.get("text", "") for p in parts)
            except (ValueError, KeyError, IndexError, TypeError):
                return None
            return _parse_json(text)

    def _openai_call(self, prompt: str, timeout: int = 30) -> Optional[Dict]:
        if not self.openai_enabled:
            return None
        try:
            response = self._http_session().post(
                OPENAI_URL, timeout=timeout,
                headers={"Authorization": "Bearer %s" % self.openai_key, "Content-Type": "application/json"},
                json={
                    "model": self.openai_model, "temperature": 0.1,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": "You are a precise telecom cyber threat intelligence analyst. Reply with JSON only."},
                        {"role": "user", "content": prompt},
                    ],
                },
            )
            self.stats["openai_calls"] += 1
            if response.status_code >= 400:
                return None
            return _parse_json(response.json()["choices"][0]["message"]["content"])
        except (requests.RequestException, KeyError, IndexError, ValueError, TypeError):
            return None

    def _call_llm(self, prompt: str, timeout: int = 30, model: Optional[str] = None) -> Optional[Dict]:
        safe_prompt = scrub_confidential_text(
            prompt,
            extra_secrets=[k for k in (self.gemini_key, self.openai_key) if k],
        )
        result = self._gemini_call(safe_prompt, timeout=timeout, model=model)
        if result is None and self.openai_enabled:
            result = self._openai_call(safe_prompt, timeout=timeout)
        return result

    # -- triage ------------------------------------------------------------
    def _evaluation_prompt(self, title: str, content: str, matched_app: str = "") -> str:
        # Security invariant: matched_app from inventory.xlsx is NEVER sent to external LLMs.
        _ = matched_app
        return (
            "Triage public security news for an enterprise infrastructure team.\n"
            "Rules: 1) Translate to English if non-English, keep CVEs/products/versions/URLs verbatim; "
            "translated_title & translated_content non-empty. 2) is_actionable_vulnerability=false for browser "
            "extensions, feature launches, or business/GPU news. 3) Only cite impacts/scenarios explicitly in source; "
            "never invent CVEs or versions. 4) advisory_type: Actionable (active exploit/IOCs), "
            "Patching (fix/CVE), Information (digest/research). 5) advisory_heading: concise technical title + CVEs. "
            "6) Separate threat impact (impact_summary) from exploitation steps/vectors (attack_scenarios). "
            "7) List all affected products and exact affected versions/ranges from source. "
            "8) Provide thorough, actionable recommendations as numeric bullet points (1. ..., 2. ..., 3. ...).\n"
            "JSON keys: is_actionable_vulnerability (bool), rejection_reason, translated_title, "
            "translated_content, advisory_heading, advisory_type, severity (CRITICAL|HIGH|MEDIUM|LOW), "
            "cvss_score (num|null), affected_products, affected_versions, impact_summary (<=100w), "
            "attack_scenarios (<=120w), report_summary (<=500w), recommendation.\n\n"
            "TITLE: %s\nCONTENT:\n%s"
        ) % (title, content[:6000])

    def _batch_evaluation_prompt(self, entries: List[Dict[str, str]]) -> str:
        return (
            "Triage each security news item for a telecom infra team.\n"
            "Rules per item: 1) English translation if needed, preserving CVEs/products/versions/URLs verbatim; "
            "translated_title & translated_content non-empty. 2) is_actionable_vulnerability=false for browser "
            "extensions, feature launches, business/GPU news, or incidental app mention. 3) Only state explicit "
            "impacts/scenarios; never invent CVEs/versions. 4) advisory_type: Actionable|Patching|Information. "
            "5) advisory_heading: concise technical title + CVEs. 6) Separate impact_summary and attack_scenarios. "
            "7) Capture affected_products and exact affected_versions. 8) Format recommendation as numeric bullet points.\n"
            "Return strict JSON: {\"results\": [{\"id\": int, \"is_actionable_vulnerability\": bool, "
            "\"rejection_reason\": str, \"translated_title\": str, \"translated_content\": str, "
            "\"advisory_heading\": str, \"advisory_type\": str, \"severity\": \"CRITICAL|HIGH|MEDIUM|LOW\", "
            "\"cvss_score\": num|null, \"affected_products\": str, \"affected_versions\": str, "
            "\"impact_summary\": str, \"attack_scenarios\": str, \"report_summary\": str, \"recommendation\": str}]}\n\n"
            "ITEMS:\n%s"
        ) % json.dumps(entries, ensure_ascii=False)

    def _postprocess_llm_triage(
        self, advisory: Dict, matched_app: str, llm: Dict, source_text: str, base: Dict
    ) -> Dict:
        translated_title = str(llm.get("translated_title") or "").strip()
        translated_content = str(llm.get("translated_content") or "").strip()
        if not translated_title or not translated_content:
            translated_title = translated_title or base["translated_title"]
            translated_content = translated_content or base["translated_content"]
        translated_source = source_text + "\n" + translated_title + "\n" + translated_content
        severity = str(llm.get("severity") or "").upper().strip()
        if severity not in VALID_SEVERITIES:
            severity = base["severity"]
        score = parse_score(llm.get("cvss_score"))
        if score is None:
            score = extract_cvss_score(translated_source)
        cvss_value: Any = score if score is not None else SEVERITY_DEFAULT_SCORES[severity]
        heading = str(llm.get("advisory_heading") or "").strip() or base["advisory_heading"]
        heading = self._ensure_heading_cves(heading, translated_source)
        impact = _sanitize_generated_security_text(str(llm.get("impact_summary") or ""), translated_source) or base["impact_summary"]
        attack_scenarios = _sanitize_generated_security_text(
            str(llm.get("attack_scenarios") or ""), translated_source
        ) or base.get("attack_scenarios", "")
        report_summary = _sanitize_generated_security_text(str(llm.get("report_summary") or ""), translated_source)
        raw_reco = _sanitize_generated_security_text(str(llm.get("recommendation") or ""), translated_source)
        reco_lines = [s for s in re.split(r"\n+|(?<=[.!?])\s+(?=\d+[.)]\s*)", raw_reco) if s.strip()] if raw_reco else []
        recommendation = _format_numbered_recommendations(reco_lines) if reco_lines else base["recommendation"]
        advisory_type = normalize_advisory_type(llm.get("advisory_type"), base["advisory_type"])
        if base["advisory_type"] == "Actionable" and advisory_type != "Information":
            advisory_type = "Actionable"
        return {
            "is_actionable_vulnerability": bool(llm.get("is_actionable_vulnerability", True)),
            "rejection_reason": str(llm.get("rejection_reason") or ""),
            "translated_title": translated_title,
            "translated_content": translated_content,
            "advisory_heading": heading,
            "advisory_type": advisory_type,
            "severity": severity,
            "cvss_score": cvss_value,
            "cvss_source": "llm/source" if score is not None else "severity-default",
            "affected_products": _get_affected_details(llm.get("affected_products"), "") or base["affected_products"],
            "affected_versions": _get_affected_details(llm.get("affected_versions"), translated_source),
            "impact_summary": limit_summary_words(impact, 120),
            "attack_scenarios": limit_summary_words(attack_scenarios, 140),
            "report_summary": limit_summary_words(report_summary or base["report_summary"], 500),
            "recommendation": recommendation,
            "cve_details": ", ".join(extract_cves(translated_source)),
            "evaluated_by": "llm",
        }

    def _triage_cache_coords(self, advisory: Dict, source_text: str, matched_app: str) -> tuple[str, str]:
        canon = canonical_url(advisory.get("link") or "")
        c_hash = sha256_text("%s\n%s" % (matched_app or "", source_text))[:32]
        return canon, c_hash

    def evaluate_advisory(self, advisory: Dict, matched_app: str = "") -> Dict:
        title = normalize_title(advisory.get("title") or "")
        content = _clean_source_content(advisory.get("content") or "")
        source_text = "%s\n%s" % (title, content)
        rejection = _reject_non_actionable_context(title, content, matched_app)
        if rejection:
            result = self._rule_based_fallback(advisory, matched_app)
            result.update(is_actionable_vulnerability=False, rejection_reason=rejection, evaluated_by="pre-filter")
            return result

        canon, c_hash = self._triage_cache_coords(advisory, source_text, matched_app)
        if self.cache_db is not None:
            cached = self.cache_db.get_triage_cache(canon, c_hash)
            if cached:
                self.stats["triage_cache_hits"] += 1
                return cached

        llm = self._call_llm(
            self._evaluation_prompt(title, content, matched_app),
            model=self.triage_model,
        ) if self.llm_available else None
        if not llm:
            self.stats["fallback"] += 1
            return self._rule_based_fallback(advisory, matched_app)
        base = self._rule_based_fallback(advisory, matched_app)
        out = self._postprocess_llm_triage(advisory, matched_app, llm, source_text, base)
        if self.cache_db is not None:
            self.cache_db.set_triage_cache(canon, c_hash, out)
        return out

    def evaluate_batch(self, items: List[tuple[Dict, str]], batch_size: Optional[int] = None) -> List[Dict]:
        """Triage multiple (advisory, matched_app) items with pre-filtering, cache reuse, and LLM batching."""
        bs = max(1, int(batch_size or self.triage_batch_size))
        results: List[Optional[Dict]] = [None] * len(items)
        pending: List[Dict[str, Any]] = []

        for idx, (advisory, matched_app) in enumerate(items):
            title = normalize_title(advisory.get("title") or "")
            content = _clean_source_content(advisory.get("content") or "")
            source_text = "%s\n%s" % (title, content)
            rejection = _reject_non_actionable_context(title, content, matched_app)
            if rejection:
                res = self._rule_based_fallback(advisory, matched_app)
                res.update(is_actionable_vulnerability=False, rejection_reason=rejection, evaluated_by="pre-filter")
                results[idx] = res
                continue
            canon, c_hash = self._triage_cache_coords(advisory, source_text, matched_app)
            if self.cache_db is not None:
                cached = self.cache_db.get_triage_cache(canon, c_hash)
                if cached:
                    self.stats["triage_cache_hits"] += 1
                    results[idx] = cached
                    continue
            if not self.llm_available:
                self.stats["fallback"] += 1
                results[idx] = self._rule_based_fallback(advisory, matched_app)
                continue
            pending.append({
                "idx": idx,
                "advisory": advisory,
                "matched_app": matched_app,
                "title": title,
                "content": content,
                "source_text": source_text,
                "canon": canon,
                "c_hash": c_hash,
            })

        if bs <= 1 or len(pending) <= 1:
            for item in pending:
                results[item["idx"]] = self.evaluate_advisory(item["advisory"], item["matched_app"])
            return [r for r in results if r is not None]

        for start in range(0, len(pending), bs):
            chunk = pending[start:start + bs]
            if len(chunk) == 1 or not self.llm_available:
                for item in chunk:
                    results[item["idx"]] = self.evaluate_advisory(item["advisory"], item["matched_app"])
                continue
            entries = [
                {
                    "id": i,
                    "title": it["title"],
                    "content": it["content"][:4000],
                }
                for i, it in enumerate(chunk)
            ]
            raw = self._call_llm(self._batch_evaluation_prompt(entries), timeout=45, model=self.triage_model)
            rows_by_id: Dict[int, Dict] = {}
            if isinstance(raw, dict) and isinstance(raw.get("results"), list):
                for entry in raw["results"]:
                    if isinstance(entry, dict) and entry.get("id") is not None:
                        try:
                            rows_by_id[int(entry["id"])] = entry
                        except (TypeError, ValueError):
                            pass
            for i, it in enumerate(chunk):
                llm_row = rows_by_id.get(i)
                if llm_row:
                    base = self._rule_based_fallback(it["advisory"], it["matched_app"])
                    out = self._postprocess_llm_triage(
                        it["advisory"], it["matched_app"], llm_row, it["source_text"], base
                    )
                    if self.cache_db is not None:
                        self.cache_db.set_triage_cache(it["canon"], it["c_hash"], out)
                    results[it["idx"]] = out
                else:
                    results[it["idx"]] = self.evaluate_advisory(it["advisory"], it["matched_app"])

        return [r for r in results if r is not None]

    @staticmethod
    def _ensure_heading_cves(heading: str, source_text: str) -> str:
        cves = extract_cves(source_text)
        present = extract_cves(heading)
        missing = [c for c in cves if c not in present][: max(0, 3 - len(present))]
        if missing and len(heading) < 160:
            heading = "%s (%s)" % (heading.rstrip(" ."), ", ".join(missing))
        return heading

    # -- deterministic fallback -------------------------------------------
    def _rule_based_fallback(self, advisory: Dict, matched_app: str = "") -> Dict:
        title = normalize_title(advisory.get("title") or "")
        content = _clean_source_content(advisory.get("content") or "")
        text = "%s\n%s" % (title, content)
        cves = extract_cves(text)
        score = extract_cvss_score(text)
        lower = text.lower()
        if score is not None:
            severity = severity_from_score(score)
        elif re.search(r"\bcritical\b|actively exploited|exploited in the wild|zero-day|unauthenticated remote code", lower):
            severity = "CRITICAL" if re.search(r"remote code execution|\brce\b|unauthenticated", lower) else "HIGH"
        elif re.search(r"\bhigh[- ]severity\b|severity[:\s]+high\b|rated high\b|remote code execution|privilege escalation|authentication bypass", lower):
            severity = "HIGH"
        elif re.search(r"\blow[- ]severity\b|severity[:\s]+low\b|rated low\b", lower) and not cves:
            severity = "LOW"
        else:
            severity = "MEDIUM"
        rejection = _reject_non_actionable_context(title, content, matched_app)
        sentences = unique_sentences(split_sentences(content))
        impact_sentences = [s for s in sentences if _VULN_SIGNAL_RE.search(s) and len(s) < 450][:4]
        impact = " ".join(impact_sentences) or (sentences[0] if sentences else title)
        attack_scenarios = " ".join(_extract_attack_scenarios(content, 4))
        reco = [s for s in sentences if re.search(r"\b(?:update|upgrade|patch|apply|mitigat\w*|workaround|disable|restrict|fixed in|monitor|audit|rotate|block)\b", s, re.I) and len(s) < 400][:6]
        heading = self._ensure_heading_cves(title, text)
        affected = [s for s in _extract_affected_details(content, 4)]
        products = matched_app or ""
        if _looks_non_english(text):
            translation_note = "[Original language retained — LLM translation unavailable] "
        else:
            translation_note = ""
        if reco:
            recommendation_text = _format_numbered_recommendations(reco)
        else:
            target_label = matched_app or "the affected component"
            recommendation_text = _format_numbered_recommendations([
                "Verify whether %s is deployed in your environment and identify exact running versions." % target_label,
                "Review the vendor security advisory to confirm affected versions and fixed release availability.",
                "Apply the vendor-recommended security patch or upgrade following change-management testing.",
                "If immediate patching is not feasible, implement vendor mitigations or restrict network exposure to %s." % target_label,
            ])
        return {
            "is_actionable_vulnerability": not bool(rejection),
            "rejection_reason": rejection,
            "translated_title": title,
            "translated_content": (translation_note + content).strip() or title,
            "advisory_heading": heading,
            "advisory_type": classify_advisory_type(title, content, has_iocs=bool(extract_iocs(content, 1))),
            "severity": severity,
            "cvss_score": score if score is not None else SEVERITY_DEFAULT_SCORES[severity],
            "cvss_source": "source" if score is not None else "severity-default",
            "affected_products": products,
            "affected_versions": "; ".join(affected),
            "impact_summary": limit_summary_words(impact, 120),
            "attack_scenarios": limit_summary_words(attack_scenarios, 140),
            "report_summary": limit_summary_words(" ".join(s for s in sentences if len(s) < 600), 500),
            "recommendation": recommendation_text,
            "cve_details": ", ".join(cves),
            "evaluated_by": "rules",
        }

    # -- duplicate adjudication -------------------------------------------
    @staticmethod
    def _pair_view(record: Dict) -> Dict:
        # Never leak internal inventory matched_app_name / matched_vendor into LLM prompts
        return {
            "heading": record.get("advisory_heading") or record.get("title", ""),
            "source": record.get("source_name", ""),
            "published": record.get("published_date") or record.get("published_timestamp", ""),
            "cves": cve_list(record.get("cve_details")),
            "products": record.get("affected_products", ""),
            "versions": record.get("affected_versions", ""),
            "impact": record.get("impact_summary", ""),
            "summary": (record.get("report_summary") or record.get("content") or "")[:2500],
        }

    def adjudicate_duplicate_pair(self, left: Dict, right: Dict) -> Optional[Dict]:
        if not self.llm_available:
            return None
        prompt = (
            "Decide whether two security news items describe the SAME real-world event "
            "(same vulnerability/campaign at the same lifecycle stage).\n"
            "Never merge different lifecycle stages of one CVE: initial disclosure vs. active exploitation vs. "
            "patch release are separate events. Different source publication timestamps alone are not a conflict.\n"
            "Return strict JSON: {\"same_event\": bool, \"confidence\": number 0..1, \"reason\": str, \"conflicts\": [str]}\n\n"
            "ITEM A: %s\n\nITEM B: %s"
        ) % (json.dumps(self._pair_view(left), default=str), json.dumps(self._pair_view(right), default=str))
        result = self._call_llm(prompt, model=self.triage_model)
        if not result or "same_event" not in result:
            return None
        try:
            confidence = float(result.get("confidence", 0.0))
        except (TypeError, ValueError):
            confidence = 0.0
        conflicts = result.get("conflicts") or []
        if not isinstance(conflicts, list):
            conflicts = [str(conflicts)]
        return {
            "same_event": bool(result.get("same_event")),
            "confidence": max(0.0, min(1.0, confidence)),
            "reason": str(result.get("reason") or "")[:500],
            "conflicts": [str(c) for c in conflicts][:10],
        }

    # -- merged summarisation ---------------------------------------------
    def summarize_merged_advisory(self, record: Dict) -> Optional[Dict]:
        if not self.llm_available:
            return None
        sources = record.get("source_references") or []
        material = "\n\n".join(
            "[%s | %s]\n%s" % (s.get("source_name", ""), s.get("published", ""), (s.get("content") or s.get("title", ""))[:3000])
            for s in sources
        ) or (record.get("source_content") or "")[:9000]
        prompt = (
            "Merge these reports of ONE security event into a single advisory. Preserve conflicting facts "
            "(versions, severity, scores) and list them in 'conflicts'; do not treat differing source publication "
            "timestamps as event-date conflicts. Only state impacts present in the sources.\n"
            "Return strict JSON with keys: impact_summary, report_summary (<=500 words), recommendation, "
            "affected_products, affected_versions, severity (CRITICAL|HIGH|MEDIUM|LOW), cve_details (list), iocs (list), "
            "conflicts (list).\n\nHEADING: %s\n\nSOURCES:\n%s"
        ) % (record.get("advisory_heading", ""), material[:12000])
        result = self._call_llm(prompt, timeout=45, model=self.report_model)
        if not result:
            return None
        source_text = material + "\n" + record.get("advisory_heading", "")
        out: Dict[str, Any] = {}
        for key in ("impact_summary", "report_summary", "recommendation"):
            if result.get(key):
                out[key] = _sanitize_generated_security_text(str(result[key]), source_text)
        if out.get("report_summary"):
            out["report_summary"] = limit_summary_words(out["report_summary"], 500)
        for key in ("affected_products", "affected_versions"):
            if not _is_placeholder(result.get(key)):
                out[key] = _get_affected_details(result.get(key), source_text)
        sev = str(result.get("severity") or "").upper()
        if sev in VALID_SEVERITIES:
            out["severity"] = sev
        cves = [c for c in cve_list(result.get("cve_details")) if c in source_text.upper()]
        if cves:
            out["cve_details"] = cves
        if isinstance(result.get("iocs"), list):
            out["iocs"] = [str(i) for i in result["iocs"] if str(i) and str(i).lower() in source_text.lower()][:20]
        if isinstance(result.get("conflicts"), list):
            out["conflicts"] = [str(c) for c in result["conflicts"]][:10]
        return out

    # -- detailed report --------------------------------------------------
    def generate_detailed_advisory_report(self, record: Dict) -> Dict:
        if not self.llm_available:
            return {}
        intel = record.get("advisory_intel") or {}
        evidence = (intel.get("full_evidence_text") or "")[:6000]
        material = evidence or ("%s\n%s" % (record.get("advisory_heading", ""), record.get("source_content") or record.get("content", "")))[:6000]
        prompt = (
            "Extract only explicitly stated MITRE ATT&CK mappings from the evidence. Return strict JSON with the "
            "single key \"ttps\", an array of objects with tactic, technique, observation, and evidence fields. "
            "Include a row only when the evidence itself explicitly names the tactic and technique ID and describes "
            "the observed behavior. Both evidence and observation must be exact quotes from the supplied text; "
            "evidence must include the tactic, technique, and behavior. Do not infer mappings from vulnerability "
            "class, CVE, CWE, impact, or likely exploit path. If there is no explicit mapping, return "
            "{\"ttps\": []}.\n\nEVIDENCE:\n%s"
        ) % material
        result = self._call_llm(prompt, timeout=60, model=self.report_model)
        if not result:
            return {}
        return self._validate_detailed_report(result)

    @staticmethod
    def _validate_detailed_report(result: Dict) -> Dict:
        clean: Dict[str, Any] = {}
        for key in DETAILED_REPORT_STRING_FIELDS:
            value = result.get(key)
            if isinstance(value, (list, tuple)):
                value = "\n".join(str(v) for v in value)
            if value not in (None, "") and not _is_placeholder(value):
                clean[key] = str(value).strip()
        for key in DETAILED_REPORT_LIST_FIELDS:
            value = result.get(key)
            if isinstance(value, str):
                value = [v.strip(" -•\t") for v in value.splitlines() if v.strip()]
            if isinstance(value, list):
                items = [v for v in value if v not in (None, "", {}, [])][:MAX_LIST_ITEMS]
                if items:
                    clean[key] = items
        return clean
