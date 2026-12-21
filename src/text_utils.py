"""Shared text helpers: CVE / IOC extraction, defanging, URL canonicalisation,
tokenisation and near-duplicate fingerprints. Used by several modules so that
all stages agree on what "the same CVE" or "the same URL" means."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Iterable, List, Sequence, Set
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .rust_bridge import get_cti_core

CVE_RE = re.compile(r"\bCVE[-\u2010-\u2015 ]?(\d{4})[-\u2010-\u2015 ]?(\d{4,7})\b", re.IGNORECASE)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)

TRACKING_PARAMS = {"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
                   "fbclid", "gclid", "mc_cid", "mc_eid", "ref", "rss", "feed", "_hsenc", "_hsmi", "ocid"}

# Site suffixes that syndicators append to titles ("... | SecurityWeek").
_TITLE_SUFFIX_RE = re.compile(r"\s*[|\u2013\u2014-]\s*(?:[A-Z][\w.&' ]{2,40})\s*$")

STOP_WORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have", "in", "into", "is",
    "it", "its", "of", "on", "or", "that", "the", "their", "this", "to", "was", "were", "will", "with",
    "can", "could", "may", "new", "also", "been", "after", "before", "which", "who", "what", "about",
    "over", "than", "then", "they", "them", "these", "those", "via", "not", "but", "all", "any", "more",
    "said", "says", "today", "week", "using", "used", "use", "allow", "allows", "attacker", "attackers",
    "users", "user", "versions", "version", "update", "updates", "security", "vulnerability",
    "vulnerabilities", "flaw", "flaws", "issue", "issues", "affected", "affects", "affect",
}

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNASSESSED": 0, "": 0}


def normalize_cve(cve: str) -> str:
    m = CVE_RE.search(cve or "")
    return "CVE-%s-%s" % (m.group(1), m.group(2)) if m else ""


def extract_cves(text: str) -> List[str]:
    seen: List[str] = []
    for m in CVE_RE.finditer(text or ""):
        cve = "CVE-%s-%s" % (m.group(1), m.group(2))
        if cve not in seen:
            seen.append(cve)
    return seen


def cve_list(value) -> List[str]:
    """Accept list / comma string / None and return normalised unique CVE IDs."""
    if not value:
        return []
    if isinstance(value, (list, tuple, set)):
        value = " ".join(str(v) for v in value)
    return extract_cves(str(value))


def cve_sort_key(cve: str):
    m = CVE_RE.search(cve)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def is_public_ipv4(value: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    first = int(str(ip).split(".")[0])
    if first in (0, 10, 127) or first >= 224:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
        return False
    if str(ip) == "255.255.255.255":
        return False
    return True


def extract_iocs(text: str, limit: int = 10) -> List[str]:
    text = refang(text or "")
    found: List[str] = []
    for regex in (SHA256_RE, MD5_RE):
        for m in regex.finditer(text):
            if m.group(0).lower() not in found:
                found.append(m.group(0).lower())
    for m in IPV4_RE.finditer(text):
        ip = m.group(0)
        # skip version-like strings such as 1.2.3.4 preceded by "version"
        prefix = text[max(0, m.start() - 12): m.start()].lower()
        if "version" in prefix or prefix.rstrip().endswith("v"):
            continue
        if is_public_ipv4(ip) and ip not in found:
            found.append(ip)
    return found[:limit]


def refang(text: str) -> str:
    return (text or "").replace("hxxp", "http").replace("[.]", ".").replace("[:]", ":")


def defang(value: str) -> str:
    if not value:
        return ""
    out = re.sub(r"(?i)\bhttp(s?)://", lambda m: "hxxp%s://" % m.group(1), str(value))
    if IPV4_RE.fullmatch(value.strip()) or re.search(r"[a-z0-9-]+\.[a-z]{2,}", out, re.IGNORECASE):
        if not (SHA256_RE.fullmatch(value.strip()) or MD5_RE.fullmatch(value.strip())):
            out = re.sub(r"(?<!\[)\.(?!\])", "[.]", out)
    return out


def _py_canonical_url(url: str) -> str:
    """Pure-Python canonical URL implementation."""
    if not url:
        return ""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return url.strip().lower()
    host = (parts.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if host.startswith("amp."):
        host = host[4:]
    path = re.sub(r"/amp/?$", "/", parts.path or "/")
    path = path.rstrip("/") or "/"
    query = urlencode(sorted((k, v) for k, v in parse_qsl(parts.query) if k.lower() not in TRACKING_PARAMS))
    return urlunsplit(("https", host, path, query, ""))


def canonical_url(url: str) -> str:
    """Canonicalise a URL for duplicate detection (scheme/host case, www, tracking params,
    fragments, trailing slash, AMP paths)."""
    core = get_cti_core()
    if core is not None:
        return core.canonical_url(url or "")
    return _py_canonical_url(url)


def split_links(value) -> List[str]:
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        items = [str(v) for v in value]
    else:
        items = re.split(r"[\r\n]+|\s*;\s*", str(value))
    out: List[str] = []
    seen: Set[str] = set()
    for item in items:
        item = item.strip()
        if not item:
            continue
        key = canonical_url(item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _py_normalize_title(title: str) -> str:
    title = re.sub(r"\s+", " ", title or "").strip()
    stripped = _TITLE_SUFFIX_RE.sub("", title)
    return stripped if len(stripped) >= 15 else title


def normalize_title(title: str) -> str:
    core = get_cti_core()
    if core is not None:
        return core.normalize_title(title or "")
    return _py_normalize_title(title)


def _py_tokenize(text: str, drop_stop_words: bool = True) -> List[str]:
    tokens = re.findall(r"cve-\d{4}-\d+|[a-z0-9][a-z0-9._+-]*[a-z0-9]|[a-z0-9]", (text or "").lower())
    if drop_stop_words:
        tokens = [t for t in tokens if t not in STOP_WORDS and len(t) > 1]
    return tokens


def tokenize(text: str, drop_stop_words: bool = True) -> List[str]:
    core = get_cti_core()
    if core is not None:
        return list(core.tokenize(text or "", bool(drop_stop_words)))
    return _py_tokenize(text, drop_stop_words=drop_stop_words)


def jaccard(a: Iterable, b: Iterable) -> float:
    sa, sb = set(a), set(b)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def _py_simhash(text: str, bits: int = 64) -> int:
    tokens = _py_tokenize(text)
    if len(tokens) < 3:
        shingles = tokens
    else:
        shingles = [" ".join(tokens[i:i + 3]) for i in range(len(tokens) - 2)]
    if not shingles:
        return 0
    vector = [0] * bits
    for sh in shingles:
        h = int(hashlib.md5(sh.encode("utf-8"), usedforsecurity=False).hexdigest()[:16], 16)
        for i in range(bits):
            vector[i] += 1 if (h >> i) & 1 else -1
    out = 0
    for i, v in enumerate(vector):
        if v > 0:
            out |= 1 << i
    return out


def simhash(text: str, bits: int = 64) -> int:
    """64-bit SimHash over word 3-shingles; near-identical syndicated copies differ by few bits."""
    core = get_cti_core()
    if core is not None and bits == 64:
        return int(core.simhash(text or "", 64))
    return _py_simhash(text, bits=bits)


def _py_hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


def hamming(a: int, b: int) -> int:
    core = get_cti_core()
    if core is not None and 0 <= a < (1 << 64) and 0 <= b < (1 << 64):
        return int(core.hamming(int(a), int(b)))
    return _py_hamming(a, b)


def max_severity(values: Sequence[str]) -> str:
    best = ""
    for v in values:
        v = (v or "").strip().upper()
        if SEVERITY_ORDER.get(v, 0) > SEVERITY_ORDER.get(best, 0):
            best = v
    return best or (values[0].strip().upper() if values and values[0] else "")


def severity_from_score(score) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return ""
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0:
        return "LOW"
    return ""


def _py_split_sentences(text: str) -> List[str]:
    text = re.sub(r"\s+", " ", text or "").strip()
    if not text:
        return []
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])", text)
    return [p.strip() for p in parts if p.strip()]


def split_sentences(text: str) -> List[str]:
    core = get_cti_core()
    if core is not None:
        return list(core.split_sentences(text or ""))
    return _py_split_sentences(text)


def _py_unique_sentences(sentences, threshold: float = 0.85):
    out, seen = [], []
    for sentence in sentences:
        toks = set(_py_tokenize(sentence, drop_stop_words=False))
        if not toks:
            continue
        if any(jaccard(toks, t) >= threshold for t in seen):
            continue
        seen.append(toks)
        out.append(sentence)
    return out


def unique_sentences(sentences, threshold: float = 0.85):
    """Drop repeated / near-identical sentences (feeds often repeat the summary inside the body)."""
    core = get_cti_core()
    if core is not None:
        return list(core.unique_sentences([str(s or "") for s in sentences], float(threshold)))
    return _py_unique_sentences(sentences, threshold=threshold)


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()
