"""Cross-source advisory deduplication, adjudication and merging."""
from __future__ import annotations

import copy
import hashlib
import json
import logging
import math
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .rust_bridge import get_cti_core
from .text_utils import (
    SEVERITY_ORDER,
    canonical_url,
    cve_list,
    cve_sort_key,
    extract_cves,
    hamming,
    jaccard,
    max_severity,
    normalize_title,
    simhash,
    split_links,
    split_sentences,
    tokenize,
)

logger = logging.getLogger(__name__)

PENDING_DECISION = "\u2610 Pending"
SELECTED_DECISION = "\u2611 Selected"
REJECTED_DECISION = "\u2612 Rejected"
PREVIOUSLY_REPORTED = "Previously Reported"

ADVISORY_TYPE_PRIORITY = {"Actionable": 3, "Patching": 2, "Information": 1}
ROUTE_PRIORITY = {"telecom": 3, "vendor": 2, "miscellaneous": 1}

SNAPSHOT_FIELDS = (
    "article_id", "title", "link", "source_name", "published_timestamp", "scan_timestamp", "published_date",
    "advisory_heading", "advisory_type", "severity", "cvss_score", "impact_summary", "attack_scenarios", "report_summary",
    "recommendation", "cve_details", "affected_products", "affected_versions", "matched_app_name",
    "matched_vendor", "matched_app", "route", "iocs", "initial_triage", "triage_note", "translated_title",
)

_LIFECYCLE_PATTERNS = {
    "exploitation": r"\b(?:actively exploited|exploited in the wild|under (?:active )?exploitation|exploitation|"
                    r"attacks? (?:target|exploit)\w*|hackers? exploit\w*|threat actors? exploit\w*|in-the-wild|"
                    r"weaponi[sz]ed|campaign|mass[- ]exploit\w*|added to (?:cisa )?kev)\b",
    "patch": r"\b(?:patch(?:es|ed)?|fix(?:es|ed)?|security updates?|releases? (?:updates?|fixes)|hotfix|"
             r"upgrade to|fixed in)\b",
    "disclosure": r"\b(?:disclosed|discloses|discovered|researchers? (?:found|find|uncover\w*)|unpatched|"
                  r"proof[- ]of[- ]concept|\bpoc\b|details? (?:emerge|published)|zero-day disclosed)\b",
}

_VULN_CLASS_PATTERNS = {
    "rce": r"remote code execution|\brce\b|arbitrary code|execute (?:arbitrary )?(?:code|commands)|command injection",
    "dos": r"denial[- ]of[- ]service|\bdos\b|crash|reload|resource exhaustion",
    "privilege_escalation": r"privilege escalation|escalate privileges|elevat\w* privileges|gain root",
    "auth_bypass": r"authentication bypass|auth bypass|bypass (?:the )?authentication|unauthenticated access|missing authentication",
    "injection": r"sql injection|\bsqli\b|cross-site scripting|\bxss\b|\bxxe\b|ssrf|template injection",
    "information_disclosure": r"information disclosure|sensitive information|data leak|memory leak|credential (?:leak|exposure)",
}

_VERSION_RE = re.compile(r"\b\d+(?:\.\d+){1,3}[a-z]?\b|\b\d+R\d+(?:-S\d+)?\b", re.I)
_CVSS_STRIP_RE = re.compile(r"cvss[^0-9]{0,20}\d{1,2}(?:\.\d)?|\b\d{1,3}(?:\.\d+)?\s*%|\b(?:score|rated)\s*\d{1,2}\.\d\b", re.I)


# ---------------------------------------------------------------------------
# Record helpers
# ---------------------------------------------------------------------------
def make_advisory_id(anchor: str) -> str:
    return "ADV-" + hashlib.sha256(str(anchor).encode("utf-8")).hexdigest()[:20].upper()


def record_members(record: Dict) -> List[str]:
    members = record.get("member_article_ids") or []
    if isinstance(members, str):
        members = [m.strip() for m in re.split(r"[,\n]", members) if m.strip()]
    members = list(members)
    aid = str(record.get("article_id") or "").strip()
    if aid and aid not in members:
        members.insert(0, aid)
    return members


def _snapshot(record: Dict) -> Dict:
    snap = {k: copy.deepcopy(record.get(k)) for k in SNAPSHOT_FIELDS if record.get(k) not in (None, "", [])}
    snap["content"] = (record.get("content") or record.get("source_content") or "")[:6000]
    return snap


def ensure_source_references(record: Dict) -> List[Dict]:
    refs = record.get("source_references")
    if isinstance(refs, str):
        try:
            refs = json.loads(refs) if refs.strip() else []
        except json.JSONDecodeError:
            refs = []
    if not refs:
        refs = [_snapshot(record)]
    record["source_references"] = refs
    return refs


def _text_of(record: Dict) -> str:
    return " ".join(str(record.get(k) or "") for k in ("advisory_heading", "title", "impact_summary", "report_summary"))


def _content_of(record: Dict) -> str:
    return str(record.get("content") or record.get("source_content") or record.get("report_summary") or "")[:6000]


def _lifecycle_stages(record: Dict) -> Set[str]:
    headline = " ".join(str(record.get(k) or "") for k in ("advisory_heading", "title"))
    stages = {s for s, p in _LIFECYCLE_PATTERNS.items() if re.search(p, headline, re.I)}
    if not stages:
        summary = str(record.get("impact_summary") or "")
        stages = {s for s, p in _LIFECYCLE_PATTERNS.items() if re.search(p, summary, re.I)}
    # Exploitation coverage normally mentions the patch too; keep the most specific stage.
    if "exploitation" in stages:
        return {"exploitation"}
    if "patch" in stages:
        return {"patch"}
    return stages


def _vulnerability_classes(record: Dict) -> Set[str]:
    text = _text_of(record)
    return {name for name, pat in _VULN_CLASS_PATTERNS.items() if re.search(pat, text, re.I)}


def _versions(record: Dict) -> Set[str]:
    text = str(record.get("affected_versions") or "")
    text = _CVSS_STRIP_RE.sub(" ", text)
    return {v.lower() for v in _VERSION_RE.findall(text)}


def _versions_overlap(a: Dict, b: Dict) -> Optional[bool]:
    va, vb = _versions(a), _versions(b)
    if not va or not vb:
        return None
    return bool(va & vb)


def _primary_cves(record: Dict) -> Set[str]:
    heading_cves = set(extract_cves(str(record.get("advisory_heading") or record.get("title") or "")))
    if heading_cves:
        return heading_cves
    cves = cve_list(record.get("cve_details"))
    return {cves[0]} if cves else set()


def _product_tokens(record: Dict) -> Set[str]:
    text = " ".join(str(record.get(k) or "") for k in ("matched_app_name", "matched_app", "matched_vendor"))
    return set(tokenize(text))


def _product_similarity(a: Dict, b: Dict) -> float:
    app_a = str(a.get("matched_app_name") or a.get("matched_app") or "").strip().casefold()
    app_b = str(b.get("matched_app_name") or b.get("matched_app") or "").strip().casefold()
    if app_a and app_a == app_b:
        return 1.0
    ta, tb = _product_tokens(a), _product_tokens(b)
    if not ta or not tb:
        return 0.5  # unknown -> neutral
    score = jaccard(ta, tb)
    vendor_a = str(a.get("matched_vendor") or "").casefold().strip()
    vendor_b = str(b.get("matched_vendor") or "").casefold().strip()
    if vendor_a and vendor_a == vendor_b:
        score = max(score, 0.6)
    # One product named inside the other's text (e.g. "BIG-IP" vs "F5 BIG-IP")
    if app_a and app_b and (app_a in _text_of(b).casefold() or app_b in _text_of(a).casefold()):
        score = max(score, 0.7)
    return score


def _py_article_sentence_overlap(a: Dict, b: Dict) -> float:
    def sentence_sets(record):
        out = []
        for s in split_sentences(_content_of(record)):
            toks = set(tokenize(s))
            if len(toks) >= 5:
                out.append(toks)
        return out

    sa, sb = sentence_sets(a), sentence_sets(b)
    if not sa or not sb:
        return 0.0
    small, large = (sa, sb) if len(sa) <= len(sb) else (sb, sa)
    hits = 0
    for s in small:
        if any(len(s & t) >= 5 and jaccard(s, t) >= 0.8 for t in large):
            hits += 1
    return hits / len(small)


def _article_sentence_overlap(a: Dict, b: Dict) -> float:
    core = get_cti_core()
    if core is not None:
        return float(core.article_sentence_overlap(_content_of(a), _content_of(b)))
    return _py_article_sentence_overlap(a, b)


class _TfidfIndex:
    def __init__(self, documents: Iterable[str] = ()):
        self.df: Counter = Counter()
        self.n_docs = 0
        for doc in documents:
            self.add(doc)

    def add(self, doc: str) -> None:
        self.n_docs += 1
        self.df.update(set(tokenize(doc)))

    def vector(self, doc: str) -> Dict[str, float]:
        tf = Counter(tokenize(doc))
        n = max(self.n_docs, 1)
        vec = {t: c * (math.log((1 + n) / (1 + self.df.get(t, 0))) + 1.0) for t, c in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {t: v / norm for t, v in vec.items()}

    def cosine(self, a: str, b: str) -> float:
        va, vb = self.vector(a), self.vector(b)
        if len(va) > len(vb):
            va, vb = vb, va
        return sum(v * vb.get(t, 0.0) for t, v in va.items())


def _py_merge_unique_sentences(existing: str, incoming: str, max_words: Optional[int] = None) -> str:
    base = split_sentences(existing)
    base_tokens = [set(tokenize(s)) for s in base]
    for sentence in split_sentences(incoming):
        toks = set(tokenize(sentence))
        if not toks:
            continue
        if any(jaccard(toks, bt) >= 0.6 or toks <= bt for bt in base_tokens):
            continue
        base.append(sentence)
        base_tokens.append(toks)
    text = " ".join(base)
    if max_words:
        words = text.split()
        if len(words) > max_words:
            text = " ".join(words[:max_words]) + " …"
    return text


def _merge_unique_sentences(existing: str, incoming: str, max_words: Optional[int] = None) -> str:
    core = get_cti_core()
    if core is not None:
        return str(core.merge_unique_sentences(existing or "", incoming or "", max_words))
    return _py_merge_unique_sentences(existing, incoming, max_words=max_words)


def _merge_discrete(existing, incoming) -> str:
    items: List[str] = []
    for value in (existing, incoming):
        if isinstance(value, (list, tuple)):
            parts = [str(v) for v in value]
        else:
            parts = re.split(r"\s*;\s*|\n", str(value or ""))
        for p in parts:
            p = p.strip().rstrip(".").strip()
            if p and p.casefold() not in {i.casefold() for i in items}:
                items.append(p)
    return "; ".join(items)


def _as_list(value) -> List[str]:
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [v.strip() for v in re.split(r"[\n,]", str(value)) if v.strip()]


def _score(value) -> Optional[float]:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    m = re.search(r"\d{1,2}(?:\.\d+)?", str(value))
    return float(m.group(0)) if m else None


# ---------------------------------------------------------------------------
# Deduplicator
# ---------------------------------------------------------------------------
class AdvisoryDeduplicator:
    def __init__(self, cache_db=None, adjudicator=None, summarizer=None, pending_days: int = 7,
                 same_event_threshold: float = 0.85, candidate_threshold: float = 0.18,
                 log_path: Optional[str] = None, dry_run: bool = False):
        self.cache_db = cache_db
        self.adjudicator = adjudicator
        self.summarizer = summarizer
        self.pending_days = pending_days
        self.same_event_threshold = same_event_threshold
        self.candidate_threshold = candidate_threshold
        self.dry_run = dry_run
        self.decisions: List[Dict] = []
        self._pair_memory: Dict[Tuple[str, str], Dict] = {}
        self._tfidf = _TfidfIndex()
        self._fingerprints: Dict[int, int] = {}
        self.decision_logger = logging.getLogger("advisory_deduplication")
        if log_path:
            Path(log_path).parent.mkdir(parents=True, exist_ok=True)
            if not any(isinstance(h, logging.FileHandler) and getattr(h, "baseFilename", "") == str(Path(log_path).resolve())
                       for h in self.decision_logger.handlers):
                handler = logging.FileHandler(log_path, encoding="utf-8")
                handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
                self.decision_logger.addHandler(handler)
            self.decision_logger.setLevel(logging.INFO)

    @classmethod
    def from_config(cls, config, cache_db=None, evaluator=None, dry_run=False):
        log_dir = config.resolve_path("paths", "log_dir")
        return cls(
            cache_db=cache_db,
            adjudicator=evaluator.adjudicate_duplicate_pair if evaluator is not None else None,
            summarizer=evaluator.summarize_merged_advisory if evaluator is not None else None,
            pending_days=int(config.get("deduplication", "pending_days", default=7)),
            same_event_threshold=float(config.get("deduplication", "same_event_confidence_threshold", default=0.85)),
            candidate_threshold=float(config.get("deduplication", "candidate_similarity_threshold", default=0.18)),
            log_path=str(log_dir / "advisory_deduplication.log"),
            dry_run=dry_run,
        )

    # -- logging ------------------------------------------------------------
    def _log(self, action: str, candidate: Dict, target: Optional[Dict], label=None, score=None, reason: str = "") -> None:
        entry = {
            "action": action,
            "candidate": candidate.get("article_id"),
            "candidate_heading": (candidate.get("advisory_heading") or candidate.get("title") or "")[:120],
            "target": target.get("article_id") if target else None,
            "target_heading": ((target.get("advisory_heading") or target.get("title") or "")[:120]) if target else None,
            "label": label,
            "score": round(score, 3) if isinstance(score, float) else score,
            "reason": reason,
        }
        self.decisions.append(entry)
        self.decision_logger.info(json.dumps(entry, ensure_ascii=False))

    # -- pair memory ----------------------------------------------------------
    def _pair_decision(self, a: Dict, b: Dict) -> Optional[Dict]:
        """Return the strongest stored decision among member pairs (human beats auto, False beats True)."""
        found: List[Dict] = []
        for x in record_members(a):
            for y in record_members(b):
                if x == y:
                    continue
                key = tuple(sorted((x, y)))
                decision = self._pair_memory.get(key)
                if decision is None and self.cache_db is not None and not self._pair_memory:
                    decision = self.cache_db.get_pair_decision(x, y)
                if decision:
                    found.append(decision)
        if not found:
            return None
        humans = [d for d in found if d.get("decided_by") == "human"] or found
        negative = [d for d in humans if not d.get("same_event")]
        return negative[0] if negative else humans[0]

    def _remember(self, a: Dict, b: Dict, same_event: bool, reason: str, confidence: Optional[float]) -> None:
        left, right = a.get("article_id"), b.get("article_id")
        if not left or not right or left == right:
            return
        key = tuple(sorted((str(left), str(right))))
        existing = self._pair_memory.get(key)
        if existing and existing.get("decided_by") == "human":
            return
        self._pair_memory[key] = {"same_event": same_event, "decided_by": "auto", "reason": reason, "confidence": confidence}
        if self.cache_db is not None and not self.dry_run:
            try:
                self.cache_db.record_pair_decision(left, right, same_event, "auto", reason, confidence)
            except Exception as exc:  # pragma: no cover
                logger.debug("pair decision not stored: %s", exc)

    # -- comparison -------------------------------------------------------------
    def _comparison(self, a: Dict, b: Dict) -> Tuple[Optional[str], float, Dict]:
        info: Dict[str, Any] = {}
        if a.get("article_id") and a.get("article_id") == b.get("article_id"):
            return "duplicate", 1.0, {"rule": "same_id"}
        if set(record_members(a)) & set(record_members(b)):
            return "duplicate", 1.0, {"rule": "shared_member"}
        links_a = {canonical_url(u) for u in split_links(a.get("link"))}
        links_b = {canonical_url(u) for u in split_links(b.get("link"))}
        if links_a & links_b - {""}:
            return "duplicate", 1.0, {"rule": "canonical_url"}

        ca, cb = set(cve_list(a.get("cve_details"))), set(cve_list(b.get("cve_details")))
        if ca and cb and not (ca & cb):
            return None, 0.0, {"rule": "disjoint_cves"}
        shared_cves = ca & cb
        product_score = _product_similarity(a, b)
        info.update(product=product_score, shared_cves=sorted(shared_cves))

        # Syndicated copies (same text, different URL): SimHash distance <= 3 bits on long bodies.
        ta, tb = _content_of(a), _content_of(b)
        if len(tokenize(ta)) >= 60 and len(tokenize(tb)) >= 60 and product_score >= 0.5:
            if hamming(simhash(ta), simhash(tb)) <= 3:
                return "duplicate", 0.99, dict(info, rule="syndicated_copy")

        semantic = self._tfidf.cosine(_text_of(a), _text_of(b))
        title_score = jaccard(tokenize(normalize_title(a.get("advisory_heading") or a.get("title", ""))),
                              tokenize(normalize_title(b.get("advisory_heading") or b.get("title", ""))))
        article_score = jaccard(tokenize(ta[:3000]), tokenize(tb[:3000]))
        sentence_score = _article_sentence_overlap(a, b)
        version_overlap = _versions_overlap(a, b)
        version_conflict = version_overlap is False
        cls_a, cls_b = _vulnerability_classes(a), _vulnerability_classes(b)
        class_conflict = bool(cls_a and cls_b and not (cls_a & cls_b))
        st_a, st_b = _lifecycle_stages(a), _lifecycle_stages(b)
        lifecycle_conflict = bool(st_a and st_b and not (st_a & st_b))
        info.update(semantic=round(semantic, 3), title=round(title_score, 3), article=round(article_score, 3),
                    sentence=round(sentence_score, 3), version_conflict=version_conflict,
                    class_conflict=class_conflict, lifecycle_conflict=lifecycle_conflict)

        if product_score < 0.5:
            if shared_cves and semantic > self.candidate_threshold / 2:
                return "possible", semantic, dict(info, rule="low_product_shared_cve")
            return None, 0.0, dict(info, rule="low_product")
        if lifecycle_conflict and shared_cves:
            return "possible", max(title_score, semantic), dict(info, rule="lifecycle_conflict")
        if shared_cves:
            pa, pb = _primary_cves(a), _primary_cves(b)
            if pa and pa == pb:
                if not version_conflict and not class_conflict:
                    return "duplicate", 1.0, dict(info, rule="primary_cve_match")
                return "possible", 0.75, dict(info, rule="primary_cve_conflict")
            if article_score > 0.25 or sentence_score > 0.7:
                return "duplicate", max(article_score, sentence_score), dict(info, rule="shared_cve_text")
            if semantic > self.candidate_threshold:
                return "possible", semantic, dict(info, rule="shared_cve_semantic")
            return None, semantic, dict(info, rule="shared_cve_weak")

        class_aligned = (not cls_a and not cls_b) or bool(cls_a & cls_b)
        no_cve_similarity = 0.5 * semantic + 0.3 * title_score + 0.2 * max(article_score, sentence_score)
        info["no_cve_similarity"] = round(no_cve_similarity, 3)
        if class_aligned and (no_cve_similarity > 0.50 or (product_score > 0.8 and title_score > 0.30 and semantic > 0.40)):
            label = "possible" if (version_conflict or lifecycle_conflict) else "duplicate"
            return label, max(no_cve_similarity, semantic), dict(info, rule="no_cve_similarity")
        # Improvement: same product with notable overlap -> let adjudicator/human decide instead of silently splitting.
        if product_score >= 0.8 and semantic > max(0.30, self.candidate_threshold * 2) and not class_conflict:
            return "possible", semantic, dict(info, rule="same_product_semantic")
        return None, semantic, dict(info, rule="no_match")

    # -- merging -----------------------------------------------------------------
    @staticmethod
    def _record_conflicts(target: Dict, incoming: Dict) -> List[str]:
        conflicts: List[str] = []
        va, vb = _versions(target), _versions(incoming)
        if va and vb and va != vb:
            conflicts.append("Affected versions differ: %s reports %s; %s reports %s" % (
                target.get("source_name", "source A"), ", ".join(sorted(va)),
                incoming.get("source_name", "source B"), ", ".join(sorted(vb))))
        sa = str(target.get("severity") or "").upper()
        sb = str(incoming.get("severity") or "").upper()
        if sa and sb and sa != sb and "UNASSESSED" not in (sa, sb):
            conflicts.append("Severity differs: %s=%s, %s=%s" % (
                target.get("source_name", "source A"), sa, incoming.get("source_name", "source B"), sb))
        score_a, score_b = _score(target.get("cvss_score")), _score(incoming.get("cvss_score"))
        if score_a and score_b and abs(score_a - score_b) >= 0.5 and "(Base)" not in str(target.get("cvss_score")) + str(incoming.get("cvss_score")):
            conflicts.append("CVSS differs: %.1f vs %.1f" % (score_a, score_b))
        return conflicts

    @staticmethod
    def _new_source_information(target: Dict, incoming: Dict) -> List[str]:
        new: List[str] = []
        new_cves = set(cve_list(incoming.get("cve_details"))) - set(cve_list(target.get("cve_details")))
        if new_cves:
            new.append("New CVEs: %s" % ", ".join(sorted(new_cves, key=cve_sort_key)))
        new_iocs = set(_as_list(incoming.get("iocs"))) - set(_as_list(target.get("iocs")))
        if new_iocs:
            new.append("%d new IOC(s)" % len(new_iocs))
        new_versions = _versions(incoming) - _versions(target)
        if new_versions:
            new.append("New affected versions: %s" % ", ".join(sorted(new_versions)))
        if SEVERITY_ORDER.get(str(incoming.get("severity", "")).upper(), 0) > SEVERITY_ORDER.get(str(target.get("severity", "")).upper(), 0):
            new.append("Severity raised to %s" % str(incoming.get("severity")).upper())
        if ADVISORY_TYPE_PRIORITY.get(incoming.get("advisory_type"), 0) > ADVISORY_TYPE_PRIORITY.get(target.get("advisory_type"), 0):
            new.append("Status escalated to %s" % incoming.get("advisory_type"))
        new_links = {canonical_url(u) for u in split_links(incoming.get("link"))} - {canonical_url(u) for u in split_links(target.get("link"))}
        if new_links:
            new.append("Additional source: %s" % (incoming.get("source_name") or "unknown"))
        return new

    def _merge_advisory(self, target: Dict, incoming: Dict) -> Dict:
        refs = ensure_source_references(target)
        conflicts = self._record_conflicts(target, incoming)
        new_info = self._new_source_information(target, incoming)
        known_ids = {r.get("article_id") for r in refs}
        for ref in ensure_source_references(copy.deepcopy(incoming)):
            if ref.get("article_id") not in known_ids:
                refs.append(ref)
                known_ids.add(ref.get("article_id"))

        def block(rec):
            return "[%s]\n%s" % (rec.get("source_name") or "Source", (rec.get("source_content") or rec.get("content") or "").strip())

        if not target.get("source_content"):
            target["source_content"] = block(target)
        incoming_block = incoming.get("source_content") if str(incoming.get("source_content", "")).startswith("[") else block(incoming)
        if incoming_block.strip() and incoming_block not in target["source_content"]:
            target["source_content"] = target["source_content"].rstrip() + "\n\n" + incoming_block

        target["link"] = "\n".join(split_links([*split_links(target.get("link")), *split_links(incoming.get("link"))]))
        names: List[str] = []
        for value in (target.get("source_name"), incoming.get("source_name")):
            for n in str(value or "").split(","):
                n = n.strip()
                if n and n.casefold() not in {x.casefold() for x in names}:
                    names.append(n)
        target["source_name"] = ", ".join(names)
        cves = sorted(set(cve_list(target.get("cve_details"))) | set(cve_list(incoming.get("cve_details"))), key=cve_sort_key)
        target["cve_details"] = ", ".join(cves)
        target["severity"] = max_severity([target.get("severity", ""), incoming.get("severity", "")]) or target.get("severity", "")
        sa, sb = _score(target.get("cvss_score")), _score(incoming.get("cvss_score"))
        a_default = "(Base)" in str(target.get("cvss_score"))
        b_default = "(Base)" in str(incoming.get("cvss_score"))
        if sb is not None and (sa is None or (a_default and not b_default) or (sb > sa and a_default == b_default)):
            target["cvss_score"] = incoming.get("cvss_score")
        for field in ("affected_products", "affected_versions"):
            target[field] = _merge_discrete(target.get(field), incoming.get(field))
        metrics = dict(target.get("cve_metrics") or {})
        for cve, value in (incoming.get("cve_metrics") or {}).items():
            metrics.setdefault(cve, value)
        target["cve_metrics"] = metrics
        target["iocs"] = list(dict.fromkeys(_as_list(target.get("iocs")) + _as_list(incoming.get("iocs"))))[:50]
        target["impact_summary"] = _merge_unique_sentences(target.get("impact_summary", ""), incoming.get("impact_summary", ""), 160)
        target["report_summary"] = _merge_unique_sentences(target.get("report_summary", ""), incoming.get("report_summary", ""), 500)
        target["recommendation"] = _merge_unique_sentences(target.get("recommendation", ""), incoming.get("recommendation", ""), 200)
        if "CVE-" in str(incoming.get("advisory_heading", "")).upper() and "CVE-" not in str(target.get("advisory_heading", "")).upper():
            target["advisory_heading"] = incoming.get("advisory_heading")
        if ADVISORY_TYPE_PRIORITY.get(incoming.get("advisory_type"), 0) > ADVISORY_TYPE_PRIORITY.get(target.get("advisory_type"), 0):
            target["advisory_type"] = incoming.get("advisory_type")
        # Improvement: a cluster is routed to the highest-priority watchlist any member matched.
        if ROUTE_PRIORITY.get(incoming.get("route"), 0) > ROUTE_PRIORITY.get(target.get("route"), 0):
            target["route"] = incoming.get("route")
            target["route_label"] = incoming.get("route_label", target.get("route_label"))
            target["watchlist_match"] = incoming.get("watchlist_match", target.get("watchlist_match"))
        # Improvement: the cluster keeps the earliest publication time; latest update tracked separately.
        times = [t for t in (target.get("published_timestamp"), incoming.get("published_timestamp")) if t]
        if times:
            target["published_timestamp"] = min(int(t) for t in times)
            target["latest_source_timestamp"] = max(int(t) for t in times + [target.get("latest_source_timestamp") or 0])
        members = record_members(target)
        for m in record_members(incoming):
            if m not in members:
                members.append(m)
        target["member_article_ids"] = members
        if target.get("initial_triage") == "Flagged" and incoming.get("initial_triage") != "Flagged" and incoming.get("severity") != "UNASSESSED":
            target["initial_triage"] = incoming.get("initial_triage", "")
            if target.get("severity") == "UNASSESSED":
                target["severity"] = incoming.get("severity")
        existing_conflicts = _as_list(target.get("summary_conflicts")) if isinstance(target.get("summary_conflicts"), list) else [
            c for c in str(target.get("summary_conflicts") or "").split("\n") if c.strip()]
        target["summary_conflicts"] = "\n".join(dict.fromkeys(existing_conflicts + conflicts))
        if new_info:
            prior = str(target.get("update_summary") or "").strip()
            target["update_summary"] = "; ".join(filter(None, [prior] + [n for n in new_info if n not in prior]))
        target["_changed_cluster"] = True
        return {"conflicts": conflicts, "new_information": new_info}

    def _flag_possible_duplicate(self, candidate: Dict, target: Dict, score: float, reason: str) -> None:
        candidate["initial_triage"] = "Flagged"
        candidate["review_decision"] = PENDING_DECISION
        ids = _as_list(candidate.get("duplicate_candidate_ids"))
        target_id = str(target.get("article_id") or "")
        if target_id and target_id not in ids:
            ids.append(target_id)
        candidate["duplicate_candidate_ids"] = ids
        ref = target.get("advisory_id") or target_id
        note = "Possible duplicate of %s \"%s\" (%s), similarity %.2f%s. Choose Same Event or Keep Separate." % (
            ref, (target.get("advisory_heading") or target.get("title") or "")[:90], target.get("source_name", ""),
            score, ("; " + reason) if reason else "")
        existing = str(candidate.get("duplicate_note") or "")
        candidate["duplicate_note"] = (existing + "\n" + note).strip() if note not in existing else existing

    def _cross_reference(self, candidate: Dict, target: Dict, reason: str) -> None:
        note = "Related (different lifecycle stage) to %s \"%s\": %s" % (
            target.get("advisory_id") or target.get("article_id"), (target.get("advisory_heading") or "")[:90], reason)
        existing = str(candidate.get("duplicate_note") or "")
        if note not in existing:
            candidate["duplicate_note"] = (existing + "\n" + note).strip()

    # -- main entry ------------------------------------------------------------------
    def deduplicate(self, candidates: Sequence[Dict], archived_records: Sequence[Dict] = (),
                    pending_records: Sequence[Dict] = ()) -> Dict[str, List[Dict]]:
        """Returns dict with:
        records             - today's consolidated queue (new + pulled-forward pending clusters)
        previously_reported - older pending rows that were merged forward (mark in their workbook)
        suppressed          - candidates fully covered by archived advisories with no new information
        """
        self.decisions = []
        if self.cache_db is not None:
            try:
                self._pair_memory = dict(self.cache_db.get_pair_decisions())
            except Exception:  # pragma: no cover
                self._pair_memory = {}
        all_docs = list(candidates) + list(pending_records) + list(archived_records)
        self._tfidf = _TfidfIndex(_text_of(r) for r in all_docs)

        consolidated: List[Dict] = []
        pending_pool = [p for p in pending_records]
        pulled_forward: Dict[int, Dict] = {}
        previously_reported: List[Dict] = []
        suppressed: List[Dict] = []

        ordered = sorted(candidates, key=lambda r: int(r.get("published_timestamp") or 0))
        for candidate in ordered:
            candidate = candidate
            ensure_source_references(candidate)
            candidate.setdefault("member_article_ids", record_members(candidate))
            placed = False
            best_possible: Optional[Tuple[Dict, float, Dict, str]] = None

            pools: List[Tuple[str, List[Dict]]] = [("today", consolidated), ("pending", pending_pool), ("archived", list(archived_records))]
            for pool_name, pool in pools:
                for target in pool:
                    if target is candidate:
                        continue
                    stored = self._pair_decision(candidate, target)
                    lifecycle_conflict = bool(_lifecycle_stages(candidate) and _lifecycle_stages(target)
                                              and not (_lifecycle_stages(candidate) & _lifecycle_stages(target)))
                    if stored is not None:
                        if not stored.get("same_event"):
                            continue
                        if lifecycle_conflict:
                            self._cross_reference(candidate, target, "stored same-event decision overridden by lifecycle conflict")
                            continue
                        placed = self._place(candidate, target, pool_name, consolidated, pending_pool, pulled_forward,
                                             previously_reported, suppressed, "pair_memory", 1.0, stored.get("reason", ""))
                        break
                    label, score, info = self._comparison(candidate, target)
                    if label == "duplicate":
                        self._remember(candidate, target, True, "heuristic:%s" % info.get("rule"), score)
                        placed = self._place(candidate, target, pool_name, consolidated, pending_pool, pulled_forward,
                                             previously_reported, suppressed, info.get("rule"), score, "")
                        break
                    if label == "possible" and (best_possible is None or score > best_possible[1]):
                        best_possible = (target, score, info, pool_name)
                if placed:
                    break

            if not placed and best_possible is not None:
                target, score, info, pool_name = best_possible
                lifecycle_conflict = bool(info.get("lifecycle_conflict"))
                verdict = None
                if self.adjudicator is not None:
                    try:
                        verdict = self.adjudicator(candidate, target)
                    except Exception as exc:
                        logger.warning("Adjudicator failed: %s", exc)
                if verdict is not None:
                    self._remember(candidate, target, bool(verdict.get("same_event")), "llm:%s" % verdict.get("reason", "")[:200],
                                   verdict.get("confidence"))
                if (verdict and verdict.get("same_event") and float(verdict.get("confidence") or 0) > self.same_event_threshold
                        and not lifecycle_conflict):
                    placed = self._place(candidate, target, pool_name, consolidated, pending_pool, pulled_forward,
                                         previously_reported, suppressed, "llm_same_event", float(verdict.get("confidence")),
                                         verdict.get("reason", ""))
                elif lifecycle_conflict:
                    self._cross_reference(candidate, target, "same CVE(s), different lifecycle stage")
                    self._log("cross_reference", candidate, target, "possible", score, "lifecycle conflict")
                elif verdict is not None and not verdict.get("same_event") and float(verdict.get("confidence") or 0) > self.same_event_threshold:
                    self._log("keep_separate", candidate, target, "possible", score, "adjudicator: different events")
                else:
                    self._flag_possible_duplicate(candidate, target, score, info.get("rule", ""))
                    self._log("flag_possible", candidate, target, "possible", score, info.get("rule", ""))

            if not placed:
                consolidated.append(candidate)
                self._log("new", candidate, None)

        # Optional LLM re-summary of changed multi-source clusters
        for record in consolidated:
            if record.pop("_changed_cluster", False) and self.summarizer is not None and len(record.get("source_references") or []) > 1:
                try:
                    summary = self.summarizer(record)
                except Exception as exc:
                    logger.warning("Summarizer failed: %s", exc)
                    summary = None
                if summary:
                    for key in ("impact_summary", "attack_scenarios", "report_summary", "recommendation", "affected_products", "affected_versions"):
                        if summary.get(key):
                            record[key] = summary[key]
                    if summary.get("severity"):
                        record["severity"] = max_severity([record.get("severity", ""), summary["severity"]])
                    if summary.get("cve_details"):
                        merged = sorted(set(cve_list(record.get("cve_details"))) | set(summary["cve_details"]), key=cve_sort_key)
                        record["cve_details"] = ", ".join(merged)
                    if summary.get("iocs"):
                        record["iocs"] = list(dict.fromkeys(_as_list(record.get("iocs")) + summary["iocs"]))
                    if summary.get("conflicts"):
                        prior = [c for c in str(record.get("summary_conflicts") or "").split("\n") if c]
                        record["summary_conflicts"] = "\n".join(dict.fromkeys(prior + summary["conflicts"]))
        for record in consolidated:
            record.pop("_changed_cluster", None)
        return {"records": consolidated, "previously_reported": previously_reported, "suppressed": suppressed,
                "decisions": list(self.decisions)}

    def _place(self, candidate, target, pool_name, consolidated, pending_pool, pulled_forward, previously_reported,
               suppressed, rule, score, reason) -> bool:
        if pool_name == "today":
            self._merge_advisory(target, candidate)
            self._log("merge", candidate, target, "duplicate", score, rule or reason)
            return True
        if pool_name == "pending":
            key = id(target)
            if key not in pulled_forward:
                old_copy = copy.deepcopy(target)
                old_copy["review_decision"] = PREVIOUSLY_REPORTED
                previously_reported.append(old_copy)
                forward = copy.deepcopy(target)
                forward["review_decision"] = target.get("review_decision") or PENDING_DECISION
                forward["pulled_forward_from"] = target.get("workbook_date") or target.get("recorded_date") or ""
                pulled_forward[key] = forward
                consolidated.append(forward)
                pending_pool.remove(target)
            forward = pulled_forward[key]
            self._merge_advisory(forward, candidate)
            self._log("merge_pending", candidate, target, "duplicate", score, rule or reason)
            return True
        # archived
        if not self._new_source_information(target, candidate):
            suppressed.append(candidate)
            self._log("suppress_archived", candidate, target, "duplicate", score, "no new information")
            return True
        update = copy.deepcopy(target)
        update["review_decision"] = PENDING_DECISION
        update["is_update_of_archived"] = True
        update.pop("recorded_date", None)
        self._merge_advisory(update, candidate)
        consolidated.append(update)
        self._log("update_archived", candidate, target, "duplicate", score, rule or reason)
        return True

    # -- human merges ---------------------------------------------------------------
    def apply_human_merges(self, records: List[Dict]) -> List[Dict]:
        """Merge records linked by human 'Same Event' decisions stored in pair memory."""
        if self.cache_db is not None:
            self._pair_memory = dict(self.cache_db.get_pair_decisions())
        out: List[Dict] = []
        for record in records:
            merged = False
            for target in out:
                d = self._pair_decision(record, target)
                if d and d.get("decided_by") == "human" and d.get("same_event"):
                    self._merge_advisory(target, record)
                    target.pop("_changed_cluster", None)
                    target["duplicate_note"] = ""
                    target["duplicate_candidate_ids"] = []
                    if target.get("initial_triage") == "Flagged" and target.get("severity") != "UNASSESSED":
                        target["initial_triage"] = ""
                    self._log("human_merge", record, target, "duplicate", 1.0, "Same Event")
                    merged = True
                    break
            if not merged:
                out.append(record)
        return out


def split_advisory_cluster(record: Dict) -> List[Dict]:
    """Unpack a merged cluster into standalone advisories (human chose 'Keep Separate')."""
    refs = ensure_source_references(record)
    if len(refs) <= 1:
        single = copy.deepcopy(record)
        single["duplicate_check"] = ""
        return [single]
    out: List[Dict] = []
    for ref in refs:
        item = {k: copy.deepcopy(v) for k, v in ref.items()}
        item.setdefault("article_id", ref.get("article_id"))
        item["review_decision"] = PENDING_DECISION
        item["member_article_ids"] = [ref.get("article_id")] if ref.get("article_id") else []
        item["source_references"] = [copy.deepcopy(ref)]
        item["source_content"] = "[%s]\n%s" % (ref.get("source_name") or "Source", ref.get("content", ""))
        item["advisory_id"] = make_advisory_id("%s|split" % ref.get("article_id"))
        item["duplicate_note"] = "Split from %s on reviewer request (Keep Separate)" % (record.get("advisory_id") or "cluster")
        item["duplicate_candidate_ids"] = []
        item["duplicate_check"] = ""
        item["detailed_report_path"] = ""
        item["delivery_status"] = "NEW"
        item.setdefault("cve_metrics", {})
        for key in ("severity", "advisory_type", "advisory_heading"):
            item.setdefault(key, record.get(key))
        out.append(item)
    return out
