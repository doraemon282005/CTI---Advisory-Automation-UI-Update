"""Laplace-smoothed multinomial Naive Bayes trained on reviewer Selected / Rejected decisions."""
from __future__ import annotations

import math
import random
import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

MIN_LABELS_PER_CLASS = 5
CLASSES = ("Selected", "Rejected")
STOP_WORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have", "in", "is", "it", "its", "of",
    "on", "or", "that", "the", "this", "to", "was", "were", "with", "new", "can", "may", "could", "via", "after",
    "over", "into", "their", "they", "not", "but", "all", "more", "also", "been", "which", "about", "said", "says",
}
TRACKER_SHEET = "Learning Tracker"


def normalize_decision(value) -> str:
    text = str(value or "").strip().casefold()
    if not text:
        return "Pending"
    if "previously" in text:
        return "Previously Reported"
    if "select" in text or "\u2611" in text or text in {"yes", "y", "relevant", "approved"}:
        return "Selected"
    if "reject" in text or "\u2612" in text or text in {"no", "n", "not relevant"}:
        return "Rejected"
    return "Pending"


def _tokens(text: str) -> List[str]:
    return [t for t in re.findall(r"[a-z0-9][a-z0-9.+_-]*[a-z0-9]|[a-z]", (text or "").lower())
            if t not in STOP_WORDS and t != "cve" and not re.fullmatch(r"cve-\d{4}-\d+", t) and len(t) > 1]


def _bigrams(tokens: Sequence[str]) -> List[str]:
    return ["bigram:%s_%s" % (tokens[i], tokens[i + 1]) for i in range(len(tokens) - 1)]


_THREAT_SIGNALS = (
    ("kev", re.compile(r"\b(cisa\s+kev|known\s+exploited)\b", re.I)),
    ("exploited", re.compile(r"\b(actively\s+exploited|in\s+the\s+wild|exploit\s+available|poc\s+exploit)\b", re.I)),
    ("zero_day", re.compile(r"\b(zero[- ]day|0[- ]day)\b", re.I)),
    ("ransomware", re.compile(r"\bransomware\b", re.I)),
    ("rce", re.compile(r"\b(remote\s+code\s+execution|rce)\b", re.I)),
)


def extract_features(record: Dict) -> List[str]:
    features: List[str] = []
    heading_tokens = _tokens(str(record.get("advisory_heading") or ""))
    for t in heading_tokens:
        features.extend(["term:%s" % t] * 2)
    features.extend(_bigrams(heading_tokens))

    summary_tokens = _tokens(str(record.get("impact_summary") or ""))
    # Cap repeated unigrams in long summaries so they don't drown out heading/metadata signals
    summary_counts: Counter = Counter(summary_tokens)
    for t, cnt in summary_counts.items():
        features.extend(["term:%s" % t] * min(cnt, 3))
    features.extend(_bigrams(summary_tokens[:40]))

    for t in _tokens(str(record.get("source_name") or "")):
        features.append("source:%s" % t)
        features.append("term:%s" % t)

    app = str(record.get("matched_app_name") or record.get("matched_app") or "")
    for t in _tokens(app):
        features.extend(["app:%s" % t] * 3)
    for t in _tokens(str(record.get("affected_products") or "")):
        features.extend(["prod:%s" % t] * 2)

    severity = str(record.get("severity") or "").strip().upper()
    if severity:
        features.append("severity:%s" % severity.lower())
    adv_type = str(record.get("advisory_type") or "").strip()
    if adv_type:
        features.append("type:%s" % adv_type.lower())

    raw_cvss = str(record.get("cvss_score") or "").replace("(Base)", "").strip()
    try:
        cvss = float(raw_cvss)
        if cvss >= 9.0:
            features.append("cvss:critical")
        elif cvss >= 7.0:
            features.append("cvss:high")
        elif cvss >= 4.0:
            features.append("cvss:medium")
        elif cvss >= 0.0:
            features.append("cvss:low")
    except ValueError:
        pass

    combined_text = " ".join(str(record.get(k) or "") for k in ("advisory_heading", "impact_summary", "cve_details"))
    if re.search(r"CVE-\d{4}-\d+", combined_text, re.I):
        features.append("has:cve")
    for sig_name, sig_re in _THREAT_SIGNALS:
        if sig_re.search(combined_text):
            features.append("signal:%s" % sig_name)
    return features


class RelevanceModel:
    def __init__(self, alpha: float = 1.0):
        self.alpha = alpha
        self.class_counts: Counter = Counter()
        self.feature_counts: Dict[str, Counter] = {c: Counter() for c in CLASSES}
        self.total_features: Dict[str, int] = {c: 0 for c in CLASSES}
        self.vocabulary: set = set()
        self.label_counts: Counter = Counter()
        self.trained = False
        self.cv_metrics: Dict = {}
        self.trained_at: Optional[str] = None

    # -- training -------------------------------------------------------------
    @staticmethod
    def labelled(records: Iterable[Dict]) -> List[Tuple[Dict, str]]:
        out = []
        for r in records:
            label = normalize_decision(r.get("review_decision"))
            if label in CLASSES:
                out.append((r, label))
        return out

    def _fit(self, examples: Sequence[Tuple[List[str], str]]) -> None:
        self.class_counts = Counter()
        self.feature_counts = {c: Counter() for c in CLASSES}
        self.total_features = {c: 0 for c in CLASSES}
        self.vocabulary = set()
        for feats, label in examples:
            self.class_counts[label] += 1
            self.feature_counts[label].update(feats)
            self.total_features[label] += len(feats)
            self.vocabulary.update(feats)

    def fit(self, records: Iterable[Dict]) -> "RelevanceModel":
        data = self.labelled(records)
        self.label_counts = Counter(label for _, label in data)
        examples = [(extract_features(r), label) for r, label in data]
        self._fit(examples)
        self.trained = all(self.label_counts.get(c, 0) >= MIN_LABELS_PER_CLASS for c in CLASSES)
        self.trained_at = datetime.now().strftime("%Y-%m-%d %H:%M")
        self.cv_metrics = self._cross_validate(examples) if self.trained else {}
        return self

    def partial_fit(self, records: Iterable[Dict]) -> "RelevanceModel":
        """Incrementally update model counts with newly labelled records."""
        data = self.labelled(records)
        if not data:
            return self
        for r, label in data:
            feats = extract_features(r)
            self.label_counts[label] += 1
            self.class_counts[label] += 1
            self.feature_counts[label].update(feats)
            self.total_features[label] += len(feats)
            self.vocabulary.update(feats)
        self.trained = all(self.label_counts.get(c, 0) >= MIN_LABELS_PER_CLASS for c in CLASSES)
        self.trained_at = datetime.now().strftime("%Y-%m-%d %H:%M")
        return self

    def _log_likelihood(self, feats: List[str], label: str) -> float:
        total = sum(self.class_counts.values())
        empirical_prior = (self.class_counts[label] + self.alpha) / (total + self.alpha * len(CLASSES))
        # Tempered prior blends empirical frequency with uniform prior to resist heavy class imbalance
        prior = math.log(0.5 * empirical_prior + 0.5 / len(CLASSES))
        denom = self.total_features[label] + self.alpha * max(len(self.vocabulary), 1)
        counts = self.feature_counts[label]
        return prior + sum(math.log((counts.get(f, 0) + self.alpha) / denom) for f in feats if f in self.vocabulary)

    def _prob(self, feats: List[str]) -> float:
        ls = self._log_likelihood(feats, "Selected")
        lr = self._log_likelihood(feats, "Rejected")
        m = max(ls, lr)
        es, er = math.exp(ls - m), math.exp(lr - m)
        return es / (es + er)

    def predict(self, record: Dict) -> Optional[float]:
        if not self.trained:
            return None
        return self._prob(extract_features(record))

    def predict_with_explanation(self, record: Dict, top_n: int = 5) -> Tuple[Optional[float], str, List[Tuple[str, float]]]:
        """Return (probability, suggestion, top_contributing_features)."""
        if not self.trained:
            return None, "", []
        feats = extract_features(record)
        prob = self._prob(feats)
        ds = self.total_features["Selected"] + self.alpha * max(len(self.vocabulary), 1)
        dr = self.total_features["Rejected"] + self.alpha * max(len(self.vocabulary), 1)
        contribs: Dict[str, float] = {}
        for f in feats:
            if f not in self.vocabulary:
                continue
            lo = math.log((self.feature_counts["Selected"].get(f, 0) + self.alpha) / ds) - \
                math.log((self.feature_counts["Rejected"].get(f, 0) + self.alpha) / dr)
            contribs[f] = contribs.get(f, 0.0) + lo
        top = sorted(contribs.items(), key=lambda kv: abs(kv[1]), reverse=True)[:top_n]
        return prob, self.suggestion(prob), top

    @staticmethod
    def suggestion(probability: Optional[float]) -> str:
        if probability is None:
            return ""
        if probability >= 0.7:
            return "Likely relevant"
        if probability <= 0.3:
            return "Likely not relevant"
        return "Needs review"

    def _cross_validate(self, examples: Sequence[Tuple[List[str], str]]) -> Dict:
        by_class: Dict[str, List] = defaultdict(list)
        for ex in examples:
            by_class[ex[1]].append(ex)
        k = min(5, min(len(v) for v in by_class.values()))
        if k < 2:
            return {}
        rng = random.Random(42)
        folds: List[List] = [[] for _ in range(k)]
        for label, items in by_class.items():
            items = list(items)
            rng.shuffle(items)
            for i, ex in enumerate(items):
                folds[i % k].append(ex)
        correct = 0
        total = 0
        per_class = {c: [0, 0] for c in CLASSES}  # correct, total
        probe = RelevanceModel(self.alpha)
        for i in range(k):
            train = [ex for j, f in enumerate(folds) if j != i for ex in f]
            probe._fit(train)
            for feats, label in folds[i]:
                pred = "Selected" if probe._prob(feats) >= 0.5 else "Rejected"
                total += 1
                per_class[label][1] += 1
                if pred == label:
                    correct += 1
                    per_class[label][0] += 1
        recalls = [c / t for c, t in per_class.values() if t]
        return {
            "folds": k,
            "accuracy": correct / total if total else 0.0,
            "balanced_accuracy": sum(recalls) / len(recalls) if recalls else 0.0,
        }

    def top_signals(self, n: int = 10, min_support: int = 2) -> List[Tuple[str, float, str]]:
        if not self.vocabulary:
            return []
        ds = self.total_features["Selected"] + self.alpha * len(self.vocabulary)
        dr = self.total_features["Rejected"] + self.alpha * len(self.vocabulary)
        scored = []
        for f in self.vocabulary:
            support = self.feature_counts["Selected"].get(f, 0) + self.feature_counts["Rejected"].get(f, 0)
            if support < min_support:
                continue
            lo = math.log((self.feature_counts["Selected"].get(f, 0) + self.alpha) / ds) - \
                math.log((self.feature_counts["Rejected"].get(f, 0) + self.alpha) / dr)
            scored.append((f, lo, "Selected" if lo > 0 else "Rejected"))
        scored.sort(key=lambda x: abs(x[1]), reverse=True)
        return scored[:n]

    # -- reporting ---------------------------------------------------------------
    def update_tracker_sheet(self, workbook) -> None:
        if TRACKER_SHEET in workbook.sheetnames:
            del workbook[TRACKER_SHEET]
        ws = workbook.create_sheet(TRACKER_SHEET)
        ws.sheet_view.showGridLines = False
        ws.column_dimensions["A"].width = 34
        ws.column_dimensions["B"].width = 88
        header_fill = PatternFill("solid", fgColor="1B365D")
        thin = Side(style="thin", color="D0D7E2")
        ws.append(["Metric", "Value"])
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF", name="Arial")
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal="left", vertical="center")
        sel = self.label_counts.get("Selected", 0)
        rej = self.label_counts.get("Rejected", 0)
        signals = self.top_signals()
        sel_signals = ", ".join(f for f, _, c in signals if c == "Selected") or "—"
        rej_signals = ", ".join(f for f, _, c in signals if c == "Rejected") or "—"
        cv = self.cv_metrics or {}
        rows = [
            ("Model status", "Active — suggestions shown in Model Suggestion column" if self.trained else
             "Learning — needs at least %d Selected and %d Rejected decisions" % (MIN_LABELS_PER_CLASS, MIN_LABELS_PER_CLASS)),
            ("Model type", "Multinomial Naive Bayes (Laplace smoothing, alpha=%.1f)" % self.alpha),
            ("Last trained", self.trained_at or "—"),
            ("Selected labels", str(sel)),
            ("Rejected labels", str(rej)),
            ("Labels still needed (Selected)", str(max(0, MIN_LABELS_PER_CLASS - sel))),
            ("Labels still needed (Rejected)", str(max(0, MIN_LABELS_PER_CLASS - rej))),
            ("Vocabulary size", str(len(self.vocabulary))),
            ("Cross-validation folds", str(cv.get("folds", "—"))),
            ("CV accuracy", "%.1f%%" % (cv["accuracy"] * 100) if cv else "—"),
            ("CV balanced accuracy", "%.1f%%" % (cv["balanced_accuracy"] * 100) if cv else "—"),
            ("Top signals → Selected", sel_signals),
            ("Top signals → Rejected", rej_signals),
            ("Suggestion thresholds", "≥ 0.70 Likely relevant · ≤ 0.30 Likely not relevant · otherwise Needs review"),
            ("Safeguard: advisory only", "The model never changes Review Decision; analysts make every decision."),
            ("Safeguard: excluded labels", "Pending and Previously Reported rows are never used for training."),
            ("Safeguard: feature scope", "Heading, impact summary, source, application (×3), severity, type, CVE presence only."),
        ]
        for metric, value in rows:
            ws.append([metric, value])
        for row in ws.iter_rows(min_row=2):
            row[0].font = Font(bold=True, name="Arial", color="1B365D")
            row[1].font = Font(name="Arial")
            for cell in row:
                cell.alignment = Alignment(wrap_text=True, vertical="top")
                cell.border = Border(bottom=thin)
        ws.freeze_panes = "A2"
