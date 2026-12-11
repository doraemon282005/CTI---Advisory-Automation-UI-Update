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


def extract_features(record: Dict) -> List[str]:
    features: List[str] = []
    for field in ("advisory_heading", "impact_summary", "source_name"):
        features.extend("term:%s" % t for t in _tokens(str(record.get(field) or "")))
    app = str(record.get("matched_app_name") or record.get("matched_app") or "")
    for t in _tokens(app):
        features.extend(["app:%s" % t] * 3)
    severity = str(record.get("severity") or "").strip().upper()
    if severity:
        features.append("severity:%s" % severity.lower())
    adv_type = str(record.get("advisory_type") or "").strip()
    if adv_type:
        features.append("type:%s" % adv_type.lower())
    if re.search(r"CVE-\d{4}-\d+", " ".join(str(record.get(k) or "") for k in ("cve_details", "advisory_heading")), re.I):
        features.append("has:cve")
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

    def _log_likelihood(self, feats: List[str], label: str) -> float:
        total = sum(self.class_counts.values())
        prior = math.log((self.class_counts[label] + self.alpha) / (total + self.alpha * len(CLASSES)))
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
