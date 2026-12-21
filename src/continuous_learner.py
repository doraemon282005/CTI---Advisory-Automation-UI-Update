"""Continuous online learning engine that learns from analyst edits and applies them in future runs."""
from __future__ import annotations

import json
import logging
import math
import os
import tempfile
import threading
from collections import Counter, defaultdict
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .org_manager import acquire_org_write_lock
from .relevance_model import extract_features, normalize_decision

logger = logging.getLogger("cti_continuous_learner")

MIN_CLASS_SAMPLES = 3
CONFIDENCE_THRESHOLD = 0.75


class _MultiClassNB:
    """Lightweight incremental Naive Bayes classifier persisted as plain dicts."""

    def __init__(self, alpha: float = 1.0):
        self.alpha = alpha
        self.class_counts: Dict[str, int] = defaultdict(int)
        self.feature_counts: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.total_features: Dict[str, int] = defaultdict(int)
        self.vocabulary: set = set()

    def partial_fit(self, features: Sequence[str], label: str) -> None:
        if not label or not features:
            return
        self.class_counts[label] += 1
        fc = self.feature_counts[label]
        for f in features:
            fc[f] += 1
            self.vocabulary.add(f)
        self.total_features[label] += len(features)

    def predict(self, features: Sequence[str]) -> Tuple[Optional[str], float]:
        if len(self.class_counts) < 2 or not self.vocabulary:
            return None, 0.0
        total_docs = sum(self.class_counts.values())
        vocab_size = max(len(self.vocabulary), 1)
        log_scores: Dict[str, float] = {}
        for label, count in self.class_counts.items():
            prior = math.log((count + self.alpha) / (total_docs + self.alpha * len(self.class_counts)))
            denom = self.total_features[label] + self.alpha * vocab_size
            fc = self.feature_counts[label]
            score = prior + sum(
                math.log((fc.get(f, 0) + self.alpha) / denom)
                for f in features if f in self.vocabulary
            )
            log_scores[label] = score
        max_score = max(log_scores.values())
        exp_scores = {k: math.exp(v - max_score) for k, v in log_scores.items()}
        total_exp = sum(exp_scores.values()) or 1.0
        best_label = max(exp_scores, key=exp_scores.get)  # type: ignore[arg-type]
        return best_label, exp_scores[best_label] / total_exp

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alpha": self.alpha,
            "class_counts": dict(self.class_counts),
            "feature_counts": {k: dict(v) for k, v in self.feature_counts.items()},
            "total_features": dict(self.total_features),
            "vocabulary": sorted(self.vocabulary),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "_MultiClassNB":
        obj = cls(alpha=float(data.get("alpha", 1.0)))
        for k, v in (data.get("class_counts") or {}).items():
            obj.class_counts[k] = int(v)
        for k, fc in (data.get("feature_counts") or {}).items():
            obj.feature_counts[k] = defaultdict(int, {fk: int(fv) for fk, fv in fc.items()})
        for k, v in (data.get("total_features") or {}).items():
            obj.total_features[k] = int(v)
        obj.vocabulary = set(data.get("vocabulary") or [])
        return obj


class ContinuousLearner:
    """Learns continuously from analyst edits to advisories and applies them to future records.

    When ``sync_db`` is provided, state is stored in PostgreSQL/SQLite so all API replicas and
    workers share a single authoritative model. Otherwise it falls back to a file-locked JSON file.
    """

    def __init__(self, state_path: Path, *, sync_db=None, org_id: str = "vil"):
        self.state_path = Path(state_path)
        self.sync_db = sync_db
        self.org_id = str(org_id or "vil")
        self._lock = threading.RLock()
        self.advisory_type_clf = _MultiClassNB()
        self.severity_clf = _MultiClassNB()
        self.team_routes: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.relevance_feedback: List[Dict[str, Any]] = []
        self.total_edits_learned: int = 0
        self.last_updated: Optional[str] = None
        self._load()

    def _to_payload(self) -> Dict[str, Any]:
        return {
            "advisory_type_clf": self.advisory_type_clf.to_dict(),
            "severity_clf": self.severity_clf.to_dict(),
            "team_routes": {k: dict(v) for k, v in self.team_routes.items()},
            "relevance_feedback": self.relevance_feedback[-500:],
            "total_edits_learned": self.total_edits_learned,
            "last_updated": self.last_updated,
        }

    def _from_payload(self, data: Dict[str, Any]) -> None:
        self.advisory_type_clf = _MultiClassNB.from_dict(data.get("advisory_type_clf") or {})
        self.severity_clf = _MultiClassNB.from_dict(data.get("severity_clf") or {})
        self.team_routes = defaultdict(lambda: defaultdict(int))
        for key, counts in (data.get("team_routes") or {}).items():
            self.team_routes[key] = defaultdict(int, {k: int(v) for k, v in counts.items()})
        self.relevance_feedback = list(data.get("relevance_feedback") or [])[-500:]
        self.total_edits_learned = int(data.get("total_edits_learned", 0))
        self.last_updated = data.get("last_updated")

    def _write_guard(self):
        if self.sync_db is not None and hasattr(self.sync_db, "org_advisory_lock"):
            return self.sync_db.org_advisory_lock(f"cl:{self.org_id}")
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            return acquire_org_write_lock(self.state_path.parent)
        except Exception as exc:
            logger.debug("ContinuousLearner file lock unavailable: %s", exc)
            return nullcontext()

    def _load(self) -> None:
        if self.sync_db is not None and hasattr(self.sync_db, "get_learning_state"):
            try:
                rec = self.sync_db.get_learning_state(self.org_id)
                if rec and isinstance(rec.get("state"), dict):
                    self._from_payload(rec["state"])
                return
            except Exception as exc:
                logger.warning("Failed to load continuous learning state from DB (%s): %s", self.org_id, exc)
        if not self.state_path.exists():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            self._from_payload(data)
        except Exception as exc:
            logger.warning("Failed to load continuous learning state from %s: %s", self.state_path, exc)

    def _save(self, actor: str = "analyst") -> None:
        payload = self._to_payload()
        if self.sync_db is not None and hasattr(self.sync_db, "save_learning_state"):
            self.sync_db.save_learning_state(self.org_id, payload, actor=actor)
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(self.state_path.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
            os.replace(tmp_name, self.state_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    @staticmethod
    def _route_key(record: Dict[str, Any]) -> str:
        app = str(record.get("matched_app_name") or record.get("matched_app") or "").strip().lower()
        adv_type = str(record.get("advisory_type") or "").strip().lower()
        return "%s|%s" % (app, adv_type)

    def learn_from_edit(
        self,
        before: Dict[str, Any],
        after: Dict[str, Any],
        actor: str = "analyst",
    ) -> bool:
        """Record and learn from an analyst's edit to an advisory. Returns True if anything was learned."""
        learned = False
        feats = extract_features(after)
        with self._lock, self._write_guard():
            # Reload latest persisted state so concurrent replicas merge edits instead of overwriting
            self._load()
            new_type = str(after.get("advisory_type") or "").strip()
            if new_type and new_type != str(before.get("advisory_type") or "").strip():
                self.advisory_type_clf.partial_fit(feats, new_type)
                learned = True

            new_sev = str(after.get("severity") or "").strip().upper()
            if new_sev and new_sev != str(before.get("severity") or "").strip().upper():
                self.severity_clf.partial_fit(feats, new_sev)
                learned = True

            new_teams = after.get("recipient_teams")
            old_teams = before.get("recipient_teams")
            if isinstance(new_teams, list) and new_teams and new_teams != old_teams:
                key = self._route_key(after)
                if key != "|":
                    teams_sig = ",".join(sorted(str(t).strip() for t in new_teams if str(t).strip()))
                    if teams_sig:
                        self.team_routes[key][teams_sig] += 1
                        learned = True

            new_dec = normalize_decision(after.get("review_decision"))
            old_dec = normalize_decision(before.get("review_decision"))
            if new_dec in ("Selected", "Rejected") and new_dec != old_dec:
                self.relevance_feedback.append({
                    "advisory_heading": after.get("advisory_heading", ""),
                    "impact_summary": after.get("impact_summary", ""),
                    "source_name": after.get("source_name", ""),
                    "matched_app_name": after.get("matched_app_name") or after.get("matched_app") or "",
                    "severity": after.get("severity", ""),
                    "advisory_type": after.get("advisory_type", ""),
                    "cvss_score": after.get("cvss_score", ""),
                    "cve_details": after.get("cve_details", ""),
                    "review_decision": new_dec,
                    "actor": actor,
                    "learned_at": datetime.now().isoformat(timespec="seconds"),
                })
                learned = True

            if learned:
                self.total_edits_learned += 1
                self.last_updated = datetime.now().isoformat(timespec="seconds")
                self._save(actor=actor)
        return learned

    def apply_learned_predictions(self, record: Dict[str, Any]) -> Dict[str, Any]:
        """Apply high-confidence learned classifications and team routing to a new record."""
        feats = extract_features(record)
        with self._lock:
            if self.sync_db is not None:
                self._load()
            pred_type, type_conf = self.advisory_type_clf.predict(feats)
            if (
                pred_type
                and type_conf >= CONFIDENCE_THRESHOLD
                and self.advisory_type_clf.class_counts.get(pred_type, 0) >= MIN_CLASS_SAMPLES
            ):
                record["advisory_type"] = pred_type
                record["advisory_type_learned"] = True

            pred_sev, sev_conf = self.severity_clf.predict(feats)
            if (
                pred_sev
                and sev_conf >= CONFIDENCE_THRESHOLD
                and self.severity_clf.class_counts.get(pred_sev, 0) >= MIN_CLASS_SAMPLES
            ):
                record["severity"] = pred_sev
                record["severity_learned"] = True

            if not record.get("team_routing_edited"):
                key = self._route_key(record)
                counts = self.team_routes.get(key)
                if counts:
                    best_sig, best_cnt = max(counts.items(), key=lambda kv: kv[1])
                    if best_cnt >= 2:
                        record["recipient_teams"] = [t for t in best_sig.split(",") if t]
                        record["team_routing_source"] = "continuous_learner"
        return record

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "total_edits_learned": self.total_edits_learned,
                "last_updated": self.last_updated,
                "advisory_type_samples": dict(self.advisory_type_clf.class_counts),
                "severity_samples": dict(self.severity_clf.class_counts),
                "team_route_keys": len(self.team_routes),
                "relevance_feedback_count": len(self.relevance_feedback),
            }
