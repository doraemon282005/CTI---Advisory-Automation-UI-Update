"""SQLite persistence: seen articles, pair decisions (dedup memory), sent ledger."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

_SCHEMA = """
CREATE TABLE IF NOT EXISTS processed_advisories (
    article_id TEXT PRIMARY KEY,
    title TEXT, source TEXT, matched_app TEXT, severity TEXT, first_seen_ts INTEGER
);
CREATE TABLE IF NOT EXISTS pair_decisions (
    article_id_low TEXT NOT NULL,
    article_id_high TEXT NOT NULL,
    same_event INTEGER NOT NULL CHECK (same_event IN (0, 1)),
    decided_by TEXT NOT NULL CHECK (decided_by IN ('auto', 'human')),
    decided_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reason TEXT NOT NULL DEFAULT '',
    confidence REAL,
    PRIMARY KEY (article_id_low, article_id_high)
);
CREATE TABLE IF NOT EXISTS sent_ledger (
    advisory_id TEXT NOT NULL,
    recipient_team TEXT NOT NULL,
    sent_at TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    PRIMARY KEY (advisory_id, recipient_team, content_hash)
);
CREATE TABLE IF NOT EXISTS triage_cache (
    cache_key TEXT PRIMARY KEY,
    canonical_url TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL DEFAULT '',
    result_json TEXT NOT NULL,
    cached_at INTEGER NOT NULL
);
"""

VALID_DECIDERS = {"auto", "human"}


class AdvisoryCacheDB:
    def __init__(self, db_path: str):
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, timeout=5.0, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout=5000;")
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # -- lifecycle ---------------------------------------------------------
    def close(self) -> None:
        with self._lock:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- processed advisories ---------------------------------------------
    def is_seen(self, article_id: str) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT 1 FROM processed_advisories WHERE article_id = ?", (str(article_id),)
            ).fetchone()
        return row is not None

    def mark_seen(self, article_id, title, source, matched_app, severity, timestamp=None) -> None:
        ts = int(timestamp if timestamp is not None else time.time())
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO processed_advisories "
                "(article_id, title, source, matched_app, severity, first_seen_ts) VALUES (?,?,?,?,?,?)",
                (str(article_id), title, source, matched_app, severity, ts),
            )
            self.conn.commit()

    def mark_seen_many(self, items: Iterable[Tuple[object, object, object, object, object]]) -> int:
        """Batch-insert processed articles in a single transaction to minimize SQLite write contention."""
        ts = int(time.time())
        rows = [
            (str(aid), title, source, matched_app, severity, ts)
            for aid, title, source, matched_app, severity in items
            if aid is not None and str(aid).strip()
        ]
        if not rows:
            return 0
        with self._lock:
            self.conn.executemany(
                "INSERT OR REPLACE INTO processed_advisories "
                "(article_id, title, source, matched_app, severity, first_seen_ts) VALUES (?,?,?,?,?,?)",
                rows,
            )
            self.conn.commit()
        return len(rows)

    def delete_seen(self, article_ids: Iterable[str]) -> int:
        """Remove processed state for selected articles so they can be reprocessed."""
        ids = list(dict.fromkeys(
            str(article_id).strip()
            for article_id in article_ids
            if article_id is not None and str(article_id).strip()
        ))
        deleted = 0
        with self._lock:
            for start in range(0, len(ids), 900):
                batch = ids[start:start + 900]
                cursor = self.conn.execute(
                    "DELETE FROM processed_advisories WHERE article_id IN (%s)" % ",".join("?" for _ in batch),
                    batch,
                )
                deleted += cursor.rowcount
            if ids:
                self.conn.commit()
        return deleted

    def get_stats(self) -> Dict:
        with self._lock:
            total = self.conn.execute("SELECT COUNT(*) FROM processed_advisories").fetchone()[0]
            rows = self.conn.execute(
                "SELECT COALESCE(severity, 'UNKNOWN') AS sev, COUNT(*) AS n "
                "FROM processed_advisories GROUP BY sev"
            ).fetchall()
        return {"total_tracked": int(total), "by_severity": {r["sev"]: int(r["n"]) for r in rows}}

    # -- pair decisions ----------------------------------------------------
    @staticmethod
    def _pair_ids(left_id, right_id) -> Tuple[str, str]:
        left = str(left_id or "").strip()
        right = str(right_id or "").strip()
        if not left or not right:
            raise ValueError("Pair decision requires two non-empty article IDs")
        if left == right:
            raise ValueError("Pair decision requires two distinct article IDs")
        return tuple(sorted((left, right)))  # type: ignore[return-value]

    def get_pair_decisions(self) -> Dict[Tuple[str, str], Dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT article_id_low, article_id_high, same_event, decided_by, decided_at, reason, confidence "
                "FROM pair_decisions"
            ).fetchall()
        return {
            (r["article_id_low"], r["article_id_high"]): {
                "same_event": bool(r["same_event"]),
                "decided_by": r["decided_by"],
                "decided_at": r["decided_at"],
                "reason": r["reason"],
                "confidence": r["confidence"],
            }
            for r in rows
        }

    def get_pair_decision(self, left_id, right_id) -> Optional[Dict]:
        try:
            key = self._pair_ids(left_id, right_id)
        except ValueError:
            return None
        with self._lock:
            r = self.conn.execute(
                "SELECT same_event, decided_by, decided_at, reason, confidence FROM pair_decisions "
                "WHERE article_id_low = ? AND article_id_high = ?",
                key,
            ).fetchone()
        if not r:
            return None
        return {
            "same_event": bool(r["same_event"]),
            "decided_by": r["decided_by"],
            "decided_at": r["decided_at"],
            "reason": r["reason"],
            "confidence": r["confidence"],
        }

    def record_pair_decision(self, left_id, right_id, same_event, decided_by="auto", reason="", confidence=None) -> None:
        if decided_by not in VALID_DECIDERS:
            raise ValueError("decided_by must be 'auto' or 'human'")
        low, high = self._pair_ids(left_id, right_id)
        with self._lock:
            existing = self.conn.execute(
                "SELECT decided_by FROM pair_decisions WHERE article_id_low=? AND article_id_high=?",
                (low, high),
            ).fetchone()
            # Improvement: an automatic decision never overwrites a human one.
            if existing and existing["decided_by"] == "human" and decided_by == "auto":
                return
            self.conn.execute(
                "INSERT INTO pair_decisions (article_id_low, article_id_high, same_event, decided_by, reason, confidence) "
                "VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(article_id_low, article_id_high) DO UPDATE SET "
                "same_event = excluded.same_event, decided_by = excluded.decided_by, "
                "reason = excluded.reason, confidence = excluded.confidence, decided_at = CURRENT_TIMESTAMP",
                (low, high, 1 if same_event else 0, decided_by, str(reason or ""), confidence),
            )
            self.conn.commit()

    def prune_stale_pair_decisions(self, older_than_days=90) -> int:
        if isinstance(older_than_days, bool) or not isinstance(older_than_days, int) or older_than_days <= 0:
            raise ValueError("older_than_days must be a positive integer")
        with self._lock:
            cur = self.conn.execute(
                "DELETE FROM pair_decisions WHERE decided_by = 'auto' AND decided_at < datetime('now', ?)",
                ("-%d days" % older_than_days,),
            )
            self.conn.commit()
            return cur.rowcount

    # -- sent ledger -------------------------------------------------------
    def get_sent_ledger(self, advisory_id) -> List[Dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT advisory_id, recipient_team, sent_at, content_hash FROM sent_ledger "
                "WHERE advisory_id = ? ORDER BY sent_at",
                (str(advisory_id),),
            ).fetchall()
        return [dict(r) for r in rows]

    def has_sent_content(self, advisory_id, recipient_team, content_hash) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT 1 FROM sent_ledger WHERE advisory_id=? AND recipient_team=? AND content_hash=?",
                (str(advisory_id), str(recipient_team), str(content_hash)),
            ).fetchone()
        return row is not None

    def record_sent(self, advisory_id, recipient_team, sent_at, content_hash) -> bool:
        with self._lock:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO sent_ledger (advisory_id, recipient_team, sent_at, content_hash) VALUES (?,?,?,?)",
                (str(advisory_id), str(recipient_team), str(sent_at), str(content_hash)),
            )
            self.conn.commit()
            return cur.rowcount == 1

    # -- triage cache ------------------------------------------------------
    @staticmethod
    def _triage_cache_key(canonical_url: str, content_hash: str) -> str:
        raw = "%s|%s" % (str(canonical_url or "").strip(), str(content_hash or "").strip())
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get_triage_cache(self, canonical_url: str, content_hash: str, max_age_seconds: int = 7 * 86400) -> Optional[Dict]:
        key = self._triage_cache_key(canonical_url, content_hash)
        now = int(time.time())
        with self._lock:
            row = self.conn.execute(
                "SELECT result_json, cached_at FROM triage_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
        if not row:
            return None
        if max_age_seconds > 0 and (now - int(row["cached_at"] or 0)) > max_age_seconds:
            return None
        try:
            data = json.loads(row["result_json"])
            return data if isinstance(data, dict) else None
        except (ValueError, TypeError):
            return None

    def set_triage_cache(self, canonical_url: str, content_hash: str, result: Dict) -> None:
        if not isinstance(result, dict):
            return
        key = self._triage_cache_key(canonical_url, content_hash)
        now = int(time.time())
        payload = json.dumps(result, ensure_ascii=False, default=str)
        with self._lock:
            self.conn.execute(
                "INSERT INTO triage_cache (cache_key, canonical_url, content_hash, result_json, cached_at) "
                "VALUES (?,?,?,?,?) "
                "ON CONFLICT(cache_key) DO UPDATE SET result_json = excluded.result_json, cached_at = excluded.cached_at",
                (key, str(canonical_url or ""), str(content_hash or ""), payload, now),
            )
            self.conn.commit()
