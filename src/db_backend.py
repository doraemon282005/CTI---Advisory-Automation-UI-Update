"""Synchronized multi-user database backend (PostgreSQL 16+ or SQLite WAL).

Provides:
- Unified SQL execution across PostgreSQL (``postgresql://...``) and SQLite (``sqlite:///...`` / file path).
- Optimistic concurrency control (``version`` column) for concurrent analyst edits/approvals.
- Atomic published ledger, distributed per-org job locks, persistent job state, and encrypted org secrets.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import quote, unquote


class ConcurrencyConflictError(RuntimeError):
    """Raised when two users attempt to update the same advisory version concurrently."""


def is_postgres_url(db_url: str) -> bool:
    low = str(db_url or "").strip().lower()
    return low.startswith(("postgresql://", "postgres://"))


def resolve_database_url(explicit_url: Optional[str] = None) -> str:
    """Resolve database URL across CTI_DATABASE_URL and Neon/Vercel standard env vars."""
    for candidate in (
        explicit_url,
        os.environ.get("CTI_DATABASE_URL"),
        os.environ.get("DATABASE_URL"),
        os.environ.get("POSTGRES_URL"),
    ):
        val = str(candidate or "").strip()
        if val:
            return val
    return ""


def resolve_unpooled_database_url() -> str:
    """Resolve direct non-PgBouncer URL when Neon/Vercel provides one (for session advisory locks)."""
    for candidate in (
        os.environ.get("CTI_DATABASE_URL_UNPOOLED"),
        os.environ.get("DATABASE_URL_UNPOOLED"),
        os.environ.get("POSTGRES_URL_NON_POOLING"),
    ):
        val = str(candidate or "").strip()
        if val:
            return val
    return ""


def _is_pooler_url(db_url: str) -> bool:
    return "-pooler." in str(db_url or "").lower() or "pgbouncer=true" in str(db_url or "").lower()


def normalize_postgres_url(db_url: str) -> str:
    """Percent-encode special characters (like '@') in unencoded userinfo credentials."""
    raw = str(db_url or "").strip()
    if "://" not in raw:
        return raw
    scheme, rest = raw.split("://", 1)
    if "/" in rest:
        authority, tail = rest.split("/", 1)
        suffix = "/" + tail
    elif "?" in rest:
        authority, tail = rest.split("?", 1)
        suffix = "?" + tail
    else:
        authority, suffix = rest, ""
    if "@" not in authority:
        return raw
    userinfo, hostport = authority.rsplit("@", 1)
    if ":" in userinfo:
        user, password = userinfo.split(":", 1)
        safe_userinfo = f"{quote(unquote(user), safe='')}:{quote(unquote(password), safe='')}"
    else:
        safe_userinfo = quote(unquote(userinfo), safe="")
    return f"{scheme}://{safe_userinfo}@{hostport}{suffix}"


def _sqlite_path_from_url(db_url: str) -> str:
    raw = str(db_url or "").strip()
    if raw.startswith("sqlite:///"):
        return raw[len("sqlite:///"):]
    if raw.startswith("sqlite://"):
        return raw[len("sqlite://"):]
    return raw


_SQLITE_TABLES = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    display_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL CHECK (role IN ('admin', 'reviewer', 'viewer')),
    password_hash TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    must_change_password INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    active_org_id TEXT NOT NULL DEFAULT 'vil',
    expires_at REAL NOT NULL,
    last_seen_at REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS organizations (
    org_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    is_vil INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS user_org_memberships (
    username TEXT NOT NULL,
    org_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (username, org_id)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS org_secrets (
    org_id TEXT NOT NULL,
    secret_key TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (org_id, secret_key)
);
CREATE TABLE IF NOT EXISTS advisories (
    org_id TEXT NOT NULL,
    scan_date TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'miscellaneous',
    review_decision TEXT NOT NULL DEFAULT 'Selected',
    advisory_type TEXT NOT NULL DEFAULT 'Patching',
    severity TEXT NOT NULL DEFAULT 'UNASSESSED',
    advisory_heading TEXT NOT NULL DEFAULT '',
    approved_source_hash TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL DEFAULT '',
    approved_at TEXT NOT NULL DEFAULT '',
    published_by TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (org_id, scan_date, advisory_id)
);
CREATE TABLE IF NOT EXISTS published_advisories (
    org_id TEXT NOT NULL,
    scan_date TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'miscellaneous',
    advisory_type TEXT NOT NULL DEFAULT 'Patching',
    advisory_heading TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'UNASSESSED',
    approved_by TEXT NOT NULL DEFAULT '',
    approved_at TEXT NOT NULL DEFAULT '',
    published_by TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    PRIMARY KEY (org_id, scan_date, advisory_id)
);
CREATE TABLE IF NOT EXISTS org_job_locks (
    org_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    owner_node TEXT NOT NULL DEFAULT '',
    acquired_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS distributed_jobs (
    job_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    job_type TEXT NOT NULL,
    status TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT '',
    current_step INTEGER NOT NULL DEFAULT 0,
    total_steps INTEGER NOT NULL DEFAULT 0,
    percent INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL DEFAULT '',
    finished_at TEXT NOT NULL DEFAULT '',
    result_json TEXT NOT NULL DEFAULT '{}',
    error TEXT NOT NULL DEFAULT '',
    logs_json TEXT NOT NULL DEFAULT '[]',
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS continuous_learning_state (
    org_id TEXT PRIMARY KEY,
    state_json TEXT NOT NULL DEFAULT '{}',
    version INTEGER NOT NULL DEFAULT 1,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS worker_runs (
    org_id TEXT NOT NULL,
    run_date TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    next_retry_at REAL NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL DEFAULT '',
    finished_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, run_date)
);
CREATE TABLE IF NOT EXISTS org_files (
    org_id TEXT NOT NULL,
    file_key TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    payload_b64 TEXT NOT NULL,
    sha256 TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (org_id, file_key)
);
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_advisories_org_date ON advisories (org_id, scan_date);
CREATE INDEX IF NOT EXISTS idx_jobs_org_updated ON distributed_jobs (org_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log (ts);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires_at);
"""

_PG_TABLES = _SQLITE_TABLES.replace(
    "id INTEGER PRIMARY KEY AUTOINCREMENT",
    "id BIGSERIAL PRIMARY KEY",
).replace("REAL", "DOUBLE PRECISION")


class SyncDatabase:
    """Thread-safe PostgreSQL / SQLite database facade for multi-user synchronized deployment."""

    def __init__(self, db_url: str, *, min_pool_size: Optional[int] = None, max_pool_size: Optional[int] = None):
        self.db_url = str(db_url or "").strip()
        self.is_pg = is_postgres_url(self.db_url)
        self._lock = threading.RLock()
        self._tx_local = threading.local()
        self._pg_driver = None
        self._pg_pool = None
        is_serverless = os.environ.get("VERCEL", "").strip().lower() in ("1", "true", "yes")
        default_min = 1 if is_serverless else 2
        default_max = 4 if is_serverless else 12
        env_min = int(os.environ.get("CTI_DB_POOL_MIN", str(default_min)) or default_min)
        env_max = int(os.environ.get("CTI_DB_POOL_MAX", str(default_max)) or default_max)
        self._min_pool_size = max(1, int(min_pool_size if min_pool_size is not None else env_min))
        self._max_pool_size = max(self._min_pool_size, int(max_pool_size if max_pool_size is not None else env_max))
        if self.is_pg:
            self._pg_pool = self._init_pg_pool(self.db_url)
            self._conn = self._connect_pg(self.db_url) if self._pg_pool is None else None
        else:
            path = _sqlite_path_from_url(self.db_url)
            if path != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(path, timeout=15.0, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA busy_timeout=15000;")
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
        self.init_schema()

    def _pg_connect_kwargs(self, url: str, *, autocommit: bool = False) -> Dict[str, Any]:
        from psycopg.rows import dict_row

        kw: Dict[str, Any] = {"row_factory": dict_row, "autocommit": autocommit}
        # Disable server-side prepared statements on Neon/PgBouncer transaction poolers
        if _is_pooler_url(url) or os.environ.get("CTI_PG_PREPARE_THRESHOLD", "").strip().lower() == "none":
            kw["prepare_threshold"] = None
        return kw

    def _init_pg_pool(self, url: str):
        safe_url = normalize_postgres_url(url)
        try:
            from psycopg_pool import ConnectionPool

            self._pg_driver = "psycopg"
            kw = self._pg_connect_kwargs(url, autocommit=False)
            check_fn = getattr(ConnectionPool, "check_connection", None)
            pool_kw: Dict[str, Any] = {
                "conninfo": safe_url,
                "min_size": self._min_pool_size,
                "max_size": self._max_pool_size,
                "kwargs": kw,
                "open": True,
            }
            if check_fn is not None:
                pool_kw["check"] = check_fn
            return ConnectionPool(**pool_kw)
        except ImportError:
            return None

    def _connect_pg(self, url: str, *, autocommit: bool = False):
        safe_url = normalize_postgres_url(url)
        try:
            import psycopg

            self._pg_driver = "psycopg"
            return psycopg.connect(safe_url, **self._pg_connect_kwargs(url, autocommit=autocommit))
        except ImportError:
            import psycopg2
            import psycopg2.extras

            self._pg_driver = "psycopg2"
            conn = psycopg2.connect(safe_url)
            conn.autocommit = autocommit
            return conn

    @contextmanager
    def _pg_conn(self):
        tx_conn = getattr(self._tx_local, "conn", None)
        if tx_conn is not None:
            yield tx_conn
            return
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn:
                yield conn
        else:
            with self._lock:
                self._ensure_pg_conn()
                yield self._conn

    def _adapt_sql(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.is_pg else sql

    def init_schema(self) -> None:
        if self.is_pg:
            with self._pg_conn() as conn:
                cur = conn.cursor()
                for stmt in _PG_TABLES.split(";"):
                    s = stmt.strip()
                    if s:
                        cur.execute(s)
                # Ensure sessions.last_seen_at exists on upgraded databases
                cur.execute(
                    "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_seen_at DOUBLE PRECISION NOT NULL DEFAULT 0"
                )
                cur.execute(
                    "INSERT INTO schema_migrations (version, name) VALUES (1, 'base_schema') ON CONFLICT DO NOTHING"
                )
                cur.execute(
                    "INSERT INTO schema_migrations (version, name) VALUES (2, 'continuous_learning_and_indexes') ON CONFLICT DO NOTHING"
                )
                cur.execute(
                    "INSERT INTO schema_migrations (version, name) VALUES (3, 'sessions_last_seen_at') ON CONFLICT DO NOTHING"
                )
                cur.execute(
                    "INSERT INTO schema_migrations (version, name) VALUES (4, 'worker_runs') ON CONFLICT DO NOTHING"
                )
                cur.execute(
                    "INSERT INTO schema_migrations (version, name) VALUES (5, 'org_files') ON CONFLICT DO NOTHING"
                )
                conn.commit()
        else:
            with self._lock:
                self._conn.executescript(_SQLITE_TABLES)
                cols = {r[1] for r in self._conn.execute("PRAGMA table_info(sessions)").fetchall()}
                if "last_seen_at" not in cols:
                    self._conn.execute("ALTER TABLE sessions ADD COLUMN last_seen_at REAL NOT NULL DEFAULT 0")
                self._conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, name) VALUES (1, 'base_schema')"
                )
                self._conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, name) VALUES (2, 'continuous_learning_and_indexes')"
                )
                self._conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, name) VALUES (3, 'sessions_last_seen_at')"
                )
                self._conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, name) VALUES (4, 'worker_runs')"
                )
                self._conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, name) VALUES (5, 'org_files')"
                )
                self._conn.commit()

    def close(self) -> None:
        with self._lock:
            if self._pg_pool is not None:
                try:
                    self._pg_pool.close()
                except Exception:
                    pass
                self._pg_pool = None
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass

    def _ensure_pg_conn(self) -> None:
        if not self.is_pg or self._pg_pool is not None:
            return
        try:
            cur = self._conn.cursor()
            cur.execute("SELECT 1")
            cur.fetchone()
        except Exception:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = self._connect_pg(self.db_url)

    @contextmanager
    def transaction(self) -> Iterator[None]:
        if self.is_pg and self._pg_pool is not None:
            depth = int(getattr(self._tx_local, "depth", 0))
            if depth > 0:
                self._tx_local.depth = depth + 1
                try:
                    yield
                finally:
                    self._tx_local.depth = depth
                return
            with self._pg_pool.connection() as conn:
                self._tx_local.conn = conn
                self._tx_local.depth = 1
                try:
                    yield
                    conn.commit()
                except Exception:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
                    raise
                finally:
                    self._tx_local.conn = None
                    self._tx_local.depth = 0
            return
        with self._lock:
            self._ensure_pg_conn()
            try:
                yield
                self._conn.commit()
            except Exception:
                try:
                    self._conn.rollback()
                except Exception:
                    pass
                raise

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        adapted = self._adapt_sql(sql)
        if self.is_pg:
            in_tx = int(getattr(self._tx_local, "depth", 0)) > 0
            with self._pg_conn() as conn:
                cur = conn.cursor()
                cur.execute(adapted, tuple(params))
                if not in_tx:
                    conn.commit()
                return int(cur.rowcount or 0)
        with self._lock:
            cur = self._conn.execute(adapted, tuple(params))
            self._conn.commit()
            return int(cur.rowcount or 0)

    def fetchone(self, sql: str, params: Sequence[Any] = ()) -> Optional[Dict[str, Any]]:
        adapted = self._adapt_sql(sql)
        if self.is_pg:
            with self._pg_conn() as conn:
                cur = conn.cursor()
                cur.execute(adapted, tuple(params))
                row = cur.fetchone()
                if row is None:
                    return None
                if isinstance(row, dict):
                    return dict(row)
                cols = [d[0] for d in cur.description]
                return dict(zip(cols, row))
        with self._lock:
            row = self._conn.execute(adapted, tuple(params)).fetchone()
            return dict(row) if row is not None else None

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        adapted = self._adapt_sql(sql)
        if self.is_pg:
            with self._pg_conn() as conn:
                cur = conn.cursor()
                cur.execute(adapted, tuple(params))
                rows = cur.fetchall()
                if not rows:
                    return []
                if isinstance(rows[0], dict):
                    return [dict(r) for r in rows]
                cols = [d[0] for d in cur.description]
                return [dict(zip(cols, r)) for r in rows]
        with self._lock:
            rows = self._conn.execute(adapted, tuple(params)).fetchall()
            return [dict(r) for r in rows]

    # -- Advisory Repository with Optimistic Locking -----------------------
    def upsert_daily_advisories(
        self,
        org_id: str,
        scan_date: str,
        records: Sequence[Dict[str, Any]],
        *,
        actor: str = "system",
        replace_date: bool = False,
    ) -> None:
        now = datetime.now().isoformat(timespec="seconds")
        with self.transaction():
            if replace_date:
                self._exec_in_tx("DELETE FROM advisories WHERE org_id = ? AND scan_date = ?", (org_id, scan_date))
            for rec in records:
                adv_id = str(rec.get("advisory_id") or "").strip()
                if not adv_id:
                    continue
                payload = json.dumps(rec, ensure_ascii=False, default=str)
                existing = self._fetchone_in_tx(
                    "SELECT version FROM advisories WHERE org_id = ? AND scan_date = ? AND advisory_id = ?",
                    (org_id, scan_date, adv_id),
                )
                if existing is None:
                    self._exec_in_tx(
                        "INSERT INTO advisories (org_id, scan_date, advisory_id, category, review_decision, "
                        "advisory_type, severity, advisory_heading, approved_source_hash, approved_by, approved_at, "
                        "published_by, published_at, version, payload_json, updated_by, updated_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            org_id, scan_date, adv_id,
                            str(rec.get("route") or rec.get("category") or "miscellaneous"),
                            str(rec.get("review_decision") or "Selected"),
                            str(rec.get("advisory_type") or "Patching"),
                            str(rec.get("severity") or "UNASSESSED"),
                            str(rec.get("advisory_heading") or rec.get("title") or ""),
                            str(rec.get("approved_source_hash") or ""),
                            str(rec.get("approved_by") or ""),
                            str(rec.get("approved_at") or ""),
                            str(rec.get("published_by") or ""),
                            str(rec.get("published_at") or ""),
                            1,
                            payload,
                            actor,
                            now,
                        ),
                    )
                else:
                    new_ver = int(existing["version"]) + 1
                    self._exec_in_tx(
                        "UPDATE advisories SET category=?, review_decision=?, advisory_type=?, severity=?, "
                        "advisory_heading=?, approved_source_hash=?, approved_by=?, approved_at=?, "
                        "published_by=?, published_at=?, version=?, payload_json=?, updated_by=?, updated_at=? "
                        "WHERE org_id=? AND scan_date=? AND advisory_id=?",
                        (
                            str(rec.get("route") or rec.get("category") or "miscellaneous"),
                            str(rec.get("review_decision") or "Selected"),
                            str(rec.get("advisory_type") or "Patching"),
                            str(rec.get("severity") or "UNASSESSED"),
                            str(rec.get("advisory_heading") or rec.get("title") or ""),
                            str(rec.get("approved_source_hash") or ""),
                            str(rec.get("approved_by") or ""),
                            str(rec.get("approved_at") or ""),
                            str(rec.get("published_by") or ""),
                            str(rec.get("published_at") or ""),
                            new_ver,
                            payload,
                            actor,
                            now,
                            org_id, scan_date, adv_id,
                        ),
                    )

    def update_advisory_optimistic(
        self,
        org_id: str,
        scan_date: str,
        advisory_id: str,
        record: Dict[str, Any],
        *,
        expected_version: Optional[int],
        actor: str = "analyst",
    ) -> int:
        """Update an advisory row, raising ConcurrencyConflictError if expected_version does not match."""
        now = datetime.now().isoformat(timespec="seconds")
        payload = json.dumps(record, ensure_ascii=False, default=str)
        with self.transaction():
            cur = self._fetchone_in_tx(
                "SELECT version FROM advisories WHERE org_id = ? AND scan_date = ? AND advisory_id = ?",
                (org_id, scan_date, advisory_id),
            )
            if cur is None:
                self._exec_in_tx(
                    "INSERT INTO advisories (org_id, scan_date, advisory_id, category, review_decision, "
                    "advisory_type, severity, advisory_heading, approved_source_hash, approved_by, approved_at, "
                    "published_by, published_at, version, payload_json, updated_by, updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        org_id, scan_date, advisory_id,
                        str(record.get("route") or record.get("category") or "miscellaneous"),
                        str(record.get("review_decision") or "Selected"),
                        str(record.get("advisory_type") or "Patching"),
                        str(record.get("severity") or "UNASSESSED"),
                        str(record.get("advisory_heading") or record.get("title") or ""),
                        str(record.get("approved_source_hash") or ""),
                        str(record.get("approved_by") or ""),
                        str(record.get("approved_at") or ""),
                        str(record.get("published_by") or ""),
                        str(record.get("published_at") or ""),
                        1,
                        payload,
                        actor,
                        now,
                    ),
                )
                return 1
            current_ver = int(cur["version"])
            if expected_version is not None and int(expected_version) != current_ver:
                raise ConcurrencyConflictError(
                    "Advisory %s was modified by another user (expected version %s, current %s). Reload and retry."
                    % (advisory_id, expected_version, current_ver)
                )
            next_ver = current_ver + 1
            changed = self._exec_in_tx(
                "UPDATE advisories SET category=?, review_decision=?, advisory_type=?, severity=?, "
                "advisory_heading=?, approved_source_hash=?, approved_by=?, approved_at=?, "
                "published_by=?, published_at=?, version=?, payload_json=?, updated_by=?, updated_at=? "
                "WHERE org_id=? AND scan_date=? AND advisory_id=? AND version=?",
                (
                    str(record.get("route") or record.get("category") or "miscellaneous"),
                    str(record.get("review_decision") or "Selected"),
                    str(record.get("advisory_type") or "Patching"),
                    str(record.get("severity") or "UNASSESSED"),
                    str(record.get("advisory_heading") or record.get("title") or ""),
                    str(record.get("approved_source_hash") or ""),
                    str(record.get("approved_by") or ""),
                    str(record.get("approved_at") or ""),
                    str(record.get("published_by") or ""),
                    str(record.get("published_at") or ""),
                    next_ver,
                    payload,
                    actor,
                    now,
                    org_id, scan_date, advisory_id, current_ver,
                ),
            )
            if changed == 0:
                raise ConcurrencyConflictError("Concurrent modification detected for advisory %s" % advisory_id)
            return next_ver

    def list_advisory_versions(self, org_id: str, scan_date: str) -> Dict[str, int]:
        rows = self.fetchall(
            "SELECT advisory_id, version FROM advisories WHERE org_id = ? AND scan_date = ?",
            (org_id, scan_date),
        )
        return {str(r["advisory_id"]): int(r["version"]) for r in rows}

    def list_daily_advisories(self, org_id: str, scan_date: str) -> Dict[str, Dict[str, Any]]:
        """Return authoritative advisory payloads + metadata keyed by advisory_id."""
        rows = self.fetchall(
            "SELECT advisory_id, version, updated_by, updated_at, published_by, published_at, payload_json "
            "FROM advisories WHERE org_id = ? AND scan_date = ?",
            (org_id, scan_date),
        )
        out: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            adv_id = str(r.get("advisory_id") or "")
            if not adv_id:
                continue
            try:
                rec = json.loads(r.get("payload_json") or "{}")
                if not isinstance(rec, dict):
                    rec = {}
            except (ValueError, TypeError):
                rec = {}
            rec["advisory_id"] = adv_id
            rec["version"] = int(r.get("version") or 1)
            rec["updated_by"] = str(r.get("updated_by") or "")
            rec["updated_at"] = str(r.get("updated_at") or "")
            if r.get("published_by"):
                rec["published_by"] = str(r["published_by"])
            if r.get("published_at"):
                rec["published_at"] = str(r["published_at"])
            out[adv_id] = rec
        return out

    @contextmanager
    def org_advisory_lock(self, org_id: str) -> Iterator[None]:
        """Acquire a cluster-wide advisory mutex on a DEDICATED direct PostgreSQL connection.

        Uses ``DATABASE_URL_UNPOOLED`` / ``POSTGRES_URL_NON_POOLING`` when running behind a
        PgBouncer transaction pooler (such as Neon's ``-pooler`` host). If only a pooler URL
        is available with no direct URL, falls back safely without holding a session lock on a
        transaction-pooled backend.
        """
        if not self.is_pg:
            yield
            return
        lock_url = resolve_unpooled_database_url() or self.db_url
        if _is_pooler_url(lock_url):
            yield
            return
        lock_conn = self._connect_pg(lock_url, autocommit=True)
        try:
            cur = lock_conn.cursor()
            cur.execute("SELECT pg_advisory_lock(hashtext(%s))", (str(org_id or "vil"),))
            yield
        finally:
            try:
                cur2 = lock_conn.cursor()
                cur2.execute("SELECT pg_advisory_unlock(hashtext(%s))", (str(org_id or "vil"),))
            except Exception:
                pass
            try:
                lock_conn.close()
            except Exception:
                pass

    def record_published_advisories(
        self,
        org_id: str,
        scan_date: str,
        records: Sequence[Dict[str, Any]],
    ) -> int:
        count = 0
        with self.transaction():
            for rec in records:
                adv_id = str(rec.get("advisory_id") or "").strip()
                if not adv_id:
                    continue
                payload = json.dumps(rec, ensure_ascii=False, default=str)
                self._exec_in_tx(
                    "INSERT INTO published_advisories (org_id, scan_date, advisory_id, category, advisory_type, "
                    "advisory_heading, severity, approved_by, approved_at, published_by, published_at, payload_json) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(org_id, scan_date, advisory_id) DO UPDATE SET "
                    "category=excluded.category, advisory_type=excluded.advisory_type, "
                    "advisory_heading=excluded.advisory_heading, severity=excluded.severity, "
                    "approved_by=excluded.approved_by, approved_at=excluded.approved_at, "
                    "published_by=excluded.published_by, published_at=excluded.published_at, "
                    "payload_json=excluded.payload_json",
                    (
                        org_id, scan_date, adv_id,
                        str(rec.get("route") or rec.get("category") or "miscellaneous"),
                        str(rec.get("advisory_type") or "Patching"),
                        str(rec.get("advisory_heading") or rec.get("title") or ""),
                        str(rec.get("severity") or "UNASSESSED"),
                        str(rec.get("approved_by") or ""),
                        str(rec.get("approved_at") or ""),
                        str(rec.get("published_by") or ""),
                        str(rec.get("published_at") or ""),
                        payload,
                    ),
                )
                count += 1
        return count

    def list_published_advisories(self, org_id: str, scan_date: Optional[str] = None) -> List[Dict[str, Any]]:
        if scan_date:
            rows = self.fetchall(
                "SELECT payload_json FROM published_advisories WHERE org_id = ? AND scan_date = ? ORDER BY published_at DESC",
                (org_id, scan_date),
            )
        else:
            rows = self.fetchall(
                "SELECT payload_json FROM published_advisories WHERE org_id = ? ORDER BY scan_date DESC, published_at DESC",
                (org_id,),
            )
        out: List[Dict[str, Any]] = []
        for r in rows:
            try:
                out.append(json.loads(r["payload_json"]))
            except (ValueError, TypeError):
                pass
        return out

    # -- Distributed Org Job Locks & Job State -----------------------------
    def try_acquire_org_lock(self, org_id: str, job_id: str, ttl_seconds: int = 3600, owner_node: str = "") -> bool:
        now = time.time()
        exp = now + max(10, int(ttl_seconds))
        with self.transaction():
            self._exec_in_tx("DELETE FROM org_job_locks WHERE org_id = ? AND expires_at <= ?", (org_id, now))
            existing = self._fetchone_in_tx("SELECT job_id FROM org_job_locks WHERE org_id = ?", (org_id,))
            if existing is not None:
                return False
            self._exec_in_tx(
                "INSERT INTO org_job_locks (org_id, job_id, owner_node, acquired_at, expires_at) VALUES (?,?,?,?,?)",
                (org_id, job_id, owner_node or os.environ.get("COMPUTERNAME", "node"), now, exp),
            )
            return True

    def release_org_lock(self, org_id: str, job_id: Optional[str] = None) -> None:
        if job_id:
            self.execute("DELETE FROM org_job_locks WHERE org_id = ? AND job_id = ?", (org_id, job_id))
        else:
            self.execute("DELETE FROM org_job_locks WHERE org_id = ?", (org_id,))

    def upsert_job_state(self, snap: Dict[str, Any]) -> None:
        now = time.time()
        self.execute(
            "INSERT INTO distributed_jobs (job_id, org_id, job_type, status, stage, current_step, total_steps, "
            "percent, message, started_at, finished_at, result_json, error, logs_json, cancel_requested, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(job_id) DO UPDATE SET "
            "status=excluded.status, stage=excluded.stage, current_step=excluded.current_step, "
            "total_steps=excluded.total_steps, percent=excluded.percent, message=excluded.message, "
            "finished_at=excluded.finished_at, result_json=excluded.result_json, error=excluded.error, "
            "logs_json=excluded.logs_json, updated_at=excluded.updated_at",
            (
                str(snap["job_id"]),
                str(snap.get("org_id") or "vil"),
                str(snap.get("job_type") or ""),
                str(snap.get("status") or "idle"),
                str(snap.get("stage") or ""),
                int(snap.get("current") or 0),
                int(snap.get("total") or 0),
                int(snap.get("percent") or 0),
                str(snap.get("message") or ""),
                str(snap.get("started_at") or ""),
                str(snap.get("finished_at") or ""),
                json.dumps(snap.get("result"), default=str) if snap.get("result") is not None else "null",
                str(snap.get("error") or ""),
                json.dumps(snap.get("logs") or [], default=str),
                1 if snap.get("cancel_requested") else 0,
                now,
            ),
        )

    def request_job_cancel(self, org_id: str) -> bool:
        changed = self.execute(
            "UPDATE distributed_jobs SET cancel_requested = 1 WHERE org_id = ? AND status = 'running'",
            (org_id,),
        )
        return changed > 0

    def is_job_cancel_requested(self, job_id: str) -> bool:
        row = self.fetchone("SELECT cancel_requested FROM distributed_jobs WHERE job_id = ?", (job_id,))
        return bool(row and int(row.get("cancel_requested") or 0) == 1)

    def get_latest_org_job(self, org_id: str) -> Optional[Dict[str, Any]]:
        row = self.fetchone(
            "SELECT * FROM distributed_jobs WHERE org_id = ? ORDER BY updated_at DESC LIMIT 1",
            (org_id,),
        )
        if not row:
            return None
        try:
            result = json.loads(row["result_json"]) if row.get("result_json") else None
        except (ValueError, TypeError):
            result = None
        try:
            logs = json.loads(row["logs_json"]) if row.get("logs_json") else []
        except (ValueError, TypeError):
            logs = []
        return {
            "job_id": row["job_id"],
            "org_id": row["org_id"],
            "job_type": row["job_type"],
            "status": row["status"],
            "stage": row["stage"],
            "current": int(row["current_step"] or 0),
            "total": int(row["total_steps"] or 0),
            "percent": int(row["percent"] or 0),
            "message": row["message"],
            "started_at": row["started_at"] or None,
            "finished_at": row["finished_at"] or None,
            "result": result,
            "error": row["error"] or None,
            "logs": logs,
        }

    # -- Internal tx helpers (caller holds self.transaction()) -------------
    def _exec_in_tx(self, sql: str, params: Sequence[Any]) -> int:
        adapted = self._adapt_sql(sql)
        if self.is_pg:
            with self._pg_conn() as conn:
                cur = conn.cursor()
                cur.execute(adapted, tuple(params))
                return int(cur.rowcount or 0)
        cur = self._conn.execute(adapted, tuple(params))
        return int(cur.rowcount or 0)

    def _fetchone_in_tx(self, sql: str, params: Sequence[Any]) -> Optional[Dict[str, Any]]:
        adapted = self._adapt_sql(sql)
        if self.is_pg:
            with self._pg_conn() as conn:
                cur = conn.cursor()
                cur.execute(adapted, tuple(params))
                row = cur.fetchone()
                if row is None:
                    return None
                if isinstance(row, dict):
                    return dict(row)
                cols = [d[0] for d in cur.description]
                return dict(zip(cols, row))
        row = self._conn.execute(adapted, tuple(params)).fetchone()
        return dict(row) if row is not None else None


# ---------------------------------------------------------------------------
# Authenticated Encryption Helper for Multi-Node Org Secrets
# ---------------------------------------------------------------------------
    def get_learning_state(self, org_id: str) -> Optional[Dict[str, Any]]:
        row = self.fetchone(
            "SELECT state_json, version, updated_by, updated_at FROM continuous_learning_state WHERE org_id = ?",
            (str(org_id or "vil"),),
        )
        if not row:
            return None
        try:
            payload = json.loads(row.get("state_json") or "{}")
        except Exception:
            payload = {}
        return {
            "state": payload,
            "version": int(row.get("version") or 1),
            "updated_by": row.get("updated_by") or "",
            "updated_at": row.get("updated_at") or "",
        }

    def save_learning_state(self, org_id: str, state: Dict[str, Any], actor: str = "system") -> int:
        oid = str(org_id or "vil")
        encoded = json.dumps(state, ensure_ascii=False)
        now_s = datetime.now().isoformat(timespec="seconds")
        with self.transaction():
            existing = self.fetchone(
                "SELECT version FROM continuous_learning_state WHERE org_id = ?",
                (oid,),
            )
            if existing:
                next_ver = int(existing.get("version") or 1) + 1
                self.execute(
                    "UPDATE continuous_learning_state SET state_json = ?, version = ?, updated_by = ?, updated_at = ? WHERE org_id = ?",
                    (encoded, next_ver, str(actor or "system"), now_s, oid),
                )
                return next_ver
            self.execute(
                "INSERT INTO continuous_learning_state (org_id, state_json, version, updated_by, updated_at) VALUES (?,?,?,?,?)",
                (oid, encoded, 1, str(actor or "system"), now_s),
            )
            return 1


    def delete_learning_state(self, org_id: str) -> None:
        self.execute(
            "DELETE FROM continuous_learning_state WHERE org_id = ?",
            (str(org_id or "vil"),),
        )

    # -- DB-backed Org Files (for stateless serverless cold starts) ---------
    def save_org_file(
        self,
        org_id: str,
        file_key: str,
        rel_path: str,
        content: bytes,
        actor: str = "system",
    ) -> str:
        oid = str(org_id or "vil")
        digest = hashlib.sha256(content).hexdigest()
        b64 = base64.b64encode(content).decode("ascii")
        now_s = datetime.now().isoformat(timespec="seconds")
        with self.transaction():
            existing = self.fetchone(
                "SELECT 1 FROM org_files WHERE org_id = ? AND file_key = ?",
                (oid, file_key),
            )
            if existing:
                self.execute(
                    "UPDATE org_files SET rel_path = ?, payload_b64 = ?, sha256 = ?, updated_by = ?, updated_at = ? "
                    "WHERE org_id = ? AND file_key = ?",
                    (rel_path, b64, digest, str(actor or "system"), now_s, oid, file_key),
                )
            else:
                self.execute(
                    "INSERT INTO org_files (org_id, file_key, rel_path, payload_b64, sha256, updated_by, updated_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (oid, file_key, rel_path, b64, digest, str(actor or "system"), now_s),
                )
        return digest

    def list_org_files(self, org_id: str) -> List[Dict[str, Any]]:
        rows = self.fetchall(
            "SELECT file_key, rel_path, payload_b64, sha256, updated_by, updated_at "
            "FROM org_files WHERE org_id = ?",
            (str(org_id or "vil"),),
        )
        out: List[Dict[str, Any]] = []
        for r in rows:
            try:
                raw = base64.b64decode((r.get("payload_b64") or "").encode("ascii"))
            except Exception:
                continue
            out.append({
                "file_key": r["file_key"],
                "rel_path": r["rel_path"],
                "content": raw,
                "sha256": r.get("sha256") or "",
                "updated_by": r.get("updated_by") or "",
                "updated_at": r.get("updated_at") or "",
            })
        return out

    def delete_org_file(self, org_id: str, file_key: str) -> None:
        self.execute(
            "DELETE FROM org_files WHERE org_id = ? AND file_key = ?",
            (str(org_id or "vil"), str(file_key)),
        )

    # -- Persistent Worker Schedule & Retry State -------------------------
    def get_worker_run(self, org_id: str, run_date: str) -> Optional[Dict[str, Any]]:
        return self.fetchone(
            "SELECT org_id, run_date, status, attempts, last_error, next_retry_at, started_at, finished_at "
            "FROM worker_runs WHERE org_id = ? AND run_date = ?",
            (str(org_id or "vil"), str(run_date)),
        )

    def record_worker_run(
        self,
        org_id: str,
        run_date: str,
        status: str,
        *,
        attempts: int = 1,
        last_error: str = "",
        next_retry_at: float = 0.0,
        started_at: str = "",
        finished_at: str = "",
    ) -> None:
        oid = str(org_id or "vil")
        rdate = str(run_date)
        with self.transaction():
            existing = self.fetchone(
                "SELECT 1 FROM worker_runs WHERE org_id = ? AND run_date = ?",
                (oid, rdate),
            )
            if existing:
                self.execute(
                    "UPDATE worker_runs SET status = ?, attempts = ?, last_error = ?, next_retry_at = ?, "
                    "started_at = ?, finished_at = ? WHERE org_id = ? AND run_date = ?",
                    (status, int(attempts), str(last_error)[:500], float(next_retry_at), started_at, finished_at, oid, rdate),
                )
            else:
                self.execute(
                    "INSERT INTO worker_runs (org_id, run_date, status, attempts, last_error, next_retry_at, started_at, finished_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (oid, rdate, status, int(attempts), str(last_error)[:500], float(next_retry_at), started_at, finished_at),
                )

    def get_metrics_snapshot(self) -> Dict[str, Any]:
        """Return lightweight aggregate counters for Prometheus /metrics scraping."""
        def _count(sql: str, params: Sequence[Any] = ()) -> int:
            row = self.fetchone(sql, params)
            return int((row or {}).get("n") or 0)

        return {
            "users_total": _count("SELECT COUNT(*) AS n FROM users"),
            "sessions_active": _count("SELECT COUNT(*) AS n FROM sessions WHERE expires_at > ?", (time.time(),)),
            "orgs_total": _count("SELECT COUNT(*) AS n FROM organizations"),
            "advisories_total": _count("SELECT COUNT(*) AS n FROM advisories"),
            "published_total": _count("SELECT COUNT(*) AS n FROM published_advisories"),
            "jobs_running": _count("SELECT COUNT(*) AS n FROM distributed_jobs WHERE status = 'running'"),
            "audit_events_total": _count("SELECT COUNT(*) AS n FROM audit_log"),
            "worker_runs_failed": _count("SELECT COUNT(*) AS n FROM worker_runs WHERE status = 'failed'"),
            "learning_orgs": _count("SELECT COUNT(*) AS n FROM continuous_learning_state"),
        }


def _derive_key(master_secret: str) -> bytes:
    return hashlib.sha256(str(master_secret or "").encode("utf-8")).digest()


def encrypt_secret(plaintext: str, master_secret: str) -> str:
    """Encrypt a secret using keystream + HMAC-SHA256 (stdlib, zero extra dependency)."""
    key = _derive_key(master_secret)
    nonce = os.urandom(16)
    data = plaintext.encode("utf-8")
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        stream.extend(block)
        counter += 1
    ct = bytes(a ^ b for a, b in zip(data, stream[: len(data)]))
    mac = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    return "v1$" + base64.urlsafe_b64encode(nonce + mac + ct).decode("ascii")


def decrypt_secret(token: str, master_secret: str) -> str:
    if not token or not token.startswith("v1$"):
        raise ValueError("Invalid encrypted secret format")
    raw = base64.urlsafe_b64decode(token[3:].encode("ascii"))
    if len(raw) < 48:
        raise ValueError("Truncated ciphertext")
    nonce, mac, ct = raw[:16], raw[16:48], raw[48:]
    key = _derive_key(master_secret)
    expected = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise ValueError("Secret authentication tag mismatch")
    stream = bytearray()
    counter = 0
    while len(stream) < len(ct):
        stream.extend(hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    pt = bytes(a ^ b for a, b in zip(ct, stream[: len(ct)]))
    return pt.decode("utf-8")
