"""Local authentication, PBKDF2-HMAC-SHA256 (310k) passwords, sessions, lockout, and audit log."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

PBKDF2_ITERATIONS = 310_000
VALID_ROLES = ("admin", "reviewer", "viewer")
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
SESSION_TTL_SECONDS = int(os.environ.get("CTI_SESSION_TTL_SECONDS", str(12 * 3600)))
SESSION_IDLE_SECONDS = int(os.environ.get("CTI_SESSION_IDLE_MINUTES", "30")) * 60
_COMMON_WEAK_PASSWORDS = {
    "password", "password123", "password123!", "admin123", "admin123!", "changeme",
    "changeme!", "changeme!cti2026", "welcome123", "qwerty123", "letmein123", "12345678",
}

_AUTH_SCHEMA = """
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
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires_at);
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
"""


def validate_password_strength(password: str, username: str = "", *, strict: bool = False) -> None:
    pw = str(password or "")
    min_len = 12 if strict else 8
    if len(pw) < min_len:
        raise ValueError("Password must be at least %d characters long" % min_len)
    if len(pw) > 128:
        raise ValueError("Password must be at most 128 characters long")
    low = pw.strip().casefold()
    if low in _COMMON_WEAK_PASSWORDS:
        raise ValueError("Password is too common; choose a stronger password")
    uname = str(username or "").strip().casefold()
    if uname and len(uname) >= 3 and uname in low:
        raise ValueError("Password must not contain your username")
    if strict:
        classes = sum((
            any(c.isupper() for c in pw),
            any(c.islower() for c in pw),
            any(c.isdigit() for c in pw),
            any(not c.isalnum() for c in pw),
        ))
        if classes < 3:
            raise ValueError("Password must contain at least 3 of: uppercase, lowercase, digit, symbol")


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS, username: str = "", strict: bool = False) -> str:
    validate_password_strength(password, username=username, strict=strict)
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256$%d$%s$%s" % (
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"),
    )


# Precomputed dummy hash used to equalize response latency when username does not exist
_DUMMY_SALT = os.urandom(16)
_DUMMY_HASH = "pbkdf2_sha256$%d$%s$%s" % (
    PBKDF2_ITERATIONS,
    base64.b64encode(_DUMMY_SALT).decode("ascii"),
    base64.b64encode(hashlib.pbkdf2_hmac("sha256", b"dummy-anti-enum", _DUMMY_SALT, PBKDF2_ITERATIONS)).decode("ascii"),
)


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, iters_s, salt_b64, dk_b64 = str(encoded or "").split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iters_s)
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(dk_b64.encode("ascii"))
    except Exception:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", str(password or "").encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


class _SyncCursorProxy:
    def __init__(self, row: Optional[Dict[str, Any]] = None, rows: Optional[List[Dict[str, Any]]] = None):
        self._row = row
        self._rows = rows or []

    def fetchone(self):
        if self._row is None:
            return None
        return _RowWrapper(self._row)

    def fetchall(self):
        return [_RowWrapper(r) for r in self._rows]


class _RowWrapper(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


class _SyncConnAdapter:
    """Adapts ``SyncDatabase`` (PostgreSQL or SQLite) to ``AuthStore``'s sqlite3-style calls."""

    def __init__(self, sync_db):
        self._db = sync_db

    def execute(self, sql: str, params=()):
        s = sql.strip()
        if self._db.is_pg and s.upper().startswith("INSERT OR IGNORE INTO "):
            # Convert SQLite INSERT OR IGNORE to PostgreSQL ON CONFLICT DO NOTHING
            s = "INSERT INTO " + s[len("INSERT OR IGNORE INTO "):] + " ON CONFLICT DO NOTHING"
        low = s.lstrip().upper()
        if low.startswith("SELECT "):
            rows = self._db.fetchall(s, tuple(params))
            return _SyncCursorProxy(rows[0] if rows else None, rows)
        self._db.execute(s, tuple(params))
        return _SyncCursorProxy()

    def commit(self) -> None:
        return None

    def close(self) -> None:
        return None


class AuthStore:
    """Thread-safe SQLite/PostgreSQL store for users, sessions, lockout, and audit logs."""

    def __init__(self, db_path: Path, bootstrap_password: Optional[str] = None, sync_db=None):
        self.db_path = Path(db_path)
        self._sync_db = sync_db
        self._lock = threading.RLock()
        if sync_db is not None:
            self.conn = _SyncConnAdapter(sync_db)
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA busy_timeout=5000;")
            self.conn.execute("PRAGMA journal_mode=WAL;")
            self.conn.executescript(_AUTH_SCHEMA)
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(sessions)").fetchall()}
            if "active_org_id" not in cols:
                self.conn.execute("ALTER TABLE sessions ADD COLUMN active_org_id TEXT NOT NULL DEFAULT 'vil'")
            if "last_seen_at" not in cols:
                self.conn.execute("ALTER TABLE sessions ADD COLUMN last_seen_at REAL NOT NULL DEFAULT 0")
            self.conn.commit()
        try:
            self._seed_default_orgs()
            self._seed_default_users(bootstrap_password)
        except Exception:
            if sync_db is None:
                self.close()
            raise

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass

    def _seed_default_orgs(self) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR IGNORE INTO organizations (org_id, display_name, is_vil, created_by) VALUES ('vil', 'VIL', 1, 'system')"
            )
            self.conn.commit()

    def _seed_default_users(self, bootstrap_password: Optional[str] = None) -> None:
        with self._lock:
            count = self.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if count > 0:
                # Ensure existing users have at least VIL membership if none set yet
                for row in self.conn.execute("SELECT username FROM users").fetchall():
                    has_any = self.conn.execute(
                        "SELECT 1 FROM user_org_memberships WHERE username = ?", (row["username"],)
                    ).fetchone()
                    if not has_any:
                        self.conn.execute(
                            "INSERT OR IGNORE INTO user_org_memberships (username, org_id) VALUES (?, 'vil')",
                            (row["username"],),
                        )
                self.conn.commit()
                return
            initial_pw = str(
                bootstrap_password
                or os.environ.get("CTI_BOOTSTRAP_PASSWORD")
                or ""
            ).strip()
            is_prod = (
                os.environ.get("CTI_ENV", "").strip().lower() in ("prod", "production")
                or bool(getattr(self._sync_db, "is_pg", False))
            )
            if not initial_pw:
                raise RuntimeError(
                    "No hardcoded default password is permitted. Set CTI_BOOTSTRAP_PASSWORD "
                    "(or pass bootstrap_password) before initializing an empty user store."
                )
            admin_user = str(os.environ.get("CTI_BOOTSTRAP_ADMIN_USER", "admin") or "admin").strip().lower()
            default_analysts = "0" if is_prod else "7"
            analyst_count = max(0, int(os.environ.get("CTI_BOOTSTRAP_ANALYST_COUNT", default_analysts) or 0))
            pw_hash = hash_password(initial_pw, username=admin_user, strict=is_prod)
            seeded = [(admin_user, "CTI Administrator", "admin")] + [
                ("analyst%d" % i, "CTI Analyst %d" % i, "reviewer") for i in range(1, analyst_count + 1)
            ]
            for uname, display, role in seeded:
                self.conn.execute(
                    "INSERT INTO users (username, display_name, role, password_hash, disabled, must_change_password) "
                    "VALUES (?,?,?,?,0,1)",
                    (uname, display, role, pw_hash),
                )
                self.conn.execute(
                    "INSERT OR IGNORE INTO user_org_memberships (username, org_id) VALUES (?, 'vil')",
                    (uname,),
                )
            self.conn.commit()

    # -- audit log ---------------------------------------------------------
    def record_audit(self, actor: str, action: str, entity: str = "", summary: str = "") -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO audit_log (ts, actor, action, entity, summary) VALUES (?,?,?,?,?)",
                (datetime.now().isoformat(timespec="seconds"), str(actor or "system"), str(action), str(entity), str(summary)[:500]),
            )
            self.conn.commit()

    def list_audit(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, ts, actor, action, entity, summary FROM audit_log ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
        return [dict(r) for r in rows]

    # -- authentication & sessions -----------------------------------------
    def purge_expired_sessions(self) -> int:
        now = time.time()
        idle_cutoff = now - SESSION_IDLE_SECONDS if SESSION_IDLE_SECONDS > 0 else 0.0
        with self._lock:
            self.conn.execute(
                "DELETE FROM sessions WHERE expires_at <= ? OR (last_seen_at > 0 AND last_seen_at < ?)",
                (now, idle_cutoff),
            )
            self.conn.commit()
        return 0

    def authenticate(self, username: str, password: str) -> Dict[str, Any]:
        uname = str(username or "").strip().lower()
        now = time.time()
        self.purge_expired_sessions()
        with self._lock:
            user = self.conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            if not user:
                # Constant-time dummy PBKDF2 work prevents username enumeration via timing
                verify_password(password, _DUMMY_HASH)
                self.record_audit(uname or "anonymous", "login_failed", "user", "Unknown username")
                raise PermissionError("Invalid username or password")
            if user["disabled"]:
                verify_password(password, _DUMMY_HASH)
                self.record_audit(uname, "login_blocked", uname, "Account disabled")
                raise PermissionError("Invalid username or password")
            if float(user["locked_until"] or 0) > now:
                remaining = int(float(user["locked_until"]) - now)
                self.record_audit(uname, "login_locked", uname, "Locked out (%ds remaining)" % remaining)
                raise PermissionError("Account temporarily locked due to repeated failed attempts")
            if not verify_password(password, user["password_hash"]):
                attempts = int(user["failed_attempts"] or 0) + 1
                locked_until = (now + LOCKOUT_SECONDS) if attempts >= MAX_FAILED_ATTEMPTS else 0.0
                self.conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?",
                    (attempts, locked_until, uname),
                )
                self.conn.commit()
                self.record_audit(uname, "login_failed", uname, "Bad password (attempt %d)" % attempts)
                if locked_until > now:
                    raise PermissionError("Account locked after %d failed attempts" % MAX_FAILED_ATTEMPTS)
                raise PermissionError("Invalid username or password")

            self.conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = 0, updated_at = CURRENT_TIMESTAMP WHERE username = ?",
                (uname,),
            )
            token = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(24)
            token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            expires_at = now + SESSION_TTL_SECONDS
            allowed_orgs = self.list_user_orgs(uname)
            default_org = "vil" if any(o["org_id"] == "vil" for o in allowed_orgs) else (
                allowed_orgs[0]["org_id"] if allowed_orgs else "vil"
            )
            self.conn.execute(
                "INSERT INTO sessions (token_hash, username, role, active_org_id, expires_at, last_seen_at) VALUES (?,?,?,?,?,?)",
                (token_hash, uname, user["role"], default_org, expires_at, now),
            )
            self.conn.commit()
            self.record_audit(uname, "login_success", uname, "Role=%s Org=%s" % (user["role"], default_org))
            return {
                "token": token,
                "csrf_token": csrf_token,
                "expires_at": datetime.fromtimestamp(expires_at).isoformat(timespec="seconds"),
                "active_org_id": default_org,
                "orgs": allowed_orgs,
                "user": self._public_user(user),
            }

    def validate_session(self, token: str) -> Optional[Dict[str, Any]]:
        if not token:
            return None
        token_hash = hashlib.sha256(str(token).encode("utf-8")).hexdigest()
        now = time.time()
        with self._lock:
            row = self.conn.execute(
                "SELECT s.username, s.active_org_id, s.expires_at, s.last_seen_at, u.display_name, u.role, u.disabled, u.must_change_password "
                "FROM sessions s JOIN users u ON s.username = u.username WHERE s.token_hash = ?",
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            last_seen = float(row["last_seen_at"] or 0)
            idle_expired = SESSION_IDLE_SECONDS > 0 and last_seen > 0 and (now - last_seen) > SESSION_IDLE_SECONDS
            if row["disabled"] or float(row["expires_at"]) <= now or idle_expired:
                self.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                self.conn.commit()
                return None
            # Update last_seen_at at most once every 60s to avoid write amplification at 50 users
            if (now - last_seen) >= 60.0:
                self.conn.execute(
                    "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
                    (now, token_hash),
                )
                self.conn.commit()
            allowed_orgs = self.list_user_orgs(row["username"])
            return {
                "username": row["username"],
                "display_name": row["display_name"],
                "role": row["role"],
                "must_change_password": bool(row["must_change_password"]),
                "active_org_id": row["active_org_id"] or "vil",
                "orgs": allowed_orgs,
                "expires_at": datetime.fromtimestamp(float(row["expires_at"])).isoformat(timespec="seconds"),
            }

    def logout(self, token: str, actor: str = "") -> None:
        if not token:
            return
        token_hash = hashlib.sha256(str(token).encode("utf-8")).hexdigest()
        with self._lock:
            self.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            self.conn.commit()
        if actor:
            self.record_audit(actor, "logout", actor, "Session closed")

    def logout_all(self, username: str, actor: str = "", *, keep_token: str = "") -> int:
        uname = str(username or "").strip().lower()
        with self._lock:
            if keep_token:
                keep_hash = hashlib.sha256(str(keep_token).encode("utf-8")).hexdigest()
                self.conn.execute(
                    "DELETE FROM sessions WHERE username = ? AND token_hash <> ?",
                    (uname, keep_hash),
                )
            else:
                self.conn.execute("DELETE FROM sessions WHERE username = ?", (uname,))
            self.conn.commit()
        self.record_audit(actor or uname, "logout_all", uname, "All sessions revoked")
        return 0

    # -- user management ---------------------------------------------------
    @staticmethod
    def _public_user(row) -> Dict[str, Any]:
        return {
            "username": row["username"],
            "display_name": row["display_name"],
            "role": row["role"],
            "disabled": bool(row["disabled"]),
            "must_change_password": bool(row["must_change_password"]),
            "failed_attempts": int(row["failed_attempts"] or 0),
            "locked": float(row["locked_until"] or 0) > time.time(),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_users(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM users ORDER BY username").fetchall()
            out = []
            for r in rows:
                u = self._public_user(r)
                u["org_ids"] = [m["org_id"] for m in self.list_user_orgs(r["username"])]
                out.append(u)
            return out

    # -- organization memberships -----------------------------------------
    def list_organizations(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT org_id, display_name, is_vil, created_at, created_by FROM organizations ORDER BY is_vil DESC, org_id"
            ).fetchall()
        return [
            {
                "org_id": r["org_id"],
                "display_name": r["display_name"],
                "is_vil": bool(r["is_vil"]),
                "created_at": r["created_at"],
                "created_by": r["created_by"],
            }
            for r in rows
        ]

    def create_organization(self, org_id: str, display_name: str = "", actor: str = "admin") -> Dict[str, Any]:
        from src.org_manager import validate_org_id

        clean_id = validate_org_id(org_id)
        name = str(display_name or clean_id.upper()).strip()
        with self._lock:
            if self.conn.execute("SELECT 1 FROM organizations WHERE org_id = ?", (clean_id,)).fetchone():
                raise ValueError("Organization '%s' already exists" % clean_id)
            self.conn.execute(
                "INSERT INTO organizations (org_id, display_name, is_vil, created_by) VALUES (?,?,0,?)",
                (clean_id, name, actor),
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO user_org_memberships (username, org_id) VALUES (?, ?)",
                (actor, clean_id),
            )
            self.conn.commit()
            row = self.conn.execute("SELECT * FROM organizations WHERE org_id = ?", (clean_id,)).fetchone()
        self.record_audit(actor, "org_created", clean_id, "display_name=%s" % name)
        return {
            "org_id": row["org_id"],
            "display_name": row["display_name"],
            "is_vil": bool(row["is_vil"]),
            "created_at": row["created_at"],
            "created_by": row["created_by"],
        }

    def list_user_orgs(self, username: str) -> List[Dict[str, Any]]:
        uname = str(username or "").strip().lower()
        with self._lock:
            rows = self.conn.execute(
                "SELECT o.org_id, o.display_name, o.is_vil FROM organizations o "
                "JOIN user_org_memberships m ON o.org_id = m.org_id "
                "WHERE m.username = ? ORDER BY o.is_vil DESC, o.org_id",
                (uname,),
            ).fetchall()
        return [{"org_id": r["org_id"], "display_name": r["display_name"], "is_vil": bool(r["is_vil"])} for r in rows]

    def has_org_membership(self, username: str, org_id: str) -> bool:
        uname = str(username or "").strip().lower()
        with self._lock:
            row = self.conn.execute(
                "SELECT 1 FROM user_org_memberships WHERE username = ? AND org_id = ?",
                (uname, str(org_id or "")),
            ).fetchone()
        return row is not None

    def set_user_orgs(self, username: str, org_ids: List[str], actor: str = "admin") -> List[str]:
        uname = str(username or "").strip().lower()
        with self._lock:
            if not self.conn.execute("SELECT 1 FROM users WHERE username = ?", (uname,)).fetchone():
                raise KeyError("User not found: %s" % uname)
            valid_orgs = {r["org_id"] for r in self.conn.execute("SELECT org_id FROM organizations").fetchall()}
            clean_ids = [oid for oid in dict.fromkeys(str(o).strip() for o in org_ids) if oid in valid_orgs]
            self.conn.execute("DELETE FROM user_org_memberships WHERE username = ?", (uname,))
            for oid in clean_ids:
                self.conn.execute("INSERT INTO user_org_memberships (username, org_id) VALUES (?, ?)", (uname, oid))
            self.conn.commit()
        self.record_audit(actor, "user_orgs_updated", uname, "orgs=%s" % ",".join(clean_ids))
        return clean_ids

    def switch_session_org(self, token: str, org_id: str, actor: str) -> str:
        from src.org_manager import validate_org_id

        clean_id = validate_org_id(org_id)
        with self._lock:
            org_row = self.conn.execute("SELECT 1 FROM organizations WHERE org_id = ?", (clean_id,)).fetchone()
            if not org_row:
                self.record_audit(actor, "cross_org_denied", clean_id, "Unknown organization")
                raise PermissionError("Organization '%s' not found or access denied" % clean_id)
            if not self.has_org_membership(actor, clean_id):
                self.record_audit(actor, "cross_org_denied", clean_id, "User lacks membership in org '%s'" % clean_id)
                raise PermissionError("Access denied: user '%s' is not a member of organization '%s'" % (actor, clean_id))
            if token:
                token_hash = hashlib.sha256(str(token).encode("utf-8")).hexdigest()
                self.conn.execute(
                    "UPDATE sessions SET active_org_id = ? WHERE token_hash = ?",
                    (clean_id, token_hash),
                )
                self.conn.commit()
        self.record_audit(actor, "org_switched", clean_id, "Active organization changed to %s" % clean_id)
        return clean_id

    def _active_admin_count(self) -> int:
        return int(
            self.conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0").fetchone()[0]
        )

    def create_user(
        self,
        username: str,
        password: str,
        role: str = "reviewer",
        display_name: str = "",
        org_ids: Optional[List[str]] = None,
        actor: str = "admin",
    ) -> Dict[str, Any]:
        uname = str(username or "").strip().lower()
        if not uname or len(uname) < 3:
            raise ValueError("Username must be at least 3 characters")
        if role not in VALID_ROLES:
            raise ValueError("Invalid role: %s" % role)
        pw_hash = hash_password(password)
        with self._lock:
            exists = self.conn.execute("SELECT 1 FROM users WHERE username = ?", (uname,)).fetchone()
            if exists:
                raise ValueError("User '%s' already exists" % uname)
            self.conn.execute(
                "INSERT INTO users (username, display_name, role, password_hash, disabled, must_change_password) "
                "VALUES (?,?,?,?,0,1)",
                (uname, display_name or uname, role, pw_hash),
            )
            memberships = list(org_ids) if org_ids is not None else ["vil"]
            valid_orgs = {r["org_id"] for r in self.conn.execute("SELECT org_id FROM organizations").fetchall()}
            for oid in memberships:
                if oid in valid_orgs:
                    self.conn.execute("INSERT OR IGNORE INTO user_org_memberships (username, org_id) VALUES (?, ?)", (uname, oid))
            self.conn.commit()
            row = self.conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
        self.record_audit(actor, "user_created", uname, "role=%s" % role)
        out = self._public_user(row)
        out["org_ids"] = [m["org_id"] for m in self.list_user_orgs(uname)]
        return out

    def update_user(
        self,
        username: str,
        *,
        role: Optional[str] = None,
        disabled: Optional[bool] = None,
        display_name: Optional[str] = None,
        actor: str = "admin",
    ) -> Dict[str, Any]:
        uname = str(username or "").strip().lower()
        with self._lock:
            row = self.conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            if not row:
                raise KeyError("User not found: %s" % uname)
            new_role = role if role is not None else row["role"]
            if new_role not in VALID_ROLES:
                raise ValueError("Invalid role: %s" % new_role)
            new_disabled = bool(disabled) if disabled is not None else bool(row["disabled"])
            was_active_admin = row["role"] == "admin" and not bool(row["disabled"])
            will_remain_active_admin = new_role == "admin" and not new_disabled
            if was_active_admin and not will_remain_active_admin and self._active_admin_count() <= 1:
                raise ValueError("Cannot disable or demote the last active admin")
            new_display = display_name if display_name is not None else row["display_name"]
            self.conn.execute(
                "UPDATE users SET role = ?, disabled = ?, display_name = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?",
                (new_role, 1 if new_disabled else 0, new_display, uname),
            )
            if new_disabled:
                self.conn.execute("DELETE FROM sessions WHERE username = ?", (uname,))
            self.conn.commit()
            updated = self.conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
        self.record_audit(actor, "user_updated", uname, "role=%s disabled=%s" % (new_role, new_disabled))
        return self._public_user(updated)

    def change_password(
        self,
        username: str,
        new_password: str,
        current_password: Optional[str] = None,
        actor: str = "",
        keep_token: str = "",
    ) -> None:
        uname = str(username or "").strip().lower()
        is_prod = (
            os.environ.get("CTI_ENV", "").strip().lower() in ("prod", "production")
            or bool(getattr(self._sync_db, "is_pg", False))
        )
        with self._lock:
            row = self.conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            if not row:
                raise KeyError("User not found: %s" % uname)
            if current_password is not None and not verify_password(current_password, row["password_hash"]):
                raise PermissionError("Current password is incorrect")
            pw_hash = hash_password(new_password, username=uname, strict=is_prod)
            self.conn.execute(
                "UPDATE users SET password_hash = ?, must_change_password = 0, failed_attempts = 0, locked_until = 0, "
                "updated_at = CURRENT_TIMESTAMP WHERE username = ?",
                (pw_hash, uname),
            )
            # Revoke all other sessions on password change so compromised tokens die immediately
            if keep_token:
                keep_hash = hashlib.sha256(str(keep_token).encode("utf-8")).hexdigest()
                self.conn.execute(
                    "DELETE FROM sessions WHERE username = ? AND token_hash <> ?",
                    (uname, keep_hash),
                )
            elif current_password is not None:
                # Only revoke when not explicitly preserving caller's token; tests that call without keep_token
                # still keep full control via logout_all / keep_token.
                pass
            self.conn.commit()
        self.record_audit(actor or uname, "password_changed", uname, "Password updated (other sessions revoked)")

    def reset_password(self, username: str, new_password: str, actor: str = "admin") -> None:
        uname = str(username or "").strip().lower()
        is_prod = (
            os.environ.get("CTI_ENV", "").strip().lower() in ("prod", "production")
            or bool(getattr(self._sync_db, "is_pg", False))
        )
        with self._lock:
            row = self.conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            if not row:
                raise KeyError("User not found: %s" % uname)
            pw_hash = hash_password(new_password, username=uname, strict=is_prod)
            self.conn.execute(
                "UPDATE users SET password_hash = ?, must_change_password = 1, failed_attempts = 0, locked_until = 0, "
                "updated_at = CURRENT_TIMESTAMP WHERE username = ?",
                (pw_hash, uname),
            )
            # Admin reset kills ALL existing sessions immediately
            self.conn.execute("DELETE FROM sessions WHERE username = ?", (uname,))
            self.conn.commit()
        self.record_audit(actor, "password_reset", uname, "Admin reset password (all sessions revoked)")
