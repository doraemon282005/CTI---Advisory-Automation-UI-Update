"""Service layer with strict per-org isolation, membership RBAC checks, and pipeline orchestration."""
from __future__ import annotations

import hashlib
import inspect
import logging
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from src.config import BASE_DIR, Config, get_default_app_data_dir
from src.db_backend import ConcurrencyConflictError, SyncDatabase, resolve_database_url
from src.diagnostics import run_check
from src.excel_exporter import ExcelExporter
from src.inoreader_client import InoreaderClient
from src.inventory_manager import ApplicationInventory, NameListMatcher
from src.net import configure_tls, redact_secrets
from src.org_manager import (
    DEFAULT_ORG_ID,
    OrgValidationError,
    acquire_org_write_lock,
    bootstrap_org_workspace,
    get_org_dir,
    get_org_onboarding_status,
    migrate_default_workspace_to_vil,
    validate_org_id,
)
from src.pipeline import (
    TELECOM_HEADER_ALIASES,
    VENDOR_HEADER_ALIASES,
    AdvisoryPipeline,
)
from src.relevance_model import MIN_LABELS_PER_CLASS, RelevanceModel
from src.workspace_manager import (
    PREDEFINED_FILES,
    bootstrap_workspace,
    get_all_files_status,
    get_recent_workspaces,
    replace_workspace_file,
    reset_file_to_default,
    set_active_workspace_dir,
)
from src.workspace_validator import WorkspaceValidationError

from .auth import AuthStore
from .job_runner import JobAlreadyRunningError, JobRunner, OrgJobManager
from .secrets_store import SECRET_KEYS, SecretsStore, SyncSecretsStore
from .server_paths import resolve_within_root

logger = logging.getLogger("cti_desktop")


class ApiError(Exception):
    def __init__(self, status_code: int, code: str, message: str, details: Any = None):
        super().__init__(message)
        self.status_code = int(status_code)
        self.code = code
        self.message = message
        self.details = details


def _require_role(actor: Dict[str, Any], allowed_roles: tuple[str, ...]) -> None:
    role = str(actor.get("role") or "").lower()
    if role not in allowed_roles:
        raise ApiError(403, "forbidden", "Role '%s' is not permitted for this action" % (role or "anonymous"))


def _merge_non_secret_settings(cfg: Config, updates: Dict[str, Any]) -> None:
    if not updates:
        return
    if "time_window_hours" in updates and updates["time_window_hours"] is not None:
        cfg.data["time_window_hours"] = max(1, int(updates["time_window_hours"]))
    inoreader_in = updates.get("inoreader") or {}
    for k in ("stream_id", "fetch_full_web", "verify_ssl", "use_mock_if_missing"):
        if k in inoreader_in:
            cfg.data.setdefault("inoreader", {})[k] = inoreader_in[k]
    gemini_in = updates.get("gemini") or {}
    for k in (
        "model", "triage_model", "report_model", "triage_batch_size",
        "requests_per_minute", "verify_ssl", "use_fallback_if_missing",
        "isolated_worker", "ai_gateway_url",
    ):
        if k in gemini_in:
            cfg.data.setdefault("gemini", {})[k] = gemini_in[k]
    openai_in = updates.get("openai") or {}
    for k in ("model", "enabled"):
        if k in openai_in:
            cfg.data.setdefault("openai", {})[k] = openai_in[k]
    tenable_in = updates.get("tenable") or {}
    if "base_url" in tenable_in and tenable_in["base_url"]:
        cfg.data.setdefault("tenable", {})["base_url"] = str(tenable_in["base_url"]).strip()
    matching_in = updates.get("matching") or {}
    for k in ("case_sensitive", "min_word_length"):
        if k in matching_in:
            cfg.data.setdefault("matching", {})[k] = matching_in[k]
    dedup_in = updates.get("deduplication") or {}
    for k in ("pending_days", "same_event_confidence_threshold", "candidate_similarity_threshold"):
        if k in dedup_in:
            cfg.data.setdefault("deduplication", {})[k] = dedup_in[k]
    review_in = updates.get("review") or {}
    if "require_approval_for_publication" in review_in:
        cfg.data.setdefault("review", {})["require_approval_for_publication"] = bool(
            review_in["require_approval_for_publication"]
        )


def _serialize_non_secret_settings(cfg: Config) -> Dict[str, Any]:
    return {
        "time_window_hours": int(cfg.get("time_window_hours", default=24)),
        "inoreader": {
            "stream_id": cfg.get("inoreader", "stream_id", default="user/-/state/com.google/reading-list"),
            "fetch_full_web": bool(cfg.get("inoreader", "fetch_full_web", default=True)),
            "verify_ssl": bool(cfg.get("inoreader", "verify_ssl", default=True)),
            "use_mock_if_missing": bool(cfg.get("inoreader", "use_mock_if_missing", default=False)),
        },
        "gemini": {
            "model": cfg.get("gemini", "model", default="gemini-3.5-flash-lite"),
            "triage_model": cfg.get("gemini", "triage_model", default=""),
            "report_model": cfg.get("gemini", "report_model", default=""),
            "triage_batch_size": int(cfg.get("gemini", "triage_batch_size", default=5) or 5),
            "requests_per_minute": int(cfg.get("gemini", "requests_per_minute", default=12)),
            "verify_ssl": bool(cfg.get("gemini", "verify_ssl", default=True)),
            "use_fallback_if_missing": bool(cfg.get("gemini", "use_fallback_if_missing", default=True)),
            "isolated_worker": bool(cfg.get("gemini", "isolated_worker", default=False)),
            "ai_gateway_url": str(cfg.get("gemini", "ai_gateway_url", default="") or ""),
        },
        "openai": {
            "model": cfg.get("openai", "model", default="gpt-4o-mini"),
            "enabled": bool(cfg.get("openai", "enabled", default=False)),
        },
        "tenable": {
            "base_url": cfg.get("tenable", "base_url", default="https://cloud.tenable.com"),
        },
        "matching": dict(cfg.get("matching", default={})),
        "deduplication": dict(cfg.get("deduplication", default={})),
        "review": {
            "require_approval_for_publication": bool(
                cfg.get("review", "require_approval_for_publication", default=False)
            ),
        },
    }


def _run_provider_test(provider: str, cfg: Config) -> Dict[str, Any]:
    configure_tls()
    started = time.perf_counter()
    provider = provider.lower().strip()
    secrets_list = cfg.all_secret_values()
    try:
        if provider == "inoreader":
            client = InoreaderClient(cfg)
            if not (client.app_id and client.app_key):
                return {"ok": False, "provider": provider, "latency_ms": 0, "message": "Missing App ID or App Key"}
            if not client.authenticate(force=bool(client.email and client.password and not client.token)):
                return {"ok": False, "provider": provider, "latency_ms": 0,
                        "message": "Authentication failed — provide Token or valid Email/Password"}
            resp = client.session.get(
                "%s/user-info" % client.BASE_URL,
                headers=client._headers(),
                timeout=15,
                verify=client.verify_ssl,
            )
            ms = int((time.perf_counter() - started) * 1000)
            if resp.status_code == 200:
                info = resp.json() if resp.text else {}
                user_name = info.get("userName") or info.get("userEmail") or "Authenticated"
                return {"ok": True, "provider": provider, "latency_ms": ms,
                        "message": "Connected to Inoreader (%s)" % user_name}
            return {"ok": False, "provider": provider, "latency_ms": ms,
                    "message": redact_secrets("Inoreader returned HTTP %s: %s" % (resp.status_code, (resp.text or "")[:160]), secrets_list)}

        if provider == "gemini":
            api_key = str(cfg.get("gemini", "api_key", default="") or "").strip()
            model = str(cfg.get("gemini", "model", default="gemini-3.5-flash-lite") or "gemini-3.5-flash-lite").strip()
            verify_ssl = bool(cfg.get("gemini", "verify_ssl", default=True))
            if not api_key:
                return {"ok": False, "provider": provider, "latency_ms": 0, "message": "Gemini API key is not configured"}
            url = "https://generativelanguage.googleapis.com/v1beta/models/%s" % model
            resp = requests.get(url, params={"key": api_key}, timeout=15, verify=verify_ssl)
            ms = int((time.perf_counter() - started) * 1000)
            if resp.status_code == 200:
                return {"ok": True, "provider": provider, "latency_ms": ms,
                        "message": "Gemini model '%s' reachable & authorized" % model}
            return {"ok": False, "provider": provider, "latency_ms": ms,
                    "message": redact_secrets("Gemini HTTP %s: %s" % (resp.status_code, (resp.text or "")[:180]), secrets_list)}

        if provider == "nvd":
            api_key = str(cfg.get("nvd", "api_key", default="") or "").strip()
            headers = {"apiKey": api_key} if api_key else {}
            resp = requests.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveId": "CVE-2021-44228"},
                headers=headers,
                timeout=15,
            )
            ms = int((time.perf_counter() - started) * 1000)
            if resp.status_code == 200:
                pacing = "0.7s/req (API key active)" if api_key else "6.5s/req (no API key)"
                return {"ok": True, "provider": provider, "latency_ms": ms,
                        "message": "NVD API 2.0 reachable · %s" % pacing}
            return {"ok": False, "provider": provider, "latency_ms": ms,
                    "message": "NVD HTTP %s: %s" % (resp.status_code, (resp.text or "")[:160])}

        if provider == "tenable":
            ak = str(cfg.get("tenable", "access_key", default="") or "").strip()
            sk = str(cfg.get("tenable", "secret_key", default="") or "").strip()
            base_url = str(cfg.get("tenable", "base_url", default="https://cloud.tenable.com")).rstrip("/")
            if not (ak and sk):
                return {"ok": False, "provider": provider, "latency_ms": 0, "message": "Tenable access/secret keys missing"}
            resp = requests.get(
                "%s/server/properties" % base_url,
                headers={"X-ApiKeys": "accessKey=%s; secretKey=%s" % (ak, sk), "Accept": "application/json"},
                timeout=15,
            )
            ms = int((time.perf_counter() - started) * 1000)
            if resp.status_code == 200:
                return {"ok": True, "provider": provider, "latency_ms": ms,
                        "message": "Connected to Tenable (%s)" % base_url}
            return {"ok": False, "provider": provider, "latency_ms": ms,
                    "message": redact_secrets("Tenable HTTP %s: %s" % (resp.status_code, (resp.text or "")[:160]), secrets_list)}

        if provider == "openai":
            api_key = str(cfg.get("openai", "api_key", default="") or "").strip()
            if not api_key:
                return {"ok": False, "provider": provider, "latency_ms": 0, "message": "OpenAI API key missing"}
            resp = requests.get(
                "https://api.openai.com/v1/models",
                headers={"Authorization": "Bearer %s" % api_key},
                timeout=15,
            )
            ms = int((time.perf_counter() - started) * 1000)
            if resp.status_code == 200:
                return {"ok": True, "provider": provider, "latency_ms": ms, "message": "OpenAI API authorized"}
            return {"ok": False, "provider": provider, "latency_ms": ms,
                    "message": redact_secrets("OpenAI HTTP %s: %s" % (resp.status_code, (resp.text or "")[:160]), secrets_list)}

        raise ApiError(404, "unknown_provider", "Unknown provider: %s" % provider)
    except ApiError:
        raise
    except requests.RequestException as exc:
        ms = int((time.perf_counter() - started) * 1000)
        return {"ok": False, "provider": provider, "latency_ms": ms,
                "message": redact_secrets("Network error: %s" % exc, secrets_list)}


class DesktopAppState:
    def __init__(
        self,
        workspace_dir: Optional[Path] = None,
        defaults_dir: Optional[Path] = None,
        secrets_store_factory=None,
        app_token: Optional[str] = None,
        require_user_session: bool = False,
        bootstrap_password: Optional[str] = None,
        app_data_dir: Optional[Path] = None,
        db_url: Optional[str] = None,
    ):
        self.app_token = app_token
        self.require_user_session = require_user_session
        self.bootstrap_password = bootstrap_password
        self.defaults_dir = Path(defaults_dir).resolve() if defaults_dir is not None else None
        self.secrets_store_factory = secrets_store_factory
        self._explicit_db_url = resolve_database_url(db_url)
        self.auth: Optional[AuthStore] = None

        if app_data_dir is not None:
            self.app_data_dir = Path(app_data_dir).resolve()
            self._explicit_vil_dir: Optional[Path] = None
            migrate_default_workspace_to_vil(app_data_dir=self.app_data_dir, defaults_dir=self.defaults_dir)
            initial_ws = get_org_dir(DEFAULT_ORG_ID, app_data_dir=self.app_data_dir)
        elif workspace_dir is not None:
            initial_ws = Path(workspace_dir).resolve()
            self.app_data_dir = initial_ws.parent
            self._explicit_vil_dir = initial_ws
        else:
            self.app_data_dir = get_default_app_data_dir().resolve()
            self._explicit_vil_dir = None
            migrate_default_workspace_to_vil(app_data_dir=self.app_data_dir, defaults_dir=self.defaults_dir)
            initial_ws = get_org_dir(DEFAULT_ORG_ID, app_data_dir=self.app_data_dir)

        resolved_db_url = self._explicit_db_url or str(self.app_data_dir / "sync_state.db")
        self.sync_db = SyncDatabase(resolved_db_url)
        self.job_manager = OrgJobManager(sync_db=self.sync_db)
        self.workspace_dir: Path = initial_ws
        self.secrets: SecretsStore = self.get_secrets_store(DEFAULT_ORG_ID, initial_ws)
        self.auth = AuthStore(self.app_data_dir / "auth.db", bootstrap_password=self.bootstrap_password, sync_db=self.sync_db)
        self.set_workspace(initial_ws, persist_active=False)

    @property
    def runner(self) -> JobRunner:
        return self.job_manager.get_runner(DEFAULT_ORG_ID)

    def get_runner(self, org_id: str) -> JobRunner:
        return self.job_manager.get_runner(org_id)

    def get_org_workspace(self, org_id: str) -> Path:
        clean_id = validate_org_id(org_id)
        if clean_id == DEFAULT_ORG_ID and self._explicit_vil_dir is not None:
            ws = self._explicit_vil_dir
        else:
            ws = get_org_dir(clean_id, app_data_dir=self.app_data_dir)
        if not (ws / ".org_meta.json").exists():
            bootstrap_org_workspace(clean_id, ws, defaults_dir=self.defaults_dir)
        self._hydrate_org_files_from_db(clean_id, ws)
        return ws

    def _hydrate_org_files_from_db(self, org_id: str, ws: Path) -> None:
        """Restore persisted org workspace files (Excel/Word/config.json) onto ephemeral local disk."""
        if self.sync_db is None or not hasattr(self.sync_db, "list_org_files"):
            return
        try:
            items = self.sync_db.list_org_files(org_id)
        except Exception as exc:
            logger.debug("Org file hydration skipped (%s): %s", org_id, exc)
            return
        for item in items:
            try:
                target = resolve_within_root(ws, item["rel_path"])
                raw: bytes = item["content"]
                if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == item.get("sha256"):
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
            except Exception as exc:
                logger.warning("Failed to hydrate org file %s/%s: %s", org_id, item.get("rel_path"), exc)

    def _persist_org_file_to_db(self, org_id: str, file_key: str, path: Path, ws: Path, actor: str) -> None:
        if self.sync_db is None or not hasattr(self.sync_db, "save_org_file") or not path.is_file():
            return
        try:
            rel = path.resolve().relative_to(ws.resolve()).as_posix()
            self.sync_db.save_org_file(org_id, file_key, rel, path.read_bytes(), actor=actor)
        except Exception as exc:
            logger.warning("Failed to persist org file %s/%s to DB: %s", org_id, file_key, exc)

    def get_secrets_store(self, org_id: str, ws_dir: Optional[Path] = None) -> SecretsStore:
        target_ws = ws_dir or self.get_org_workspace(org_id)
        if self.secrets_store_factory is not None:
            sig = inspect.signature(self.secrets_store_factory)
            if "org_id" in sig.parameters:
                return self.secrets_store_factory(target_ws, org_id=org_id)
            return self.secrets_store_factory(target_ws)
        if self._explicit_db_url or os.environ.get("CTI_SECRETS_BACKEND", "").lower() == "db":
            return SyncSecretsStore(target_ws, self.sync_db, org_id=org_id)
        return SecretsStore(target_ws, org_id=org_id)

    def set_workspace(self, workspace_dir: Path, persist_active: bool = True) -> Dict[str, Any]:
        ws = Path(workspace_dir).resolve()
        info = bootstrap_workspace(ws, defaults_dir=self.defaults_dir)
        if persist_active:
            set_active_workspace_dir(ws)
        self.workspace_dir = ws
        if self._explicit_vil_dir is not None:
            self._explicit_vil_dir = ws
        self.secrets = self.get_secrets_store(DEFAULT_ORG_ID, ws)
        return info

    def build_config(self, org_id: str = DEFAULT_ORG_ID) -> Config:
        ws = self.get_org_workspace(org_id)
        cfg = Config(workspace_dir=ws, apply_env=False, org_id=org_id)
        self.get_secrets_store(org_id, ws).inject_into_config(cfg)
        return cfg

    def build_pipeline(self, org_id: str = DEFAULT_ORG_ID) -> AdvisoryPipeline:
        cfg = self.build_config(org_id)
        return AdvisoryPipeline(cfg, sync_db=self.sync_db)


class DesktopService:
    """Permission-checked service operations strictly scoped to the authenticated session's organization."""

    def __init__(self, state: DesktopAppState):
        self.state = state

    def _org_id(self, actor: Dict[str, Any]) -> str:
        raw = str(actor.get("active_org_id") or DEFAULT_ORG_ID)
        try:
            org_id = validate_org_id(raw)
        except OrgValidationError as exc:
            raise ApiError(400, "invalid_org", str(exc))
        # Verify membership from server-side DB (skip only for unauthenticated desktop fallback actor)
        if actor.get("username") != "desktop" and not self.state.auth.has_org_membership(actor["username"], org_id):
            self.state.auth.record_audit(actor["username"], "cross_org_denied", org_id, "Session org not in membership")
            raise ApiError(403, "cross_org_denied", "Access denied for organization '%s'" % org_id)
        return org_id

    # -- Auth & Organizations ----------------------------------------------
    def login(self, username: str, password: str) -> Dict[str, Any]:
        try:
            res = self.state.auth.authenticate(username, password)
            active_org = res.get("active_org_id") or DEFAULT_ORG_ID
            self.state.get_org_workspace(active_org)
            return res
        except PermissionError as exc:
            raise ApiError(401, "auth_failed", str(exc))

    def logout(self, token: str, actor: Dict[str, Any]) -> Dict[str, Any]:
        self.state.auth.logout(token, actor=actor.get("username", ""))
        return {"ok": True}

    def logout_all(self, actor: Dict[str, Any]) -> Dict[str, Any]:
        uname = actor.get("username", "")
        if uname and uname != "desktop":
            self.state.auth.logout_all(uname, actor=uname)
        return {"ok": True}

    def change_password(
        self,
        actor: Dict[str, Any],
        current_password: str,
        new_password: str,
        *,
        keep_token: str = "",
    ) -> Dict[str, Any]:
        try:
            self.state.auth.change_password(
                actor["username"],
                new_password,
                current_password=current_password,
                actor=actor["username"],
                keep_token=keep_token,
            )
            return {"ok": True}
        except PermissionError as exc:
            raise ApiError(401, "invalid_password", str(exc))
        except ValueError as exc:
            raise ApiError(400, "weak_password", str(exc))

    def list_orgs(self, actor: Dict[str, Any]) -> Dict[str, Any]:
        active = self._org_id(actor)
        if actor.get("username") == "desktop":
            orgs = self.state.auth.list_organizations()
        else:
            orgs = self.state.auth.list_user_orgs(actor["username"])
        enriched = []
        for o in orgs:
            ws = self.state.get_org_workspace(o["org_id"])
            onb = get_org_onboarding_status(o["org_id"], ws, defaults_dir=self.state.defaults_dir)
            enriched.append({
                **o,
                "workspace_dir": str(ws),
                "onboarding_complete": onb["onboarding_complete"],
                "missing_or_invalid": onb["missing_or_invalid"],
            })
        return {"active_org_id": active, "orgs": enriched}

    def create_org(self, actor: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        try:
            org = self.state.auth.create_organization(
                payload.get("org_id", ""),
                display_name=payload.get("display_name", ""),
                actor=actor["username"] if actor.get("username") != "desktop" else "admin",
            )
            ws = self.state.get_org_workspace(org["org_id"])
            onb = get_org_onboarding_status(org["org_id"], ws, defaults_dir=self.state.defaults_dir)
            return {"org": {**org, "workspace_dir": str(ws), **onb}}
        except (OrgValidationError, ValueError) as exc:
            raise ApiError(400, "invalid_org", str(exc))

    def select_org(self, actor: Dict[str, Any], token: str, org_id: str) -> Dict[str, Any]:
        if actor.get("username") == "desktop":
            raise ApiError(401, "session_required", "Sign in to switch organizations")
        try:
            chosen = self.state.auth.switch_session_org(token, org_id, actor["username"])
            ws = self.state.get_org_workspace(chosen)
            onb = get_org_onboarding_status(chosen, ws, defaults_dir=self.state.defaults_dir)
            return {"ok": True, "active_org_id": chosen, "onboarding": onb, "workspace": compute_readiness(self.state, chosen)}
        except OrgValidationError as exc:
            raise ApiError(400, "invalid_org", str(exc))
        except PermissionError as exc:
            raise ApiError(403, "cross_org_denied", str(exc))

    # -- Users & Audit -----------------------------------------------------
    def list_users(self, actor: Dict[str, Any]) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        return {"users": self.state.auth.list_users()}

    def create_user(self, actor: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        try:
            user = self.state.auth.create_user(
                username=payload.get("username", ""),
                password=payload.get("password", ""),
                role=payload.get("role", "reviewer"),
                display_name=payload.get("display_name", ""),
                org_ids=payload.get("org_ids"),
                actor=actor["username"],
            )
            return {"user": user}
        except ValueError as exc:
            raise ApiError(400, "invalid_user", str(exc))

    def update_user(self, actor: Dict[str, Any], username: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        try:
            user = self.state.auth.update_user(
                username,
                role=payload.get("role"),
                disabled=payload.get("disabled"),
                display_name=payload.get("display_name"),
                actor=actor["username"],
            )
            return {"user": user}
        except KeyError as exc:
            raise ApiError(404, "not_found", str(exc))
        except ValueError as exc:
            raise ApiError(400, "invalid_update", str(exc))

    def set_user_orgs(self, actor: Dict[str, Any], username: str, org_ids: List[str]) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        try:
            assigned = self.state.auth.set_user_orgs(username, org_ids, actor=actor["username"])
            return {"username": username, "org_ids": assigned}
        except KeyError as exc:
            raise ApiError(404, "not_found", str(exc))

    def reset_user_password(self, actor: Dict[str, Any], username: str, new_password: str) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        try:
            self.state.auth.reset_password(username, new_password, actor=actor["username"])
            return {"ok": True}
        except KeyError as exc:
            raise ApiError(404, "not_found", str(exc))
        except ValueError as exc:
            raise ApiError(400, "weak_password", str(exc))

    def list_audit(self, actor: Dict[str, Any], limit: int = 100) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        return {"entries": self.state.auth.list_audit(limit=limit)}

    # -- Workspace & Files -------------------------------------------------
    def get_workspace(self, actor: Dict[str, Any]) -> Dict[str, Any]:
        org_id = self._org_id(actor)
        return compute_readiness(self.state, org_id)

    def select_workspace(self, actor: Dict[str, Any], workspace_dir: str) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        org_id = self._org_id(actor)
        if org_id != DEFAULT_ORG_ID:
            raise ApiError(403, "org_isolation", "Custom workspace paths are disabled for isolated organizations")
        if self.state.get_runner(org_id).is_running():
            raise ApiError(409, "job_running", "Cannot switch workspace while a job is running")
        target = Path(workspace_dir).expanduser()
        self.state.set_workspace(target, persist_active=True)
        self.state.auth.record_audit(actor["username"], "workspace_select", str(target), "Workspace switched")
        return compute_readiness(self.state, org_id)

    def get_files_status(self, actor: Dict[str, Any]) -> Dict[str, Any]:
        org_id = self._org_id(actor)
        ws = self.state.get_org_workspace(org_id)
        defs = self.state.defaults_dir if org_id == DEFAULT_ORG_ID else (ws / "__no_vil_defaults__")
        return {
            "org_id": org_id,
            "workspace_dir": str(ws),
            "onboarding": get_org_onboarding_status(org_id, ws, defaults_dir=self.state.defaults_dir),
            "files": get_all_files_status(ws, defaults_dir=defs),
        }

    def upload_file(self, actor: Dict[str, Any], file_key: str, content: bytes, filename: Optional[str]) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        org_id = self._org_id(actor)
        if file_key not in PREDEFINED_FILES:
            raise ApiError(404, "unknown_file", "Unknown file key: %s" % file_key)
        if self.state.get_runner(org_id).is_running():
            raise ApiError(409, "job_running", "Cannot replace workspace files while a job is running")
        ws = self.state.get_org_workspace(org_id)
        defs = self.state.defaults_dir if org_id == DEFAULT_ORG_ID else (ws / "__no_vil_defaults__")
        try:
            with acquire_org_write_lock(ws):
                status = replace_workspace_file(
                    ws,
                    file_key,
                    content,
                    original_filename=filename,
                    defaults_dir=defs,
                )
                saved_path = Path(status["path"]) if status.get("path") else (ws / PREDEFINED_FILES[file_key]["filename"])
                self.state._persist_org_file_to_db(org_id, file_key, saved_path, ws, actor["username"])
            self.state.auth.record_audit(actor["username"], "file_upload", "%s:%s" % (org_id, file_key), filename or file_key)
            return {"ok": True, "file": status}
        except WorkspaceValidationError as exc:
            raise ApiError(400, "validation_error", str(exc), details=exc.details)

    def reset_default_file(self, actor: Dict[str, Any], file_key: str) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        org_id = self._org_id(actor)
        if org_id != DEFAULT_ORG_ID:
            raise ApiError(403, "no_vil_fallback", "Non-VIL organizations cannot restore VIL default templates")
        if file_key not in PREDEFINED_FILES:
            raise ApiError(404, "unknown_file", "Unknown file key: %s" % file_key)
        if self.state.get_runner(org_id).is_running():
            raise ApiError(409, "job_running", "Cannot reset workspace files while a job is running")
        ws = self.state.get_org_workspace(org_id)
        try:
            with acquire_org_write_lock(ws):
                status = reset_file_to_default(ws, file_key, defaults_dir=self.state.defaults_dir)
                saved_path = Path(status["path"]) if status.get("path") else (ws / PREDEFINED_FILES[file_key]["filename"])
                self.state._persist_org_file_to_db(org_id, file_key, saved_path, ws, actor["username"])
            self.state.auth.record_audit(actor["username"], "file_reset", "%s:%s" % (org_id, file_key), "Restored default")
            return {"ok": True, "file": status}
        except FileNotFoundError as exc:
            raise ApiError(404, "missing_default", str(exc))

    def resolve_download_file(self, actor: Dict[str, Any], file_key: str) -> tuple[Path, str]:
        org_id = self._org_id(actor)
        if file_key not in PREDEFINED_FILES:
            raise ApiError(404, "unknown_file", "Unknown file key: %s" % file_key)
        cfg = self.state.build_config(org_id)
        spec = PREDEFINED_FILES[file_key]
        target = cfg.resolve_path("paths", spec["config_path_key"])
        if not target.exists():
            raise ApiError(404, "not_found", "%s not found" % spec["filename"])
        return target, spec["filename"]

    # -- Settings & Diagnostics --------------------------------------------
    def get_settings(self, actor: Dict[str, Any]) -> Dict[str, Any]:
        org_id = self._org_id(actor)
        cfg = self.state.build_config(org_id)
        ws = self.state.get_org_workspace(org_id)
        return {
            "org_id": org_id,
            "settings": _serialize_non_secret_settings(cfg),
            "secrets": self.state.get_secrets_store(org_id, ws).get_masked_secrets(),
        }

    def put_settings(self, actor: Dict[str, Any], settings: Dict[str, Any], secrets: Dict[str, Optional[str]]) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        org_id = self._org_id(actor)
        ws = self.state.get_org_workspace(org_id)
        with acquire_org_write_lock(ws):
            cfg = Config(workspace_dir=ws, apply_env=False, org_id=org_id)
            _merge_non_secret_settings(cfg, settings)
            cfg.save_non_secret_config()
            self.state._persist_org_file_to_db(org_id, "config_json", ws / "config.json", ws, actor["username"])
            store = self.state.get_secrets_store(org_id, ws)
            store.update_secrets(secrets)
        self.state.auth.record_audit(actor["username"], "settings_saved", org_id, "Updated settings/secrets")
        merged_cfg = self.state.build_config(org_id)
        return {
            "ok": True,
            "org_id": org_id,
            "settings": _serialize_non_secret_settings(merged_cfg),
            "secrets": store.get_masked_secrets(),
        }

    def test_connection(self, actor: Dict[str, Any], provider: str, settings: Dict[str, Any], secrets: Dict[str, Optional[str]]) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        org_id = self._org_id(actor)
        cfg = self.state.build_config(org_id)
        _merge_non_secret_settings(cfg, settings)
        for k, val in (secrets or {}).items():
            if k in SECRET_KEYS and val is not None:
                text = str(val).strip()
                if text and not text.startswith("\u2022\u2022\u2022\u2022"):
                    section, field = SECRET_KEYS[k]
                    cfg.data.setdefault(section, {})[field] = text
        return _run_provider_test(provider, cfg)

    def run_diagnostics(self, actor: Dict[str, Any], check_network: bool = False) -> Dict[str, Any]:
        org_id = self._org_id(actor)
        cfg = self.state.build_config(org_id)
        return run_check(cfg, check_network=check_network)

    # -- Jobs & Manual Intake ----------------------------------------------
    def _ensure_org_ready(self, org_id: str) -> None:
        if org_id == DEFAULT_ORG_ID:
            return
        ws = self.state.get_org_workspace(org_id)
        onb = get_org_onboarding_status(org_id, ws, defaults_dir=self.state.defaults_dir)
        if not onb["onboarding_complete"]:
            raise ApiError(
                400,
                "onboarding_incomplete",
                "Organization '%s' must upload and validate all required files first: %s"
                % (org_id, ", ".join(onb["missing_or_invalid"])),
            )

    def run_daily(self, actor: Dict[str, Any], hours: Optional[int], force: bool, dry_run_merges: bool, end_at_now: bool = True) -> Dict[str, Any]:
        _require_role(actor, ("admin", "reviewer"))
        org_id = self._org_id(actor)
        self._ensure_org_ready(org_id)
        runner = self.state.get_runner(org_id)

        def task(progress_cb, cancel_ev):
            pipe = self.state.build_pipeline(org_id)
            try:
                return pipe.run_daily(
                    hours=hours,
                    force=force,
                    dry_run_merges=dry_run_merges,
                    progress_callback=progress_cb,
                    cancel_event=cancel_ev,
                    end_at_now=end_at_now,
                )
            finally:
                pipe.cache_db.close()

        try:
            snap = runner.start_job("run_daily", task)
            self.state.auth.record_audit(actor["username"], "job_run_daily", "%s:%s" % (org_id, snap["job_id"]), "hours=%s" % hours)
            return snap
        except JobAlreadyRunningError as exc:
            raise ApiError(409, "job_running", str(exc))

    def process_reviewed(self, actor: Dict[str, Any], target_date: Optional[str]) -> Dict[str, Any]:
        _require_role(actor, ("admin", "reviewer"))
        org_id = self._org_id(actor)
        self._ensure_org_ready(org_id)
        runner = self.state.get_runner(org_id)
        publisher = str(actor.get("username") or "analyst")

        def task(progress_cb, cancel_ev):
            pipe = self.state.build_pipeline(org_id)
            try:
                return pipe.process_reviewed(
                    progress_callback=progress_cb,
                    cancel_event=cancel_ev,
                    target_date=target_date,
                    published_by=publisher,
                )
            finally:
                pipe.cache_db.close()

        try:
            snap = runner.start_job("process_reviewed", task)
            self.state.auth.record_audit(actor["username"], "job_process_reviewed", "%s:%s" % (org_id, snap["job_id"]), "date=%s" % target_date)
            return snap
        except JobAlreadyRunningError as exc:
            raise ApiError(409, "job_running", str(exc))

    def refresh_reports(self, actor: Dict[str, Any]) -> Dict[str, Any]:
        _require_role(actor, ("admin", "reviewer"))
        org_id = self._org_id(actor)
        self._ensure_org_ready(org_id)
        runner = self.state.get_runner(org_id)

        def task(progress_cb, cancel_ev):
            pipe = self.state.build_pipeline(org_id)
            try:
                return pipe.refresh_reports(progress_callback=progress_cb, cancel_event=cancel_ev)
            finally:
                pipe.cache_db.close()

        try:
            snap = runner.start_job("refresh_reports", task)
            self.state.auth.record_audit(actor["username"], "job_refresh_reports", "%s:%s" % (org_id, snap["job_id"]), "")
            return snap
        except JobAlreadyRunningError as exc:
            raise ApiError(409, "job_running", str(exc))

    def cancel_job(self, actor: Dict[str, Any]) -> Dict[str, Any]:
        _require_role(actor, ("admin", "reviewer"))
        org_id = self._org_id(actor)
        return self.state.get_runner(org_id).cancel()

    def manual_intake(self, actor: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
        _require_role(actor, ("admin", "reviewer"))
        org_id = self._org_id(actor)
        self._ensure_org_ready(org_id)
        if self.state.get_runner(org_id).is_running():
            raise ApiError(409, "job_running", "Cannot run manual intake while a job is running")
        pipe = self.state.build_pipeline(org_id)
        try:
            rec = pipe.ingest_manual_item(
                url=payload.get("url", ""),
                text=payload.get("text", ""),
                notes=payload.get("notes", ""),
                type_override=payload.get("type_override", ""),
                target_date=payload.get("target_date"),
            )
            self.state.auth.record_audit(actor["username"], "manual_intake", "%s:%s" % (org_id, rec.get("advisory_id", "")), payload.get("url") or "pasted text")
            return {"ok": True, "record": rec}
        except ValueError as exc:
            raise ApiError(400, "invalid_manual_intake", str(exc))
        except Exception as exc:
            raise ApiError(502, "manual_intake_failed", str(exc))
        finally:
            pipe.cache_db.close()

    # -- Review, Approval, Reports, OS Path --------------------------------
    def list_advisory_dates(self, actor: Dict[str, Any]) -> Dict[str, Any]:
        org_id = self._org_id(actor)
        pipe = self.state.build_pipeline(org_id)
        try:
            return {"dates": pipe.list_scan_dates()}
        finally:
            pipe.cache_db.close()

    def get_advisories(self, actor: Dict[str, Any], date_str: str) -> Dict[str, Any]:
        org_id = self._org_id(actor)
        pipe = self.state.build_pipeline(org_id)
        try:
            return pipe.load_day_records(date_str)
        except ValueError as exc:
            raise ApiError(400, "invalid_date", str(exc))
        finally:
            pipe.cache_db.close()

    def patch_advisories(self, actor: Dict[str, Any], date_str: str, updates: List[Dict[str, Any]]) -> Dict[str, Any]:
        _require_role(actor, ("admin", "reviewer"))
        org_id = self._org_id(actor)
        if self.state.get_runner(org_id).is_running():
            raise ApiError(409, "job_running", "Cannot save advisory edits while a job is running")
        pipe = self.state.build_pipeline(org_id)
        try:
            with pipe._org_write_lock():
                res = pipe.save_review_updates(date_str, updates, actor=actor["username"])
                data = pipe.load_day_records(date_str)
            self.state.auth.record_audit(actor["username"], "advisories_updated", "%s:%s" % (org_id, date_str), "updated=%d" % res.get("updated", 0))
            return {"save_result": res, "data": data}
        except ConcurrencyConflictError as exc:
            raise ApiError(409, "version_conflict", str(exc))
        except ValueError as exc:
            raise ApiError(400, "validation_error", str(exc))
        finally:
            pipe.cache_db.close()

    def approve_advisory(
        self, actor: Dict[str, Any], date_str: str, advisory_id: str, expected_version: Optional[int] = None
    ) -> Dict[str, Any]:
        _require_role(actor, ("admin", "reviewer"))
        org_id = self._org_id(actor)
        if self.state.get_runner(org_id).is_running():
            raise ApiError(409, "job_running", "Cannot approve advisory while a job is running")
        pipe = self.state.build_pipeline(org_id)
        try:
            record = pipe.approve_advisory(
                date_str, advisory_id, username=actor["username"], expected_version=expected_version
            )
            self.state.auth.record_audit(actor["username"], "advisory_approved", "%s:%s" % (org_id, advisory_id), "date=%s" % date_str)
            return {"ok": True, "record": record}
        except ConcurrencyConflictError as exc:
            raise ApiError(409, "version_conflict", str(exc))
        except KeyError as exc:
            raise ApiError(404, "not_found", str(exc))
        except ValueError as exc:
            raise ApiError(400, "invalid_date", str(exc))
        finally:
            pipe.cache_db.close()

    def get_reports(self, actor: Dict[str, Any], date_str: str) -> Dict[str, Any]:
        org_id = self._org_id(actor)
        pipe = self.state.build_pipeline(org_id)
        try:
            return pipe.list_reports_for_date(date_str)
        except ValueError as exc:
            raise ApiError(400, "invalid_date", str(exc))
        finally:
            pipe.cache_db.close()

    def resolve_report_download(self, actor: Dict[str, Any], raw_path: str) -> Path:
        org_id = self._org_id(actor)
        reports_root = self.state.build_config(org_id).resolve_path("paths", "daily_reports_dir").parent
        try:
            resolved = resolve_within_root(reports_root, raw_path)
        except PermissionError as exc:
            raise ApiError(403, "path_forbidden", str(exc))
        if not resolved.is_file():
            raise ApiError(404, "not_found", "Report file not found")
        return resolved

    def open_path(self, actor: Dict[str, Any], raw_path: str, reveal_in_explorer: bool = False) -> Dict[str, Any]:
        if os.environ.get("CTI_SERVER_MODE", "").strip().lower() in ("1", "true", "yes"):
            raise ApiError(403, "disabled_in_server_mode", "Opening local OS paths is disabled in server mode")
        org_id = self._org_id(actor)
        ws_root = self.state.get_org_workspace(org_id)
        try:
            resolved = resolve_within_root(ws_root, raw_path)
        except PermissionError as exc:
            raise ApiError(403, "path_forbidden", str(exc))
        if not resolved.exists():
            raise ApiError(404, "not_found", "Path does not exist: %s" % resolved)
        if sys.platform.startswith("win"):
            if reveal_in_explorer and resolved.is_file():
                explorer_exe = shutil.which("explorer") or os.path.join(
                    os.environ.get("WINDIR", r"C:\Windows"), "explorer.exe"
                )
                subprocess.Popen([explorer_exe, "/select,", str(resolved)])
            else:
                os.startfile(str(resolved))  # type: ignore[attr-defined]
        return {"opened": str(resolved)}

    # -- Continuous Learning Control --------------------------------------
    def get_learning_status(self, actor: Dict[str, Any]) -> Dict[str, Any]:
        from src.continuous_learner import ContinuousLearner

        org_id = self._org_id(actor)
        ws = self.state.get_org_workspace(org_id)
        learner = ContinuousLearner(
            ws / "data" / "continuous_learning.json",
            sync_db=self.state.sync_db,
            org_id=org_id,
        )
        return {"org_id": org_id, **learner.stats()}

    def reset_learning_state(self, actor: Dict[str, Any]) -> Dict[str, Any]:
        _require_role(actor, ("admin",))
        org_id = self._org_id(actor)
        ws = self.state.get_org_workspace(org_id)
        if self.state.sync_db is not None and hasattr(self.state.sync_db, "delete_learning_state"):
            self.state.sync_db.delete_learning_state(org_id)
        json_path = ws / "data" / "continuous_learning.json"
        if json_path.exists():
            json_path.unlink()
        self.state.auth.record_audit(actor["username"], "learning_reset", org_id, "Cleared learned model state")
        return {"ok": True, "org_id": org_id}


def compute_readiness(state: DesktopAppState, org_id: str = DEFAULT_ORG_ID) -> Dict[str, Any]:
    ws = state.get_org_workspace(org_id)
    cfg = state.build_config(org_id)
    secrets = state.get_secrets_store(org_id, ws).get_all_secrets()
    inoreader_ok = bool(
        (secrets.get("INOREADER_APP_ID") and secrets.get("INOREADER_APP_KEY"))
        and (secrets.get("INOREADER_TOKEN") or (secrets.get("INOREADER_EMAIL") and secrets.get("INOREADER_PASSWORD")))
    )
    gemini_ok = bool(secrets.get("GEMINI_API_KEY"))
    nvd_ok = bool(secrets.get("NVD_API_KEY"))
    tenable_ok = bool(secrets.get("TENABLE_ACCESS_KEY") and secrets.get("TENABLE_SECRET_KEY"))
    openai_enabled = bool(cfg.get("openai", "enabled", default=False))
    openai_ok = openai_enabled and bool(secrets.get("OPENAI_API_KEY"))

    inv_count = telecom_count = vendor_count = 0
    try:
        inv_path = cfg.resolve_path("paths", "inventory_excel")
        if inv_path.exists():
            inv_count = len(ApplicationInventory(inv_path, int(cfg.get("matching", "min_word_length", default=3))).applications)
    except Exception:
        inv_count = 0
    try:
        tel_path = cfg.resolve_path("paths", "telecom_list_excel")
        if tel_path.exists():
            telecom_count = len(NameListMatcher(tel_path, TELECOM_HEADER_ALIASES).names)
    except Exception:
        telecom_count = 0
    try:
        ven_path = cfg.resolve_path("paths", "vendor_list_excel")
        if ven_path.exists():
            vendor_count = len(NameListMatcher(ven_path, VENDOR_HEADER_ALIASES).names)
    except Exception:
        vendor_count = 0

    cache_stats: Dict[str, Any] = {"total_tracked": 0, "by_severity": {}}
    db_path = cfg.resolve_path("paths", "cache_db")
    if db_path.exists():
        from src.cache_db import AdvisoryCacheDB

        db = AdvisoryCacheDB(str(db_path))
        try:
            cache_stats = db.get_stats()
        finally:
            db.close()

    model_info: Dict[str, Any] = {
        "trained": False,
        "selected_count": 0,
        "rejected_count": 0,
        "min_required": MIN_LABELS_PER_CLASS,
        "status_label": "Need >=%d Selected & >=%d Rejected" % (MIN_LABELS_PER_CLASS, MIN_LABELS_PER_CLASS),
        "cv_metrics": {},
    }
    master_path = cfg.resolve_path("paths", "master_excel")
    if master_path.exists():
        try:
            exporter = ExcelExporter(offline=True)
            rows = exporter.read_all(master_path)
            model = RelevanceModel().fit(rows)
            sel = int(model.label_counts.get("Selected", 0))
            rej = int(model.label_counts.get("Rejected", 0))
            model_info = {
                "trained": bool(model.trained),
                "selected_count": sel,
                "rejected_count": rej,
                "min_required": MIN_LABELS_PER_CLASS,
                "status_label": (
                    "Trained (%d Selected / %d Rejected)" % (sel, rej)
                    if model.trained
                    else "Need >=%d Selected & >=%d Rejected (%d/%d)" % (MIN_LABELS_PER_CLASS, MIN_LABELS_PER_CLASS, sel, rej)
                ),
                "cv_metrics": model.cv_metrics,
                "trained_at": model.trained_at,
            }
        except Exception as exc:
            logger.debug("RelevanceModel check failed: %s", exc)

    onb = get_org_onboarding_status(org_id, ws, defaults_dir=state.defaults_dir)
    return {
        "org_id": org_id,
        "is_vil": org_id == DEFAULT_ORG_ID,
        "onboarding_complete": onb["onboarding_complete"],
        "missing_or_invalid": onb["missing_or_invalid"],
        "workspace_dir": str(ws),
        "recent_workspaces": get_recent_workspaces(),
        "cache_stats": cache_stats,
        "relevance_model": model_info,
        "counts": {
            "inventory": inv_count,
            "telecom": telecom_count,
            "vendor": vendor_count,
        },
        "providers": {
            "inoreader": {"configured": inoreader_ok},
            "gemini": {
                "configured": gemini_ok,
                "mode": "gemini" if gemini_ok else "rule_fallback",
                "model": cfg.get("gemini", "model", default="gemini-3.5-flash-lite"),
            },
            "nvd": {
                "configured": nvd_ok,
                "pacing_seconds": 0.7 if nvd_ok else 6.5,
            },
            "tenable": {"configured": tenable_ok},
            "openai": {"configured": openai_ok, "enabled": openai_enabled},
        },
    }
