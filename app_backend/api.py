"""Single route table and transport-neutral request dispatcher (FastAPI & stdlib dev_server)."""
from __future__ import annotations

import re
from typing import Any, Dict, Optional, Tuple

from .services import ApiError, DesktopService


def _bearer_from_headers(headers: Dict[str, str]) -> str:
    auth = ""
    for k, v in (headers or {}).items():
        if k.lower() == "authorization":
            auth = v
            break
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _cookie(headers: Dict[str, str], name: str) -> str:
    raw = _header(headers, "Cookie")
    if not raw:
        return ""
    for part in raw.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip() == name:
                return v.strip()
    return ""


def _header(headers: Dict[str, str], name: str) -> str:
    target = name.lower()
    for k, v in (headers or {}).items():
        if k.lower() == target:
            return str(v or "")
    return ""


def authenticate_request(
    service: DesktopService,
    headers: Dict[str, str],
    query: Dict[str, str],
) -> Dict[str, Any]:
    """Validate per-launch ``X-App-Token`` and/or bearer/cookie session token.

    Derives the active organization strictly from the server-side session + user org
    membership list; rejects unauthorized client-supplied ``X-Org-Id`` headers with 403.
    Query-string tokens are disabled by default to prevent token leakage in access logs.
    """
    import os

    allow_query = os.environ.get("CTI_ALLOW_QUERY_TOKENS", "").strip().lower() in ("1", "true", "yes")
    state = service.state
    if state.app_token:
        candidate = (
            _header(headers, "X-App-Token")
            or _cookie(headers, "cti_app_token")
            or ((query or {}).get("token", "") if allow_query else "")
        )
        if candidate != state.app_token:
            raise ApiError(401, "invalid_app_token", "Invalid or missing X-App-Token")

    supplied_org = (_header(headers, "X-Org-Id") or (query or {}).get("org_id", "")).strip()
    bearer = (
        _bearer_from_headers(headers)
        or _cookie(headers, "cti_session")
        or ((query or {}).get("session", "") if allow_query else "")
    )
    if bearer:
        sess = state.auth.validate_session(bearer)
        if not sess:
            raise ApiError(401, "invalid_session", "Invalid or expired session token")
        active_org = sess.get("active_org_id") or "vil"
        if supplied_org and supplied_org != active_org:
            state.auth.record_audit(
                sess["username"],
                "cross_org_denied",
                supplied_org,
                "Client supplied org '%s' does not match session org '%s'" % (supplied_org, active_org),
            )
            raise ApiError(403, "cross_org_denied", "Organization header does not match authenticated session")
        if not state.auth.has_org_membership(sess["username"], active_org):
            state.auth.record_audit(
                sess["username"],
                "cross_org_denied",
                active_org,
                "User lacks membership in active org '%s'" % active_org,
            )
            raise ApiError(403, "cross_org_denied", "Access denied for organization '%s'" % active_org)
        return sess

    if state.require_user_session:
        raise ApiError(401, "session_required", "Authentication required")

    if supplied_org and supplied_org != "vil":
        raise ApiError(403, "cross_org_denied", "Sign in required to access organization '%s'" % supplied_org)

    return {
        "username": "desktop",
        "display_name": "Desktop Operator",
        "role": "admin",
        "must_change_password": False,
        "active_org_id": "vil",
    }


def dispatch_json(
    service: DesktopService,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    query: Optional[Dict[str, str]] = None,
    body: Optional[Dict[str, Any]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Route JSON API calls against the single canonical route table."""
    hdrs = headers or {}
    qry = query or {}
    data = body if isinstance(body, dict) else {}
    m = method.upper()

    if m == "GET" and path == "/api/health":
        return 200, {"status": "ok", "workspace_dir": str(service.state.workspace_dir)}

    if m == "GET" and path == "/api/ready":
        service.state.sync_db.fetchone("SELECT 1")
        return 200, {
            "status": "ready",
            "db_backend": "postgresql" if service.state.sync_db.is_pg else "sqlite",
        }

    if m == "POST" and path == "/api/auth/login":
        if service.state.app_token:
            candidate = _header(hdrs, "X-App-Token") or qry.get("token", "")
            if candidate != service.state.app_token:
                raise ApiError(401, "invalid_app_token", "Invalid or missing X-App-Token")
        return 200, service.login(data.get("username", ""), data.get("password", ""))

    actor = authenticate_request(service, hdrs, qry)
    bearer = _bearer_from_headers(hdrs) or qry.get("session", "")

    if m == "POST" and path == "/api/auth/logout":
        return 200, service.logout(bearer, actor)

    if m == "GET" and path == "/api/auth/me":
        return 200, {"user": actor}

    if m == "POST" and path == "/api/auth/change-password":
        return 200, service.change_password(actor, data.get("current_password", ""), data.get("new_password", ""))

    # Organizations
    if m == "GET" and path == "/api/orgs":
        return 200, service.list_orgs(actor)
    if m == "POST" and path == "/api/orgs":
        return 200, service.create_org(actor, data)
    if m == "POST" and path == "/api/orgs/select":
        return 200, service.select_org(actor, bearer, data.get("org_id", ""))

    # Users & Audit (admin)
    if m == "GET" and path == "/api/users":
        return 200, service.list_users(actor)
    if m == "POST" and path == "/api/users":
        return 200, service.create_user(actor, data)
    m_user_orgs = re.fullmatch(r"/api/users/([^/]+)/orgs", path)
    if m_user_orgs and m == "PUT":
        return 200, service.set_user_orgs(actor, m_user_orgs.group(1), data.get("org_ids") or [])
    m_user = re.fullmatch(r"/api/users/([^/]+)", path)
    if m_user and m == "PATCH":
        return 200, service.update_user(actor, m_user.group(1), data)
    m_reset = re.fullmatch(r"/api/users/([^/]+)/reset-password", path)
    if m_reset and m == "POST":
        return 200, service.reset_user_password(actor, m_reset.group(1), data.get("new_password", ""))
    if m == "GET" and path == "/api/audit":
        return 200, service.list_audit(actor, limit=int(qry.get("limit", 100)))

    # Workspace & Files (org-scoped)
    if m == "GET" and path == "/api/workspace":
        return 200, service.get_workspace(actor)
    if m == "POST" and path == "/api/workspace/select":
        return 200, service.select_workspace(actor, data.get("workspace_dir", ""))
    if m == "GET" and path == "/api/files/status":
        return 200, service.get_files_status(actor)
    m_reset_file = re.fullmatch(r"/api/files/reset-default/([^/]+)", path)
    if m_reset_file and m == "POST":
        return 200, service.reset_default_file(actor, m_reset_file.group(1))

    # Settings & Diagnostics (org-scoped)
    if m == "GET" and path == "/api/settings":
        return 200, service.get_settings(actor)
    if m == "PUT" and path == "/api/settings":
        return 200, service.put_settings(actor, data.get("settings") or {}, data.get("secrets") or {})
    m_test = re.fullmatch(r"/api/settings/test-connection/([^/]+)", path)
    if m_test and m == "POST":
        return 200, service.test_connection(actor, m_test.group(1), data.get("settings") or {}, data.get("secrets") or {})
    if m == "GET" and path == "/api/diagnostics":
        return 200, service.run_diagnostics(actor, check_network=(qry.get("network", "").lower() == "true"))

    # Jobs & Manual Intake (org-scoped)
    if m == "GET" and path == "/api/jobs/current":
        return 200, service.state.get_runner(service._org_id(actor)).get_state()
    if m == "POST" and path == "/api/jobs/cancel":
        return 200, service.cancel_job(actor)
    if m == "POST" and path == "/api/jobs/run-daily":
        return 200, service.run_daily(
            actor,
            hours=data.get("hours"),
            force=bool(data.get("force", False)),
            dry_run_merges=bool(data.get("dry_run_merges", False)),
            end_at_now=bool(data.get("end_at_now", True)),
        )
    if m == "POST" and path == "/api/jobs/process-reviewed":
        return 200, service.process_reviewed(actor, target_date=data.get("target_date"))
    if m == "POST" and path == "/api/jobs/refresh-reports":
        return 200, service.refresh_reports(actor)
    if m == "POST" and path == "/api/manual-intake":
        return 200, service.manual_intake(actor, data)

    # Advisories & Reports (org-scoped)
    if m == "GET" and path == "/api/advisories/dates":
        return 200, service.list_advisory_dates(actor)
    m_approve = re.fullmatch(r"/api/advisories/([^/]+)/([^/]+)/approve", path)
    if m_approve and m == "POST":
        return 200, service.approve_advisory(
            actor,
            m_approve.group(1),
            m_approve.group(2),
            expected_version=data.get("version"),
        )
    m_adv = re.fullmatch(r"/api/advisories/([^/]+)", path)
    if m_adv:
        if m == "GET":
            return 200, service.get_advisories(actor, m_adv.group(1))
        if m == "PATCH":
            return 200, service.patch_advisories(actor, m_adv.group(1), data.get("updates") or [])
    m_rep = re.fullmatch(r"/api/reports/([^/]+)", path)
    if m_rep and m == "GET" and m_rep.group(1) != "download":
        return 200, service.get_reports(actor, m_rep.group(1))
    if m == "POST" and path == "/api/os/open-path":
        return 200, service.open_path(actor, data.get("path", ""), reveal_in_explorer=bool(data.get("reveal_in_explorer", False)))

    raise ApiError(404, "not_found", "Unknown endpoint: %s %s" % (m, path))
