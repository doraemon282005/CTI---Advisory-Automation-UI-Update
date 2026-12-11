"""FastAPI desktop backend adapter delegating to api.py and services.py."""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.config import BASE_DIR

from .api import authenticate_request
from .services import ApiError, DesktopAppState, DesktopService

logger = logging.getLogger("cti_desktop")


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str
    password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class CreateOrgRequest(BaseModel):
    org_id: str
    display_name: str = ""


class SelectOrgRequest(BaseModel):
    org_id: str


class CreateUserRequest(BaseModel):
    username: str
    password: str
    role: str = "reviewer"
    display_name: str = ""
    org_ids: Optional[List[str]] = None


class UpdateUserRequest(BaseModel):
    role: Optional[str] = None
    disabled: Optional[bool] = None
    display_name: Optional[str] = None


class SetUserOrgsRequest(BaseModel):
    org_ids: List[str]


class ResetPasswordRequest(BaseModel):
    new_password: str


class SelectWorkspaceRequest(BaseModel):
    workspace_dir: str


class RunDailyRequest(BaseModel):
    hours: Optional[int] = Field(default=None, ge=1, le=720)
    force: bool = False
    dry_run_merges: bool = False
    end_at_now: bool = False


class ProcessReviewedRequest(BaseModel):
    target_date: Optional[str] = None


class ManualIntakeRequest(BaseModel):
    url: str = ""
    text: str = ""
    notes: str = ""
    type_override: str = ""
    target_date: Optional[str] = None


class AdvisoryPatchItem(BaseModel):
    advisory_id: Optional[str] = None
    article_id: Optional[str] = None
    version: Optional[int] = None
    review_decision: Optional[str] = None
    duplicate_check: Optional[str] = None
    advisory_type: Optional[str] = None
    severity: Optional[str] = None
    advisory_heading: Optional[str] = None
    recommendation: Optional[str] = None
    impact_summary: Optional[str] = None
    report_summary: Optional[str] = None
    affected_products: Optional[str] = None
    affected_versions: Optional[str] = None
    cve_details: Optional[str] = None
    cvss_score: Optional[Any] = None
    link: Optional[str] = None
    published_date: Optional[str] = None
    recipient_teams: Optional[List[str]] = None
    email_content: Optional[Dict[str, Any]] = None


class ApproveAdvisoryRequest(BaseModel):
    version: Optional[int] = None


class PatchAdvisoriesRequest(BaseModel):
    updates: List[AdvisoryPatchItem]


class OpenPathRequest(BaseModel):
    path: str
    reveal_in_explorer: bool = False


class SettingsUpdateRequest(BaseModel):
    settings: Dict[str, Any] = Field(default_factory=dict)
    secrets: Dict[str, Optional[str]] = Field(default_factory=dict)


class TestConnectionRequest(BaseModel):
    settings: Dict[str, Any] = Field(default_factory=dict)
    secrets: Dict[str, Optional[str]] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# FastAPI factory
# ---------------------------------------------------------------------------
def create_app(
    workspace_dir: Optional[Path] = None,
    defaults_dir: Optional[Path] = None,
    app_token: Optional[str] = None,
    secrets_store_factory=None,
    ui_dist_dir: Optional[Path] = None,
    require_user_session: bool = False,
    bootstrap_password: Optional[str] = None,
    app_data_dir: Optional[Path] = None,
    db_url: Optional[str] = None,
) -> FastAPI:
    app = FastAPI(title="CTI Advisory Studio API", version="2.0.0")
    state = DesktopAppState(
        workspace_dir=workspace_dir,
        defaults_dir=defaults_dir,
        secrets_store_factory=secrets_store_factory,
        app_token=app_token,
        require_user_session=require_user_session,
        bootstrap_password=bootstrap_password,
        app_data_dir=app_data_dir,
        db_url=db_url,
    )
    service = DesktopService(state)
    app.state.desktop = state
    app.state.service = service

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://127.0.0.1", "http://localhost"],
        allow_origin_regex=r"^https?://(127\.0\.0\.1|localhost)(:\d+)?$",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(ApiError)
    async def api_error_handler(_request: Request, exc: ApiError):
        payload: Dict[str, Any] = {"code": exc.code, "message": exc.message, "detail": exc.message}
        if exc.details is not None:
            payload["details"] = exc.details
            payload["detail"] = {"message": exc.message, "validation": exc.details}
        return JSONResponse(status_code=exc.status_code, content=payload)

    def current_actor(
        x_app_token: Optional[str] = Header(default=None, alias="X-App-Token"),
        x_org_id: Optional[str] = Header(default=None, alias="X-Org-Id"),
        authorization: Optional[str] = Header(default=None, alias="Authorization"),
        token: Optional[str] = Query(default=None),
        session: Optional[str] = Query(default=None),
        org_id: Optional[str] = Query(default=None),
    ) -> Dict[str, Any]:
        hdrs: Dict[str, str] = {}
        if x_app_token:
            hdrs["X-App-Token"] = x_app_token
        if x_org_id:
            hdrs["X-Org-Id"] = x_org_id
        if authorization:
            hdrs["Authorization"] = authorization
        qry: Dict[str, str] = {}
        if token:
            qry["token"] = token
        if session:
            qry["session"] = session
        if org_id:
            qry["org_id"] = org_id
        return authenticate_request(service, hdrs, qry)

    def require_app_token_only(
        x_app_token: Optional[str] = Header(default=None, alias="X-App-Token"),
        token: Optional[str] = Query(default=None),
    ) -> None:
        if state.app_token and (x_app_token or token) != state.app_token:
            raise HTTPException(status_code=401, detail="Invalid or missing X-App-Token")

    # -- Health & Auth ------------------------------------------------------
    @app.get("/api/health")
    def health() -> Dict[str, Any]:
        return {"status": "ok", "workspace_dir": str(state.workspace_dir)}

    @app.get("/api/ready")
    def ready() -> Dict[str, Any]:
        try:
            state.sync_db.fetchone("SELECT 1")
        except Exception as exc:
            raise HTTPException(status_code=503, detail={"error": "db_unavailable", "message": str(exc)})
        return {
            "status": "ready",
            "db_backend": "postgresql" if state.sync_db.is_pg else "sqlite",
        }

    @app.post("/api/auth/login", dependencies=[Depends(require_app_token_only)])
    def login(body: LoginRequest) -> Dict[str, Any]:
        return service.login(body.username, body.password)

    @app.post("/api/auth/logout")
    def logout(
        actor: Dict[str, Any] = Depends(current_actor),
        authorization: Optional[str] = Header(default=None, alias="Authorization"),
        session: Optional[str] = Query(default=None),
    ) -> Dict[str, Any]:
        tok = authorization[7:].strip() if authorization and authorization.lower().startswith("bearer ") else (session or "")
        return service.logout(tok, actor)

    @app.get("/api/auth/me")
    def auth_me(actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return {"user": actor}

    @app.post("/api/auth/change-password")
    def change_password(body: ChangePasswordRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.change_password(actor, body.current_password, body.new_password)

    # -- Organizations ------------------------------------------------------
    @app.get("/api/orgs")
    def list_orgs(actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.list_orgs(actor)

    @app.post("/api/orgs")
    def create_org(body: CreateOrgRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.create_org(actor, body.model_dump())

    @app.post("/api/orgs/select")
    def select_org(
        body: SelectOrgRequest,
        actor: Dict[str, Any] = Depends(current_actor),
        authorization: Optional[str] = Header(default=None, alias="Authorization"),
        session: Optional[str] = Query(default=None),
    ) -> Dict[str, Any]:
        tok = authorization[7:].strip() if authorization and authorization.lower().startswith("bearer ") else (session or "")
        return service.select_org(actor, tok, body.org_id)

    # -- Users & Audit (Admin) ----------------------------------------------
    @app.get("/api/users")
    def list_users(actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.list_users(actor)

    @app.post("/api/users")
    def create_user(body: CreateUserRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.create_user(actor, body.model_dump())

    @app.patch("/api/users/{username}")
    def update_user(username: str, body: UpdateUserRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.update_user(actor, username, body.model_dump(exclude_unset=True))

    @app.put("/api/users/{username}/orgs")
    def set_user_orgs(username: str, body: SetUserOrgsRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.set_user_orgs(actor, username, body.org_ids)

    @app.post("/api/users/{username}/reset-password")
    def reset_password(username: str, body: ResetPasswordRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.reset_user_password(actor, username, body.new_password)

    @app.get("/api/audit")
    def get_audit(limit: int = Query(default=100, ge=1, le=500), actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.list_audit(actor, limit=limit)

    # -- Workspace & Files (Org-scoped) -------------------------------------
    @app.get("/api/workspace")
    def get_workspace(actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.get_workspace(actor)

    @app.post("/api/workspace/select")
    def select_workspace(body: SelectWorkspaceRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.select_workspace(actor, body.workspace_dir)

    @app.get("/api/files/status")
    def files_status(actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.get_files_status(actor)

    @app.post("/api/files/upload/{file_key}")
    async def upload_file(file_key: str, file: UploadFile = File(...), actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        content = await file.read()
        return service.upload_file(actor, file_key, content, file.filename)

    @app.post("/api/files/reset-default/{file_key}")
    def reset_default_file(file_key: str, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.reset_default_file(actor, file_key)

    @app.get("/api/files/download/{file_key}")
    def download_file(file_key: str, actor: Dict[str, Any] = Depends(current_actor)):
        target, filename = service.resolve_download_file(actor, file_key)
        return FileResponse(path=str(target), filename=filename)

    # -- Settings & Diagnostics (Org-scoped) --------------------------------
    @app.get("/api/settings")
    def get_settings(actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.get_settings(actor)

    @app.put("/api/settings")
    def put_settings(body: SettingsUpdateRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.put_settings(actor, body.settings, body.secrets)

    @app.post("/api/settings/test-connection/{provider}")
    def test_connection(provider: str, body: Optional[TestConnectionRequest] = None, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.test_connection(actor, provider, body.settings if body else {}, body.secrets if body else {})

    @app.get("/api/diagnostics")
    def diagnostics(network: bool = Query(default=False), actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.run_diagnostics(actor, check_network=network)

    # -- Jobs & Manual Intake (Org-scoped) ----------------------------------
    @app.get("/api/jobs/current")
    def current_job(actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return state.get_runner(service._org_id(actor)).get_state()

    @app.get("/api/jobs/events")
    async def job_events(actor: Dict[str, Any] = Depends(current_actor)):
        runner = state.get_runner(service._org_id(actor))
        return StreamingResponse(
            runner.sse_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
        )

    @app.post("/api/jobs/cancel")
    def cancel_job(actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.cancel_job(actor)

    @app.post("/api/jobs/run-daily")
    def run_daily_job(body: RunDailyRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.run_daily(actor, body.hours, body.force, body.dry_run_merges, end_at_now=body.end_at_now)

    @app.post("/api/jobs/process-reviewed")
    def process_reviewed_job(body: Optional[ProcessReviewedRequest] = None, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.process_reviewed(actor, body.target_date if body else None)

    @app.post("/api/jobs/refresh-reports")
    def refresh_reports_job(actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.refresh_reports(actor)

    @app.post("/api/manual-intake")
    def manual_intake(body: ManualIntakeRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.manual_intake(actor, body.model_dump())

    # -- Advisories Review (Org-scoped) -------------------------------------
    @app.get("/api/advisories/dates")
    def list_advisory_dates(actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.list_advisory_dates(actor)

    @app.get("/api/advisories/{date_str}")
    def get_advisories(date_str: str, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.get_advisories(actor, date_str)

    @app.patch("/api/advisories/{date_str}")
    def patch_advisories(date_str: str, body: PatchAdvisoriesRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        updates = [u.model_dump(exclude_unset=True) for u in body.updates]
        return service.patch_advisories(actor, date_str, updates)

    @app.post("/api/advisories/{date_str}/{advisory_id}/approve")
    def approve_advisory(
        date_str: str,
        advisory_id: str,
        payload: Optional[ApproveAdvisoryRequest] = None,
        actor: Dict[str, Any] = Depends(current_actor),
    ) -> Dict[str, Any]:
        expected_version = payload.version if payload is not None else None
        return service.approve_advisory(actor, date_str, advisory_id, expected_version=expected_version)

    # -- Reports & OS Shell (Org-scoped) ------------------------------------
    @app.get("/api/reports/download")
    def download_report(path: str = Query(...), actor: Dict[str, Any] = Depends(current_actor)):
        resolved = service.resolve_report_download(actor, path)
        return FileResponse(path=str(resolved), filename=resolved.name)

    @app.get("/api/reports/{date_str}")
    def get_reports(date_str: str, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.get_reports(actor, date_str)

    @app.post("/api/os/open-path")
    def open_path(body: OpenPathRequest, actor: Dict[str, Any] = Depends(current_actor)) -> Dict[str, Any]:
        return service.open_path(actor, body.path, reveal_in_explorer=body.reveal_in_explorer)

    # -- Static React Frontend ----------------------------------------------
    dist = Path(ui_dist_dir).resolve() if ui_dist_dir is not None else (BASE_DIR / "app_ui" / "dist")
    if dist.is_dir():
        assets_dir = dist / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="ui-assets")

        index_file = dist / "index.html"

        @app.get("/", include_in_schema=False)
        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str = ""):
            if full_path.startswith("api/"):
                return JSONResponse({"detail": "Not found"}, status_code=404)
            static_target = dist / full_path
            if full_path and static_target.is_file():
                try:
                    static_target.resolve().relative_to(dist)
                    return FileResponse(str(static_target))
                except ValueError:
                    pass
            if not index_file.exists():
                return HTMLResponse("<h1>CTI Advisory Studio UI not built</h1>", status_code=503)
            html = index_file.read_text(encoding="utf-8")
            if state.app_token:
                inject = "<script>window.__CTI_APP_TOKEN__ = %s;</script>" % json.dumps(state.app_token)
                html = html.replace("</head>", inject + "</head>", 1)
            return HTMLResponse(html)

    return app
