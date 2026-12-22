"""Multi-user production API server entrypoint for CTI Advisory Studio."""
from __future__ import annotations

import argparse
import os
from pathlib import Path

try:
    import truststore

    truststore.inject_into_ssl()
except Exception:
    pass

from app_backend.server import create_app
from src.db_backend import resolve_database_url


def build_app():
    """Factory used by Uvicorn / multi-worker / Vercel serverless deployments."""
    app_data_dir = os.environ.get("CTI_APP_DATA_DIR", "").strip()
    workspace_dir = os.environ.get("CTI_WORKSPACE_DIR", "").strip()
    ui_dist_dir = os.environ.get("CTI_UI_DIST_DIR", "").strip()
    db_url = resolve_database_url() or None
    app_token = os.environ.get("CTI_APP_TOKEN", "").strip() or None
    bootstrap_password = os.environ.get("CTI_BOOTSTRAP_PASSWORD", "").strip() or None
    require_session = os.environ.get("CTI_REQUIRE_USER_SESSION", "1").strip().lower() not in {"0", "false", "no"}
    return create_app(
        workspace_dir=Path(workspace_dir) if workspace_dir else None,
        app_token=app_token,
        ui_dist_dir=Path(ui_dist_dir) if ui_dist_dir else None,
        require_user_session=require_session,
        bootstrap_password=bootstrap_password,
        app_data_dir=Path(app_data_dir) if app_data_dir else None,
        db_url=db_url,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run CTI Advisory Studio synchronized multi-user server.")
    parser.add_argument("--host", default=os.environ.get("CTI_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("CTI_PORT", "8000")))
    parser.add_argument("--workers", type=int, default=int(os.environ.get("CTI_WORKERS", "1")))
    args = parser.parse_args()

    import uvicorn

    if args.workers > 1:
        uvicorn.run("server_main:build_app", factory=True, host=args.host, port=args.port, workers=args.workers)
    else:
        uvicorn.run(build_app(), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
