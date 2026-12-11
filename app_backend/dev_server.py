"""Pure-stdlib ThreadingHTTPServer fallback adapter over api.py and services.py."""
from __future__ import annotations

import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlsplit

from src.config import BASE_DIR

from .api import dispatch_json
from .services import ApiError, DesktopAppState, DesktopService


def create_dev_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    workspace_dir: Optional[Path] = None,
    defaults_dir: Optional[Path] = None,
    app_token: Optional[str] = None,
    ui_dist_dir: Optional[Path] = None,
    require_user_session: bool = False,
) -> ThreadingHTTPServer:
    state = DesktopAppState(
        workspace_dir=workspace_dir,
        defaults_dir=defaults_dir,
        app_token=app_token,
        require_user_session=require_user_session,
    )
    service = DesktopService(state)
    dist = Path(ui_dist_dir).resolve() if ui_dist_dir is not None else (BASE_DIR / "app_ui" / "dist")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _handle(self, method: str) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            query = {k: v[0] for k, v in parse_qs(parsed.query).items() if v}
            headers = {k: v for k, v in self.headers.items()}

            if path.startswith("/api/"):
                length = int(self.headers.get("Content-Length") or 0)
                raw_body = self.rfile.read(length) if length > 0 else b""
                body: Dict[str, Any] = {}
                if raw_body and "json" in (self.headers.get("Content-Type") or "json").lower():
                    try:
                        body = json.loads(raw_body.decode("utf-8"))
                    except json.JSONDecodeError:
                        self._send_json(400, {"code": "bad_json", "message": "Invalid JSON body", "detail": "Invalid JSON body"})
                        return
                try:
                    status, payload = dispatch_json(service, method, path, headers=headers, query=query, body=body)
                    self._send_json(status, payload)
                except ApiError as exc:
                    self._send_json(exc.status_code, {"code": exc.code, "message": exc.message, "detail": exc.message})
                return

            if method == "GET" and dist.is_dir():
                rel = path.lstrip("/")
                target = (dist / rel).resolve() if rel else (dist / "index.html")
                try:
                    target.relative_to(dist)
                except ValueError:
                    target = dist / "index.html"
                if not target.is_file():
                    target = dist / "index.html"
                if target.is_file():
                    data = target.read_bytes()
                    if target.name == "index.html" and state.app_token:
                        text = data.decode("utf-8")
                        inject = "<script>window.__CTI_APP_TOKEN__ = %s;</script>" % json.dumps(state.app_token)
                        data = text.replace("</head>", inject + "</head>", 1).encode("utf-8")
                    ctype, _ = mimetypes.guess_type(str(target))
                    self.send_response(200)
                    self.send_header("Content-Type", ctype or "application/octet-stream")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

            self._send_json(404, {"code": "not_found", "message": "Not found", "detail": "Not found"})

        def do_GET(self):  # noqa: N802
            self._handle("GET")

        def do_POST(self):  # noqa: N802
            self._handle("POST")

        def do_PUT(self):  # noqa: N802
            self._handle("PUT")

        def do_PATCH(self):  # noqa: N802
            self._handle("PATCH")

    server = ThreadingHTTPServer((host, port), Handler)
    server.desktop_state = state  # type: ignore[attr-defined]
    server.desktop_service = service  # type: ignore[attr-defined]
    return server
