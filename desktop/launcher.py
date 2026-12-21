"""Windows single-click PyWebView desktop launcher for CTI Advisory Studio."""
from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Optional

# Make the repository (or bundled application) root importable before local imports.
_APP_ROOT = str(Path(__file__).resolve().parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

try:
    import truststore

    truststore.inject_into_ssl()
except Exception:
    pass

import uvicorn

from src.config import BASE_DIR, get_default_app_data_dir
from src.org_manager import DEFAULT_ORG_ID, bootstrap_org_workspace, get_org_dir, migrate_default_workspace_to_vil

from app_backend.server import create_app

APP_TITLE = "CTI Advisory Studio"
MUTEX_NAME = "Local\\CTIAdvisoryStudioSingleInstance"
ERROR_ALREADY_EXISTS = 183


def _load_env_file(path: Path) -> None:
    if not path.is_file():
        return
    try:
        for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


def _load_sidecar_env() -> None:
    candidates = []
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent / ".env")
    candidates.append(BASE_DIR / ".env")
    candidates.append(get_default_app_data_dir() / ".env")
    for p in candidates:
        _load_env_file(p)


def _setup_launcher_logging() -> None:
    log_dir = get_default_app_data_dir() / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "launcher.log"
    handlers: list[logging.Handler] = [logging.FileHandler(log_file, encoding="utf-8")]
    if sys.stdout is not None:
        handlers.append(logging.StreamHandler(sys.stdout))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        handlers=handlers,
    )


def _show_message_box(title: str, text: str) -> None:
    if sys.platform.startswith("win"):
        try:
            ctypes.windll.user32.MessageBoxW(0, text, title, 0x40)
            return
        except Exception:
            pass
    print("%s: %s" % (title, text))


class SingleInstanceMutex:
    """Windows named mutex preventing duplicate desktop windows on the same Windows session."""

    def __init__(self, name: str = MUTEX_NAME):
        self.name = name
        self.handle = None
        self.already_running = False

    def acquire(self) -> bool:
        if not sys.platform.startswith("win"):
            return True
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.CreateMutexW(None, False, self.name)
        last_err = kernel32.GetLastError()
        self.handle = handle
        if not handle:
            return True
        if last_err == ERROR_ALREADY_EXISTS:
            self.already_running = True
            return False
        return True

    def release(self) -> None:
        if sys.platform.startswith("win") and self.handle:
            try:
                ctypes.windll.kernel32.CloseHandle(self.handle)
            except Exception:
                pass
            self.handle = None


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_health(port: int, timeout_seconds: float = 20.0) -> bool:
    import http.client

    port_num = int(port)
    if not (1 <= port_num <= 65535):
        raise ValueError("Invalid healthcheck port: %r" % (port,))
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        conn = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port_num, timeout=1.5)
            conn.request("GET", "/api/health")
            resp = conn.getresponse()
            if resp.status == 200:
                return True
        except (http.client.HTTPException, OSError):
            time.sleep(0.15)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
    return False


def _run_smoke_test(smoke_output: Optional[str] = None) -> int:
    """Exercise the frozen PyInstaller bundle end-to-end in an isolated temporary workspace."""
    import httpx
    import keyring
    from keyring.backend import KeyringBackend

    class _SmokeKeyring(KeyringBackend):
        priority = 1

        def __init__(self):
            self.store = {}

        def get_password(self, service, username):
            return self.store.get((service, username))

        def set_password(self, service, username, password):
            self.store[(service, username)] = password

        def delete_password(self, service, username):
            self.store.pop((service, username), None)

    old_kr = keyring.get_keyring()
    keyring.set_keyring(_SmokeKeyring())
    try:
        tmp_root = Path(tempfile.mkdtemp(prefix="cti_exe_smoke_"))
    except OSError:
        fallback_base = (Path(smoke_output).resolve().parent if smoke_output else Path.cwd())
        tmp_root = Path(tempfile.mkdtemp(prefix="cti_exe_smoke_", dir=str(fallback_base)))
    try:
        app_data_dir = tmp_root / "appdata"
        app_data_dir.mkdir(parents=True, exist_ok=True)
        ws_dir = get_org_dir(DEFAULT_ORG_ID, app_data_dir=app_data_dir)
        bootstrap_info = bootstrap_org_workspace(DEFAULT_ORG_ID, ws_dir)
        app_token = secrets.token_urlsafe(24)
        port = _pick_free_port()
        app = create_app(
            app_data_dir=app_data_dir,
            app_token=app_token,
            require_user_session=False,
        )

        uv_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False)
        server = uvicorn.Server(uv_config)
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        t = threading.Thread(target=server.run, daemon=True)
        t.start()

        if not _wait_for_health(port, timeout_seconds=20.0):
            raise RuntimeError("Frozen backend failed health check")

        base_url = "http://127.0.0.1:%d" % port
        headers = {"X-App-Token": app_token}
        try:
            with httpx.Client(base_url=base_url, timeout=30.0) as client:
                # 1. Compiled React SPA served with injected token & API ready
                spa = client.get("/")
                assert spa.status_code == 200 and "__CTI_APP_TOKEN__" in spa.text, "SPA index failed"
                ready = client.get("/api/ready", headers=headers)
                assert ready.status_code == 200 and ready.json().get("status") == "ready", ready.text

                # 2. Predefined templates auto-seeded and schema-valid
                files_res = client.get("/api/files/status", headers=headers)
                assert files_res.status_code == 200
                files = files_res.json()["files"]
                assert len(files) >= 5, f"Expected at least 5 predefined files, got {len(files)}"
                assert all(f["source"] == "default" and f["validation"]["valid"] for f in files), files

                # 3. Settings save/load (secrets masked, config.json secret-free)
                put_res = client.put(
                    "/api/settings",
                    headers=headers,
                    json={"settings": {"time_window_hours": 36}, "secrets": {"NVD_API_KEY": "smoke-test-9999"}},
                )
                assert put_res.status_code == 200
                get_set = client.get("/api/settings", headers=headers).json()
                assert get_set["settings"]["time_window_hours"] == 36
                assert get_set["secrets"]["NVD_API_KEY"]["masked"].endswith("9999")

                # 4. Seed a daily advisory, update via PATCH, and run process_reviewed -> .xlsx + .docx + .pdf
                from src.config import Config
                from src.pipeline import AdvisoryPipeline

                date_str = datetime.now().strftime("%Y-%m-%d")
                cfg = Config(workspace_dir=ws_dir, apply_env=False, org_id=DEFAULT_ORG_ID)
                pipe = AdvisoryPipeline(cfg, offline=True, close_excel=False)
                try:
                    sample_rec = {
                        "article_id": "smoke-1",
                        "advisory_id": "ADV-SMOKE-1",
                        "source_name": "Smoke Security Feed",
                        "advisory_type": "Patching",
                        "advisory_heading": "Cisco IOS XR remote code execution CVE-2026-20001",
                        "title": "Cisco IOS XR remote code execution CVE-2026-20001",
                        "review_decision": "Selected",
                        "severity": "CRITICAL",
                        "cvss_score": "9.8",
                        "published_date": f"{date_str} 09:00",
                        "impact_summary": "Cisco IOS XR contains a critical remote code execution vulnerability CVE-2026-20001.",
                        "report_summary": "Cisco disclosed CVE-2026-20001 affecting Cisco IOS XR. Upgrade to fixed software.",
                        "recommendation": "Upgrade Cisco IOS XR to the fixed release.",
                        "matched_app_name": "IOS XR",
                        "matched_vendor": "Cisco",
                        "cve_details": "CVE-2026-20001",
                        "link": "https://example.com/smoke-1",
                        "route": "vendor",
                        "source_content": "Cisco disclosed CVE-2026-20001 in IOS XR allowing remote code execution. Upgrade to 7.11.2.",
                    }
                    vendor_wb = pipe.category_path("vendor", datetime.strptime(date_str, "%Y-%m-%d"))
                    pipe.exporter.export_daily([sample_rec], vendor_wb, enrich=False)
                finally:
                    pipe.cache_db.close()

                loaded = client.get(f"/api/advisories/{date_str}", headers=headers).json()
                assert loaded["counts"]["total"] == 1
                patch_res = client.patch(
                    f"/api/advisories/{date_str}",
                    headers=headers,
                    json={"updates": [{"advisory_id": "ADV-SMOKE-1", "severity": "CRITICAL", "review_decision": "Selected"}]},
                )
                assert patch_res.status_code == 200

                cfg2 = Config(workspace_dir=ws_dir, apply_env=False, org_id=DEFAULT_ORG_ID)
                pipe2 = AdvisoryPipeline(cfg2, offline=True, close_excel=False)
                try:
                    proc_summary = pipe2.process_reviewed(target_date=date_str)
                finally:
                    pipe2.cache_db.close()

                rep = client.get(f"/api/reports/{date_str}", headers=headers).json()
                assert len(rep["daily_workbooks"]) >= 1, "Daily workbook missing"
                assert len(rep["word_reports"]) >= 1, "Word .docx report was not generated"
                assert len(rep["masters"]) >= 1, "Master archive was not generated"

                result_payload = {
                    "ok": True,
                    "workspace_dir": str(ws_dir),
                    "seeded_files": bootstrap_info["seeded"],
                    "daily_workbooks": [w["name"] for w in rep["daily_workbooks"]],
                    "word_reports": [w["name"] for w in rep["word_reports"]],
                    "pdf_reports": [p["name"] for p in rep.get("pdf_reports", [])],
                    "masters": [m["name"] for m in rep["masters"]],
                    "process_summary": proc_summary,
                }
                if smoke_output:
                    Path(smoke_output).write_text(json.dumps(result_payload, indent=2), encoding="utf-8")
                return 0
        finally:
            server.should_exit = True
            t.join(timeout=3.0)
    except Exception as exc:
        if smoke_output:
            Path(smoke_output).write_text(json.dumps({"ok": False, "error": str(exc)}, indent=2), encoding="utf-8")
        return 1
    finally:
        keyring.set_keyring(old_kr)
        shutil.rmtree(tmp_root, ignore_errors=True)


def main() -> int:
    _load_sidecar_env()

    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--smoke-output", default=None)
    known, _ = parser.parse_known_args()
    if known.smoke_test:
        return _run_smoke_test(known.smoke_output)

    root_str = str(BASE_DIR)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

    _setup_launcher_logging()
    logger = logging.getLogger("cti_launcher")

    mutex = SingleInstanceMutex()
    if not mutex.acquire():
        _show_message_box(
            APP_TITLE,
            "CTI Advisory Studio is already running.\n\nClose the open CTI Advisory Studio window before launching another copy.",
        )
        mutex.release()
        return 0

    try:
        remote_url = os.environ.get("CTI_REMOTE_SERVER_URL", "").strip()
        if remote_url:
            import webview

            logger.info("Connecting single-click desktop client to shared server: %s", remote_url)
            webview.settings["ALLOW_DOWNLOADS"] = True
            webview.create_window(
                APP_TITLE,
                remote_url,
                width=1400,
                height=900,
                min_size=(1060, 700),
                text_select=True,
            )
            try:
                webview.start(gui="edgechromium")
            except Exception:
                webview.start()
            return 0

        env_app_data = os.environ.get("CTI_APP_DATA_DIR", "").strip()
        app_data_dir = Path(env_app_data).resolve() if env_app_data else get_default_app_data_dir().resolve()
        db_url = os.environ.get("CTI_DATABASE_URL", "").strip() or None
        bootstrap_pw = os.environ.get("CTI_BOOTSTRAP_PASSWORD", "").strip() or None
        req_sess_raw = os.environ.get("CTI_REQUIRE_USER_SESSION", "").strip().lower()
        require_user_session = (
            req_sess_raw not in {"0", "false", "no"}
            if req_sess_raw
            else bool(db_url)
        )

        migrate_default_workspace_to_vil(app_data_dir=app_data_dir)
        vil_ws = get_org_dir(DEFAULT_ORG_ID, app_data_dir=app_data_dir)
        bootstrap_org_workspace(DEFAULT_ORG_ID, vil_ws)

        app_token = secrets.token_urlsafe(32)
        port = _pick_free_port()

        app = create_app(
            app_data_dir=app_data_dir,
            db_url=db_url,
            app_token=app_token,
            require_user_session=require_user_session,
            bootstrap_password=bootstrap_pw,
        )
        uv_config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_config=None,
            access_log=False,
        )
        server = uvicorn.Server(uv_config)
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

        server_thread = threading.Thread(target=server.run, name="cti-uvicorn", daemon=True)
        server_thread.start()

        if not _wait_for_health(port, timeout_seconds=20.0):
            logger.error("Local backend failed to start on 127.0.0.1:%d", port)
            _show_message_box(APP_TITLE, "Failed to start local application backend.")
            server.should_exit = True
            return 1

        logger.info("Backend ready at http://127.0.0.1:%d (app_data=%s)", port, app_data_dir)

        import webview

        webview.settings["ALLOW_DOWNLOADS"] = True
        window = webview.create_window(
            APP_TITLE,
            "http://127.0.0.1:%d/" % port,
            width=1400,
            height=900,
            min_size=(1060, 700),
            text_select=True,
        )

        def on_closed() -> None:
            logger.info("Window closed; shutting down backend...")
            server.should_exit = True

        window.events.closed += on_closed
        try:
            webview.start(gui="edgechromium")
        except Exception:
            webview.start()

        server.should_exit = True
        server_thread.join(timeout=3.0)
        return 0
    except Exception as exc:
        logger.exception("Desktop launcher crashed: %s", exc)
        _show_message_box(APP_TITLE, "CTI Advisory Studio encountered an error:\n%s" % exc)
        return 1
    finally:
        mutex.release()


if __name__ == "__main__":
    import multiprocessing

    multiprocessing.freeze_support()
    sys.exit(main())
