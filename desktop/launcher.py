"""Windows PyWebView desktop launcher for CTI Advisory Studio."""
from __future__ import annotations

import argparse
import ctypes
import json
import logging
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Optional

import uvicorn

from src.config import BASE_DIR, get_default_app_data_dir
from src.workspace_manager import bootstrap_workspace, get_active_workspace_dir

from app_backend.server import create_app

APP_TITLE = "CTI Advisory Studio"
MUTEX_NAME = "Local\\CTIAdvisoryStudioSingleInstance"
ERROR_ALREADY_EXISTS = 183


def _setup_launcher_logging() -> None:
    log_dir = get_default_app_data_dir() / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "launcher.log"
    handlers = [logging.FileHandler(log_file, encoding="utf-8")]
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
    """Windows named mutex preventing concurrent database/Excel corruption."""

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


def _wait_for_health(port: int, timeout_seconds: float = 15.0) -> bool:
    url = "http://127.0.0.1:%d/api/health" % port
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except (urllib.error.URLError, OSError):
            time.sleep(0.15)
    return False


def _run_smoke_test(smoke_output: Optional[str] = None) -> int:
    """Exercise the frozen PyInstaller bundle end-to-end against the active LOCALAPPDATA workspace."""
    import httpx
    from keyring.backend import KeyringBackend
    import keyring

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
        ws_dir = get_active_workspace_dir()
        bootstrap_info = bootstrap_workspace(ws_dir)
        app_token = secrets.token_urlsafe(24)
        port = _pick_free_port()
        app = create_app(workspace_dir=ws_dir, app_token=app_token)

        uv_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False)
        server = uvicorn.Server(uv_config)
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        t = threading.Thread(target=server.run, daemon=True)
        t.start()

        if not _wait_for_health(port, timeout_seconds=15.0):
            raise RuntimeError("Frozen backend failed health check")

        base_url = "http://127.0.0.1:%d" % port
        headers = {"X-App-Token": app_token}
        try:
            with httpx.Client(base_url=base_url, timeout=30.0) as client:
                # 1. Compiled React SPA served with injected token
                spa = client.get("/")
                assert spa.status_code == 200 and "__CTI_APP_TOKEN__" in spa.text, "SPA index failed"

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

                # 4. Seed a daily advisory, update via PATCH, and run process_reviewed -> .xlsx + .docx
                from src.config import Config
                from src.excel_exporter import ExcelExporter
                from src.pipeline import AdvisoryPipeline

                date_str = datetime.now().strftime("%Y-%m-%d")
                cfg = Config(workspace_dir=ws_dir, apply_env=False)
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

                # Run process_reviewed through pipeline in offline mode (using bundled default formats + docx!)
                cfg2 = Config(workspace_dir=ws_dir, apply_env=False)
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


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--smoke-output", default=None)
    known, _ = parser.parse_known_args()
    if known.smoke_test:
        return _run_smoke_test(known.smoke_output)

    # Ensure repo root is importable in dev mode
    root_str = str(BASE_DIR)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

    _setup_launcher_logging()
    logger = logging.getLogger("cti_launcher")

    mutex = SingleInstanceMutex()
    if not mutex.acquire():
        _show_message_box(
            APP_TITLE,
            "CTI Advisory Studio is already running.\n\nOnly one instance can run at a time to protect your SQLite cache and Excel workbooks.",
        )
        mutex.release()
        return 0

    try:
        ws_dir = get_active_workspace_dir()
        bootstrap_workspace(ws_dir)
        app_token = secrets.token_urlsafe(32)
        port = _pick_free_port()

        app = create_app(workspace_dir=ws_dir, app_token=app_token)
        uv_config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_config=None,
            access_log=False,
        )
        server = uvicorn.Server(uv_config)
        # Disable uvicorn's signal handler installation in background thread
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

        server_thread = threading.Thread(target=server.run, name="cti-uvicorn", daemon=True)
        server_thread.start()

        if not _wait_for_health(port, timeout_seconds=15.0):
            logger.error("Local backend failed to start on 127.0.0.1:%d", port)
            _show_message_box(APP_TITLE, "Failed to start local application backend.")
            server.should_exit = True
            return 1

        logger.info("Backend ready at http://127.0.0.1:%d (workspace=%s)", port, ws_dir)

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
        webview.start(gui="edgechromium")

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
    sys.exit(main())
