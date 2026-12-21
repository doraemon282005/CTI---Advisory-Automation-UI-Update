import io
import json
import shutil
import tempfile
import threading
import time
import unittest
from datetime import datetime
from pathlib import Path

import docx
import openpyxl
from fastapi.testclient import TestClient

from app_backend.job_runner import JobAlreadyRunningError, JobRunner
from app_backend.secrets_store import SecretsStore, mask_secret
from app_backend.server import create_app
from src.config import BASE_DIR, Config
from src.excel_exporter import ExcelExporter
from src.pipeline import AdvisoryPipeline
from src.workspace_manager import (
    PREDEFINED_FILES,
    bootstrap_workspace,
    get_all_files_status,
    replace_workspace_file,
    reset_file_to_default,
)
from src.workspace_validator import WorkspaceValidationError, validate_workspace_file
from tests_support import FakeInoreader, article, base_record, cleanup, make_workspace, ts


from keyring.backend import KeyringBackend


class _MemoryKeyring(KeyringBackend):
    """In-memory keyring mock so tests never touch the host's real Windows Credential Manager."""

    priority = 1

    def __init__(self):
        self.store = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        if (service, username) not in self.store:
            from keyring.errors import PasswordDeleteError
            raise PasswordDeleteError("missing")
        del self.store[(service, username)]


class DesktopBackendTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.ws = self.root / "user_workspace"

    def tearDown(self):
        cleanup(self.root)

    def test_workspace_bootstrap_seeds_predefined_templates_without_secrets(self):
        info = bootstrap_workspace(self.ws, defaults_dir=BASE_DIR)
        self.assertEqual(set(info["seeded"]), set(PREDEFINED_FILES.keys()))
        for spec in PREDEFINED_FILES.values():
            self.assertTrue((self.ws / spec["filename"]).exists(), f"Missing seeded file {spec['filename']}")

        cfg_data = json.loads((self.ws / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg_data["inoreader"]["token"], "")
        self.assertEqual(cfg_data["gemini"]["api_key"], "")
        self.assertEqual(cfg_data["nvd"]["api_key"], "")
        self.assertEqual(cfg_data["tenable"]["access_key"], "")
        self.assertEqual(cfg_data["paths"]["inventory_excel"], "inventory.xlsx")

        statuses = {s["file_key"]: s for s in get_all_files_status(self.ws, defaults_dir=BASE_DIR)}
        for key, st in statuses.items():
            self.assertEqual(st["source"], "default", f"Expected {key} to be marked default")
            self.assertTrue(st["validation"]["valid"], f"Expected {key} to validate: {st['validation']}")

    def test_schema_validation_rejects_invalid_and_accepts_valid_files(self):
        bootstrap_workspace(self.ws, defaults_dir=BASE_DIR)

        # Invalid inventory (wrong sheet)
        bad_inv = self.root / "bad_inv.xlsx"
        wb = openpyxl.Workbook()
        wb.active.title = "WrongSheet"
        wb.save(bad_inv)
        res = validate_workspace_file("inventory", bad_inv)
        self.assertFalse(res["valid"])

        # Invalid advisory formats (missing Actionable7)
        bad_fmt = self.root / "bad_fmt.xlsx"
        wb = openpyxl.Workbook()
        wb.active.title = "Patching4"
        wb.save(bad_fmt)
        res_fmt = validate_workspace_file("advisory_formats", bad_fmt)
        self.assertFalse(res_fmt["valid"])

        # Invalid docx (fewer than 7 tables)
        bad_doc = self.root / "bad.docx"
        d = docx.Document()
        d.add_paragraph("Empty")
        d.save(bad_doc)
        res_doc = validate_workspace_file("detailed_report_template", bad_doc)
        self.assertFalse(res_doc["valid"])

        # Valid custom vendor list upload + reset to default
        good_ven = io.BytesIO()
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Vendor"])
        ws.append(["Acme Security"])
        wb.save(good_ven)

        with self.assertRaises(WorkspaceValidationError):
            replace_workspace_file(self.ws, "vendor_list", bad_inv.read_bytes(), "bad_inv.xlsx", defaults_dir=BASE_DIR)

        st = replace_workspace_file(self.ws, "vendor_list", good_ven.getvalue(), "custom_vendors.xlsx", defaults_dir=BASE_DIR)
        self.assertEqual(st["source"], "custom")
        self.assertEqual(st["validation"]["entry_count"], 1)

        restored = reset_file_to_default(self.ws, "vendor_list", defaults_dir=BASE_DIR)
        self.assertEqual(restored["source"], "default")
        self.assertGreater(restored["validation"]["entry_count"], 1)

    def test_keyring_secrets_masking_and_memory_injection(self):
        mem = _MemoryKeyring()
        import keyring
        old_kr = keyring.get_keyring()
        keyring.set_keyring(mem)
        try:
            bootstrap_workspace(self.ws, defaults_dir=BASE_DIR)
            store = SecretsStore(self.ws)
            store.update_secrets({"GEMINI_API_KEY": "AIzaSyTestSecretKey9876", "NVD_API_KEY": "nvd-123456"})
            masked = store.get_masked_secrets()
            self.assertTrue(masked["GEMINI_API_KEY"]["configured"])
            self.assertEqual(masked["GEMINI_API_KEY"]["masked"], "\u2022\u2022\u2022\u20229876")
            self.assertEqual(mask_secret("ab"), "\u2022\u2022\u2022\u2022")

            # Masked placeholders must NOT overwrite real secrets
            store.update_secrets({"GEMINI_API_KEY": "\u2022\u2022\u2022\u20229876"})
            self.assertEqual(store.get_secret("GEMINI_API_KEY"), "AIzaSyTestSecretKey9876")

            cfg = Config(workspace_dir=self.ws, apply_env=False)
            store.inject_into_config(cfg)
            self.assertEqual(cfg.get("gemini", "api_key"), "AIzaSyTestSecretKey9876")
            cfg.save_non_secret_config()
            raw_cfg = json.loads((self.ws / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(raw_cfg["gemini"]["api_key"], "")
        finally:
            keyring.set_keyring(old_kr)

    def test_fastapi_endpoints_auth_review_persistence_and_path_guard(self):
        mem = _MemoryKeyring()
        import keyring
        old_kr = keyring.get_keyring()
        keyring.set_keyring(mem)
        try:
            app = create_app(
                workspace_dir=self.ws,
                defaults_dir=BASE_DIR,
                app_token="secret-tok",
                bootstrap_password="TestDesktop!Pass#2026",
            )
            client = TestClient(app)

            # Health is accessible without token
            self.assertEqual(client.get("/api/health").status_code, 200)
            # Protected endpoints require X-App-Token
            self.assertEqual(client.get("/api/workspace").status_code, 401)
            headers = {"X-App-Token": "secret-tok"}

            ws_resp = client.get("/api/workspace", headers=headers)
            self.assertEqual(ws_resp.status_code, 200)
            ws_json = ws_resp.json()
            self.assertGreater(ws_json["counts"]["inventory"], 0)
            self.assertEqual(ws_json["providers"]["nvd"]["pacing_seconds"], 6.5)

            # Save settings + masked secrets
            put_res = client.put(
                "/api/settings",
                headers=headers,
                json={
                    "settings": {"time_window_hours": 48},
                    "secrets": {"NVD_API_KEY": "my-nvd-key-4321"},
                },
            )
            self.assertEqual(put_res.status_code, 200)
            self.assertEqual(put_res.json()["secrets"]["NVD_API_KEY"]["masked"], "\u2022\u2022\u2022\u20224321")
            self.assertEqual(client.get("/api/workspace", headers=headers).json()["providers"]["nvd"]["pacing_seconds"], 0.7)

            # Seed a daily workbook via pipeline and verify in-app review + PATCH persistence
            cfg = Config(workspace_dir=self.ws, apply_env=False)
            now = datetime(2026, 11, 25, 5, 0)
            y = ts(2026, 11, 24, 10)
            pipe = AdvisoryPipeline(
                cfg,
                inoreader=FakeInoreader([
                    article("v1", "F5 BIG-IP flaw CVE-2026-1111 patched",
                            "F5 BIG-IP vulnerability CVE-2026-1111 fixed in 17.1.2.", y)
                ]),
                now=now,
                offline=True,
                close_excel=False,
            )
            try:
                pipe.run_daily()
            finally:
                pipe.cache_db.close()

            dates_res = client.get("/api/advisories/dates", headers=headers)
            self.assertEqual(dates_res.json()["dates"], ["2026-11-25"])

            day_res = client.get("/api/advisories/2026-11-25", headers=headers)
            self.assertEqual(day_res.status_code, 200)
            records = day_res.json()["records"]
            self.assertGreaterEqual(len(records), 1)
            target_id = records[0]["advisory_id"]

            patch_res = client.patch(
                "/api/advisories/2026-11-25",
                headers=headers,
                json={
                    "updates": [{
                        "advisory_id": target_id,
                        "review_decision": "Rejected",
                        "duplicate_check": "Keep Separate",
                        "severity": "HIGH",
                        "advisory_heading": "Updated Heading by Analyst",
                    }]
                },
            )
            self.assertEqual(patch_res.status_code, 200)
            self.assertEqual(patch_res.json()["save_result"]["updated"], 1)

            reloaded = client.get("/api/advisories/2026-11-25", headers=headers).json()["records"][0]
            self.assertEqual(reloaded["review_decision"], "Rejected")
            self.assertEqual(reloaded["duplicate_check"], "Keep Separate")
            self.assertEqual(reloaded["severity"], "HIGH")
            self.assertEqual(reloaded["advisory_heading"], "Updated Heading by Analyst")

            # Path traversal outside workspace must be blocked
            bad_open = client.post(
                "/api/os/open-path",
                headers=headers,
                json={"path": str(Path("C:/Windows/System32/cmd.exe"))},
            )
            self.assertEqual(bad_open.status_code, 403)
        finally:
            keyring.set_keyring(old_kr)

    def test_job_runner_single_flight_lock_and_cancellation(self):
        runner = JobRunner()
        entered = threading.Event()
        release = threading.Event()

        def slow_job(progress_cb, cancel_ev):
            progress_cb("fetch", 10, 100, "Working")
            entered.set()
            while not cancel_ev.is_set() and not release.is_set():
                time.sleep(0.02)
            if cancel_ev.is_set():
                from src.pipeline import PipelineCancelled
                raise PipelineCancelled("Cancelled in test")
            return {"ok": True}

        runner.start_job("run_daily", slow_job)
        self.assertTrue(entered.wait(timeout=2.0))
        with self.assertRaises(JobAlreadyRunningError):
            runner.start_job("process_reviewed", slow_job)

        runner.cancel()
        deadline = time.monotonic() + 3.0
        while runner.is_running() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(runner.get_state()["status"], "cancelled")


if __name__ == "__main__":
    unittest.main()
