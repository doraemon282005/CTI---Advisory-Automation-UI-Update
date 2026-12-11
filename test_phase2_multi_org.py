import io
import json
import threading
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import keyring
import openpyxl
from fastapi.testclient import TestClient
from keyring.backend import KeyringBackend

from app_backend.secrets_store import SecretsStore
from app_backend.server import create_app
from src.config import BASE_DIR, Config
from src.org_manager import (
    OrgValidationError,
    bootstrap_org_workspace,
    get_org_dir,
    migrate_default_workspace_to_vil,
    resolve_within_org_root,
    rollback_vil_migration,
    validate_org_id,
)
from src.pipeline import AdvisoryPipeline, build_arg_parser
from src.template_builder import (
    build_advisory_formats,
    build_detailed_report_template,
    build_team_mapping,
    build_telecom_list,
    build_vendor_list,
)
from tests_support import FakeInoreader, FakeResponse, FakeSession, article, cleanup, make_workspace, ts


class _MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self):
        self.store = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        self.store.pop((service, username), None)


def _upload_excel_bytes(title: str, headers: list, rows: list) -> bytes:
    buf = io.BytesIO()
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = title
    ws.append(headers)
    for r in rows:
        ws.append(r)
    wb.save(buf)
    return buf.getvalue()


class Phase2MultiOrgTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.app_data = self.root / "CTIAdvisoryStudio"
        self.app_data.mkdir(parents=True, exist_ok=True)
        self.mem_kr = _MemoryKeyring()
        self.old_kr = keyring.get_keyring()
        keyring.set_keyring(self.mem_kr)

    def tearDown(self):
        keyring.set_keyring(self.old_kr)
        cleanup(self.root)

    def test_org_id_validation_and_path_traversal_guardrails(self):
        self.assertEqual(validate_org_id("vil"), "vil")
        self.assertEqual(validate_org_id("acme_corp-01"), "acme_corp-01")
        for bad in ("", "a", "VIL", "../etc", "acme/sub", "acme\\sub", "-bad", "a" * 45):
            with self.assertRaises(OrgValidationError):
                validate_org_id(bad)

        org_dir = get_org_dir("acme", app_data_dir=self.app_data)
        org_dir.mkdir(parents=True, exist_ok=True)
        with self.assertRaises(PermissionError):
            resolve_within_org_root(org_dir, "../vil/config.json")
        with self.assertRaises(PermissionError):
            resolve_within_org_root(org_dir, "C:/Windows/System32/cmd.exe")

        # Symlink / escape guard
        outside = self.root / "outside_secret.txt"
        outside.write_text("secret", encoding="utf-8")
        orig_resolve = Path.resolve

        def _fake_resolve(p_self, *args, **kwargs):
            if p_self.name == "escape_link.txt":
                return outside
            return orig_resolve(p_self, *args, **kwargs)

        with (
            patch.object(Path, "is_symlink", autospec=True, side_effect=lambda p: p.name == "escape_link.txt"),
            patch.object(Path, "resolve", autospec=True, side_effect=_fake_resolve),
        ):
            with self.assertRaises(PermissionError):
                resolve_within_org_root(org_dir, "escape_link.txt")

        # Config with org_id blocks absolute/traversal paths
        cfg = Config(workspace_dir=org_dir, apply_env=False, org_id="acme")
        cfg.data["paths"]["inventory_excel"] = "../vil/inventory.xlsx"
        with self.assertRaises(PermissionError):
            cfg.resolve_path("paths", "inventory_excel")

    def test_reversible_migration_of_default_workspace_to_vil(self):
        legacy = self.app_data / "workspaces" / "default"
        legacy.mkdir(parents=True, exist_ok=True)
        (legacy / "config.json").write_text(json.dumps({"time_window_hours": 48}), encoding="utf-8")
        (legacy / "data").mkdir(exist_ok=True)
        (legacy / "data" / "marker.txt").write_text("vil-legacy-data", encoding="utf-8")

        res = migrate_default_workspace_to_vil(app_data_dir=self.app_data, defaults_dir=BASE_DIR)
        self.assertTrue(res["migrated"])
        vil_dir = get_org_dir("vil", app_data_dir=self.app_data)
        self.assertEqual(json.loads((vil_dir / "config.json").read_text(encoding="utf-8"))["time_window_hours"], 48)
        self.assertEqual((vil_dir / "data" / "marker.txt").read_text(encoding="utf-8"), "vil-legacy-data")
        self.assertTrue((vil_dir / ".migration_manifest.json").exists())

        # Remove marker from legacy and confirm rollback restores it cleanly
        (legacy / "data" / "marker.txt").unlink()
        rb = rollback_vil_migration(app_data_dir=self.app_data)
        self.assertTrue(rb["rolled_back"])
        self.assertEqual((legacy / "data" / "marker.txt").read_text(encoding="utf-8"), "vil-legacy-data")

    def test_new_org_starts_empty_with_no_vil_fallback(self):
        acme_dir = get_org_dir("acme", app_data_dir=self.app_data)
        info = bootstrap_org_workspace("acme", acme_dir, defaults_dir=BASE_DIR)
        self.assertEqual(info["seeded"], [])
        self.assertFalse((acme_dir / "inventory.xlsx").exists())
        self.assertFalse((acme_dir / "Advisory Formats.xlsx").exists())
        self.assertFalse((acme_dir / "Team Mapping.xlsx").exists())

        cfg = Config(workspace_dir=acme_dir, apply_env=False, org_id="acme")
        pipe = AdvisoryPipeline(cfg, offline=True, close_excel=False)
        try:
            with self.assertRaises(FileNotFoundError):
                pipe._load_matchers()
        finally:
            pipe.cache_db.close()

    def test_two_orgs_complete_isolation_across_files_dbs_prompts_and_secrets(self):
        # 1. Setup VIL org
        vil_dir = get_org_dir("vil", app_data_dir=self.app_data)
        bootstrap_org_workspace("vil", vil_dir, defaults_dir=BASE_DIR)
        vil_inv = _upload_excel_bytes("Application_Inventory", ["Application Name", "Vendor"], [["Cisco IOS XR", "Cisco"]])
        (vil_dir / "inventory.xlsx").write_bytes(vil_inv)
        build_team_mapping(vil_dir / "Team Mapping.xlsx", rows=[["VIL Core Team", "", "Patching, Actionable", "CVE", "", "VIL ask."]])

        # 2. Setup ACME org (completely different app, watchlist, team mapping, templates, and secrets)
        acme_dir = get_org_dir("acme", app_data_dir=self.app_data)
        bootstrap_org_workspace("acme", acme_dir, defaults_dir=BASE_DIR)
        (acme_dir / "inventory.xlsx").write_bytes(
            _upload_excel_bytes("Application_Inventory", ["Application Name", "Vendor"], [["Acme Edge Gateway", "AcmeTech"]])
        )
        build_telecom_list(acme_dir / "Global Telecom List.xlsx", rows=[("P1", "AcmeTel")])
        build_vendor_list(acme_dir / "Vendor List.xlsx", vendors=["AcmeTech"])
        build_team_mapping(acme_dir / "Team Mapping.xlsx", rows=[["Acme SecOps", "", "Patching, Actionable", "CVE", "", "Acme ask."]])
        build_advisory_formats(acme_dir / "Advisory Formats.xlsx")
        build_detailed_report_template(acme_dir / "Detailed Advisory Report Format.docx")

        # 3. Namespaced keyring secrets
        s_vil = SecretsStore(vil_dir, org_id="vil")
        s_acme = SecretsStore(acme_dir, org_id="acme")
        self.assertEqual(s_vil.service_name, "cti/vil")
        self.assertEqual(s_acme.service_name, "cti/acme")
        s_vil.update_secrets({"GEMINI_API_KEY": "AIzaVilKey11111111111111111"})
        s_acme.update_secrets({"GEMINI_API_KEY": "AIzaAcmeKey22222222222222222"})
        self.assertEqual(s_vil.get_secret("GEMINI_API_KEY"), "AIzaVilKey11111111111111111")
        self.assertEqual(s_acme.get_secret("GEMINI_API_KEY"), "AIzaAcmeKey22222222222222222")

        cfg_vil = Config(workspace_dir=vil_dir, apply_env=False, org_id="vil")
        s_vil.inject_into_config(cfg_vil)
        cfg_acme = Config(workspace_dir=acme_dir, apply_env=False, org_id="acme")
        s_acme.inject_into_config(cfg_acme)

        # Capture LLM prompts per org via FakeSession
        prompts_by_key = {"AIzaVilKey11111111111111111": [], "AIzaAcmeKey22222222222222222": []}

        def gemini_post(url, kwargs):
            key = (kwargs.get("headers") or {}).get("x-goog-api-key", "")
            prompt_txt = kwargs["json"]["contents"][0]["parts"][0]["text"]
            prompts_by_key[key].append(prompt_txt)
            return FakeResponse(200, payload={"candidates": [{"content": {"parts": [{"text": json.dumps({
                "is_actionable_vulnerability": True, "rejection_reason": "",
                "translated_title": "Adv", "translated_content": "Body",
                "advisory_heading": "Security flaw CVE-2026-9999", "advisory_type": "Patching",
                "severity": "HIGH", "cvss_score": 8.1, "affected_products": "Product",
                "affected_versions": "1.0", "impact_summary": "Impact", "report_summary": "Summary",
                "recommendation": "Upgrade",
            })}]}}]})

        now = datetime(2026, 11, 25, 5, 0)
        y = ts(2026, 11, 24, 10)

        from src.ai_evaluator import SecurityAIEvaluator

        pipe_vil = AdvisoryPipeline(
            cfg_vil,
            inoreader=FakeInoreader([article("vil-art-1", "Cisco IOS XR CVE-2026-9991 flaw", "Cisco IOS XR vulnerability CVE-2026-9991 fixed.", y)]),
            evaluator=SecurityAIEvaluator(cfg_vil, session=FakeSession(post=[gemini_post])),
            now=now, offline=True, close_excel=False,
        )
        pipe_acme = AdvisoryPipeline(
            cfg_acme,
            inoreader=FakeInoreader([article("acme-art-1", "Acme Edge Gateway CVE-2026-9992 flaw", "Acme Edge Gateway vulnerability CVE-2026-9992 fixed.", y)]),
            evaluator=SecurityAIEvaluator(cfg_acme, session=FakeSession(post=[gemini_post])),
            now=now, offline=True, close_excel=False,
        )
        try:
            res_vil = pipe_vil.run_daily()
            res_acme = pipe_acme.run_daily()

            self.assertEqual(res_vil["records"], 1)
            self.assertEqual(res_acme["records"], 1)
            # Zero shared DB rows
            self.assertTrue(pipe_vil.cache_db.is_seen("vil-art-1"))
            self.assertFalse(pipe_vil.cache_db.is_seen("acme-art-1"))
            self.assertTrue(pipe_acme.cache_db.is_seen("acme-art-1"))
            self.assertFalse(pipe_acme.cache_db.is_seen("vil-art-1"))

            # Zero shared prompts
            self.assertIn("Cisco IOS XR", prompts_by_key["AIzaVilKey11111111111111111"][0])
            self.assertNotIn("Acme Edge Gateway", prompts_by_key["AIzaVilKey11111111111111111"][0])
            self.assertIn("Acme Edge Gateway", prompts_by_key["AIzaAcmeKey22222222222222222"][0])
            self.assertNotIn("Cisco IOS XR", prompts_by_key["AIzaAcmeKey22222222222222222"][0])

            # Zero shared files or team routing
            vil_day = pipe_vil.load_day_records("2026-11-25")["records"]
            acme_day = pipe_acme.load_day_records("2026-11-25")["records"]
            self.assertEqual(vil_day[0]["recipient_teams"], ["VIL Core Team"])
            self.assertEqual(acme_day[0]["recipient_teams"], ["Acme SecOps"])
            self.assertTrue(Path(vil_day[0]["workbook_path"]).resolve().is_relative_to(vil_dir.resolve()))
            self.assertTrue(Path(acme_day[0]["workbook_path"]).resolve().is_relative_to(acme_dir.resolve()))
        finally:
            pipe_vil.cache_db.close()
            pipe_acme.cache_db.close()

    def test_membership_rbac_cross_org_denial_audit_and_per_org_job_locks(self):
        app = create_app(
            defaults_dir=BASE_DIR,
            require_user_session=True,
            bootstrap_password="InitPassword!99",
            app_data_dir=self.app_data,
        )
        try:
            client = TestClient(app)
            admin_tok = client.post("/api/auth/login", json={"username": "admin", "password": "InitPassword!99"}).json()["token"]
            analyst_tok = client.post("/api/auth/login", json={"username": "analyst1", "password": "InitPassword!99"}).json()["token"]

            # Admin creates 'acme' org (starts empty)
            c_res = client.post(
                "/api/orgs",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"org_id": "acme", "display_name": "Acme Corp"},
            )
            self.assertEqual(c_res.status_code, 200)
            self.assertFalse(c_res.json()["org"]["onboarding_complete"])

            # analyst1 lacks membership in 'acme' -> 403 on switch and 403 on forged X-Org-Id
            deny_switch = client.post(
                "/api/orgs/select",
                headers={"Authorization": f"Bearer {analyst_tok}"},
                json={"org_id": "acme"},
            )
            self.assertEqual(deny_switch.status_code, 403)

            deny_hdr = client.get(
                "/api/workspace",
                headers={"Authorization": f"Bearer {analyst_tok}", "X-Org-Id": "acme"},
            )
            self.assertEqual(deny_hdr.status_code, 403)

            # Admin switches to 'acme' -> onboarding_incomplete blocks run-daily & reset-default
            ok_switch = client.post(
                "/api/orgs/select",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"org_id": "acme"},
            )
            self.assertEqual(ok_switch.status_code, 200)
            self.assertEqual(
                client.post("/api/files/reset-default/inventory", headers={"Authorization": f"Bearer {admin_tok}"}).status_code,
                403,
            )
            self.assertEqual(
                client.post("/api/jobs/run-daily", headers={"Authorization": f"Bearer {admin_tok}"}, json={"hours": 24}).status_code,
                400,
            )

            # Audit log contains both org_switched and cross_org_denied
            audit = client.get("/api/audit", headers={"Authorization": f"Bearer {admin_tok}"}).json()["entries"]
            actions = [e["action"] for e in audit]
            self.assertIn("cross_org_denied", actions)
            self.assertIn("org_switched", actions)

            # Grant analyst1 membership in 'acme' -> now allowed
            grant = client.put(
                "/api/users/analyst1/orgs",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"org_ids": ["vil", "acme"]},
            )
            self.assertEqual(grant.status_code, 200)
            self.assertEqual(
                client.post(
                    "/api/orgs/select",
                    headers={"Authorization": f"Bearer {analyst_tok}"},
                    json={"org_id": "acme"},
                ).status_code,
                200,
            )

            # Per-org job runner locks: VIL running does not block ACME
            state = app.state.desktop
            entered = threading.Event()
            release = threading.Event()

            def hold(cb, ev):
                entered.set()
                while not release.is_set() and not ev.is_set():
                    time.sleep(0.01)
                return {"ok": True}

            state.get_runner("vil").start_job("run_daily", hold)
            entered.wait(timeout=2)
            # Same org blocked
            with self.assertRaises(Exception):
                state.get_runner("vil").start_job("run_daily", hold)
            # Different org runs independently
            acme_snap = state.get_runner("acme").start_job("run_daily", lambda cb, ev: {"org": "acme"})
            self.assertEqual(acme_snap["status"], "running")
            release.set()
            time.sleep(0.05)
        finally:
            if app.state.desktop.auth is not None:
                app.state.desktop.auth.close()

    def test_cli_org_flag_default_and_custom(self):
        parser = build_arg_parser()
        self.assertEqual(parser.parse_args([]).org, "vil")
        self.assertEqual(parser.parse_args(["--org", "acme"]).org, "acme")


if __name__ == "__main__":
    unittest.main()
