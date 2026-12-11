import json
import os
import threading
import time
import unittest
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from fastapi.testclient import TestClient

from app_backend.job_runner import JobAlreadyRunningError, OrgJobManager
from app_backend.server import create_app
from src.ai_gateway import IsolatedAIGatewayClient
from src.ai_worker import handle_request
from src.config import BASE_DIR, Config
from src.db_backend import SyncDatabase, normalize_postgres_url
from src.org_manager import bootstrap_org_workspace
from src.pipeline import AdvisoryPipeline
from tests_support import FakeInoreader, article, cleanup, make_workspace, ts


class SynchronizedDeploymentTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.app_data = self.root / "shared_data"
        self.app_data.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / "sync_state.db"
        self.db_url = f"sqlite:///{self.db_path.as_posix()}"

    def tearDown(self):
        cleanup(self.root)

    def _create_pair_clients(self):
        app_a = create_app(
            defaults_dir=BASE_DIR,
            app_token="tok-sync",
            require_user_session=True,
            bootstrap_password="SyncPassword123!",
            app_data_dir=self.app_data,
            db_url=self.db_url,
        )
        app_b = create_app(
            defaults_dir=BASE_DIR,
            app_token="tok-sync",
            require_user_session=True,
            bootstrap_password="SyncPassword123!",
            app_data_dir=self.app_data,
            db_url=self.db_url,
        )
        return app_a, app_b, TestClient(app_a), TestClient(app_b)

    def test_shared_sessions_secrets_and_optimistic_concurrency_across_two_instances(self):
        _app_a, _app_b, client_a, client_b = self._create_pair_clients()

        # Readiness endpoint on both replicas
        ready_a = client_a.get("/api/ready", headers={"X-App-Token": "tok-sync"})
        self.assertEqual(ready_a.status_code, 200)
        self.assertEqual(ready_a.json()["status"], "ready")

        # Analyst 1 (admin) logs into API-1
        login_admin = client_a.post(
            "/api/auth/login",
            headers={"X-App-Token": "tok-sync"},
            json={"username": "admin", "password": "SyncPassword123!"},
        )
        self.assertEqual(login_admin.status_code, 200, login_admin.text)
        token_admin = login_admin.json()["token"]
        h_admin = {"X-App-Token": "tok-sync", "Authorization": f"Bearer {token_admin}"}

        # API-2 recognizes the session token created on API-1 without re-login!
        me_on_b = client_b.get("/api/auth/me", headers=h_admin)
        self.assertEqual(me_on_b.status_code, 200)
        self.assertEqual(me_on_b.json()["user"]["username"], "admin")

        # Complete first-login password change on API-2, verify still logged in across both
        self.assertEqual(
            client_b.post(
                "/api/auth/change-password",
                headers=h_admin,
                json={"current_password": "SyncPassword123!", "new_password": "SyncPassword456!"},
            ).status_code,
            200,
        )

        # Select VIL org on API-1 and confirm API-2 shares SyncSecretsStore settings
        self.assertEqual(
            client_a.post("/api/orgs/select", headers=h_admin, json={"org_id": "vil"}).status_code,
            200,
        )
        save_cfg = client_a.put(
            "/api/settings",
            headers=h_admin,
            json={"secrets": {"GEMINI_API_KEY": "AIzaSyncedSharedKey999"}},
        )
        self.assertEqual(save_cfg.status_code, 200, save_cfg.text)
        settings_on_b = client_b.get("/api/settings", headers=h_admin).json()
        self.assertTrue(settings_on_b["secrets"]["GEMINI_API_KEY"]["configured"])

        # Analyst 2 logs into API-2 and selects VIL
        login_a2 = client_b.post(
            "/api/auth/login",
            headers={"X-App-Token": "tok-sync"},
            json={"username": "analyst1", "password": "SyncPassword123!"},
        )
        self.assertEqual(login_a2.status_code, 200, login_a2.text)
        token_a2 = login_a2.json()["token"]
        h_a2 = {"X-App-Token": "tok-sync", "Authorization": f"Bearer {token_a2}"}
        self.assertEqual(
            client_b.post(
                "/api/auth/change-password",
                headers=h_a2,
                json={"current_password": "SyncPassword123!", "new_password": "SyncPassword456!"},
            ).status_code,
            200,
        )
        self.assertEqual(
            client_b.post("/api/orgs/select", headers=h_a2, json={"org_id": "vil"}).status_code,
            200,
        )

        # Seed a daily advisory into VIL sharing SyncDatabase
        vil_ws = self.app_data / "orgs" / "vil"
        bootstrap_org_workspace("vil", vil_ws, defaults_dir=BASE_DIR)
        cfg = Config(workspace_dir=vil_ws, org_id="vil")
        cfg.data["gemini"]["api_key"] = ""
        cfg.data["inoreader"]["token"] = "fake"
        sync_db = SyncDatabase(self.db_url)
        now = datetime.now()
        pipe = AdvisoryPipeline(
            cfg,
            inoreader=FakeInoreader([
                article(
                    "art-sync-1",
                    "Vodafone routers hit by Cisco IOS XR flaw CVE-2026-20001",
                    "Critical remote code execution CVE-2026-20001 in Cisco IOS XR.",
                    ts=int(now.timestamp()) - 1800,
                    link="https://vendor.example/cisco-2026-20001",
                )
            ]),
            now=now,
            offline=True,
            close_excel=False,
            sync_db=sync_db,
        )
        pipe.run_daily(hours=24, end_at_now=True)
        today = now.strftime("%Y-%m-%d")

        # Both analysts load the advisory concurrently -> version == 1
        rows_a = client_a.get(f"/api/advisories/{today}", headers=h_admin).json()["records"]
        rows_b = client_b.get(f"/api/advisories/{today}", headers=h_a2).json()["records"]
        self.assertGreaterEqual(len(rows_a), 1)
        adv_id = rows_a[0]["advisory_id"]
        art_id = rows_a[0]["article_id"]
        v_initial = rows_a[0]["version"]
        self.assertEqual(v_initial, rows_b[0]["version"])

        # Analyst 1 updates severity on API-1 with version=v_initial -> 200 OK
        r1 = client_a.patch(
            f"/api/advisories/{today}",
            headers=h_admin,
            json={"updates": [{"advisory_id": adv_id, "article_id": art_id, "version": v_initial, "severity": "CRITICAL"}]},
        )
        self.assertEqual(r1.status_code, 200, r1.text)
        new_version = r1.json()["data"]["records"][0]["version"]
        self.assertGreater(new_version, v_initial)

        # Analyst 2 attempts stale update on API-2 with old version -> 409 Conflict!
        r_conflict = client_b.patch(
            f"/api/advisories/{today}",
            headers=h_a2,
            json={"updates": [{"advisory_id": adv_id, "article_id": art_id, "version": v_initial, "review_decision": "Selected"}]},
        )
        self.assertEqual(r_conflict.status_code, 409, r_conflict.text)

        # Analyst 2 reloads fresh state, gets new_version, and saves cleanly -> 200 OK
        reloaded = client_b.get(f"/api/advisories/{today}", headers=h_a2).json()["records"][0]
        self.assertEqual(reloaded["severity"], "CRITICAL")
        r2 = client_b.patch(
            f"/api/advisories/{today}",
            headers=h_a2,
            json={"updates": [{"advisory_id": adv_id, "article_id": art_id, "version": reloaded["version"], "review_decision": "Selected"}]},
        )
        self.assertEqual(r2.status_code, 200, r2.text)
        v_after_select = r2.json()["data"]["records"][0]["version"]

        # Stale approve attempt with old version -> 409; fresh version -> 200
        app_stale = client_a.post(
            f"/api/advisories/{today}/{adv_id}/approve",
            headers=h_admin,
            json={"version": v_initial},
        )
        self.assertEqual(app_stale.status_code, 409)
        app_ok = client_a.post(
            f"/api/advisories/{today}/{adv_id}/approve",
            headers=h_admin,
            json={"version": v_after_select},
        )
        self.assertEqual(app_ok.status_code, 200, app_ok.text)
        self.assertTrue(app_ok.json()["record"]["approval_valid"])
        self.assertEqual(app_ok.json()["record"]["approved_by"], "admin")

        # Process reviewed syncs published_advisories ledger in SyncDatabase
        pipe.process_reviewed(target_date=today, published_by="admin")
        pub_rows = sync_db.list_published_advisories("vil")
        self.assertGreaterEqual(len(pub_rows), 1)
        self.assertEqual(pub_rows[0]["published_by"], "admin")
        self.assertEqual(pub_rows[0]["approved_by"], "admin")
        pipe.cache_db.close()

    def test_distributed_org_job_lock_prevents_overlap_across_instances(self):
        sync_db = SyncDatabase(self.db_url)
        mgr_a = OrgJobManager(sync_db=sync_db)
        mgr_b = OrgJobManager(sync_db=sync_db)

        started = threading.Event()
        release = threading.Event()

        def long_job(progress_cb, cancel_event):
            progress_cb("fetching", 1, 2, "Holding distributed org lock")
            started.set()
            release.wait(timeout=5.0)
            return {"ok": True}

        mgr_a.get_runner("vil").start_job("run_daily", long_job)
        self.assertTrue(started.wait(timeout=3.0))

        # Second API/Worker replica sees lock in SyncDatabase and rejects overlap
        with self.assertRaises(JobAlreadyRunningError):
            mgr_b.get_runner("vil").start_job("run_daily", lambda cb, ev: {"ok": True})

        release.set()
        for _ in range(50):
            if not mgr_a.get_runner("vil").is_running():
                break
            time.sleep(0.05)
        self.assertFalse(mgr_a.get_runner("vil").is_running())

        # Once released, second instance can acquire and run
        st = mgr_b.get_runner("vil").start_job("run_daily", lambda cb, ev: {"ok": True})
        self.assertEqual(st["job_type"], "run_daily")
        for _ in range(50):
            if not mgr_b.get_runner("vil").is_running():
                break
            time.sleep(0.05)

    def test_http_ai_gateway_roundtrip_never_sends_asset_names(self):
        received_payloads = []

        class MockGatewayHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                received_payloads.append(body)
                # Execute actual zero-asset ai_worker handler in fallback mode (empty key)
                body["config"]["gemini"]["api_key"] = ""
                out = handle_request(body)
                raw = json.dumps(out).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockGatewayHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            cfg = Config(workspace_dir=self.root / "ws", org_id="vil")
            cfg.data["gemini"]["api_key"] = "AIzaLocalShouldNotLeave"
            client = IsolatedAIGatewayClient(
                cfg.ai_only_config(),
                gateway_url=f"http://127.0.0.1:{port}",
            )
            res = client.evaluate_advisory(
                {
                    "title": "Public Firewall CVE-2026-5000",
                    "content": "Affected firewall host fw01.internal.corp 10.5.6.7 in inventory.xlsx",
                },
                matched_app="SECRET_INTERNAL_TREASURY_APP",
            )
            self.assertIn("advisory_heading", res)
            self.assertEqual(len(received_payloads), 1)
            wire = json.dumps(received_payloads[0])
            self.assertNotIn("SECRET_INTERNAL_TREASURY_APP", wire)
            self.assertNotIn("AIzaLocalShouldNotLeave", wire)
            self.assertNotIn("fw01.internal.corp", wire)
            self.assertNotIn("10.5.6.7", wire)
            self.assertNotIn("inventory.xlsx", wire)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_postgres_url_password_special_chars_normalized(self):
        self.assertEqual(
            normalize_postgres_url("postgresql://cti_user:pass@word#1@postgres:5432/cti_advisory"),
            "postgresql://cti_user:pass%40word%231@postgres:5432/cti_advisory",
        )
        self.assertEqual(
            normalize_postgres_url("postgresql://cti_user:pass%40word@postgres:5432/cti_advisory"),
            "postgresql://cti_user:pass%40word@postgres:5432/cti_advisory",
        )


if __name__ == "__main__":
    unittest.main()
