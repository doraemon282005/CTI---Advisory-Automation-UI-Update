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

    def test_parallel_updates_to_distinct_and_same_advisories_have_zero_overlaps(self):
        import asyncio
        from concurrent.futures import ThreadPoolExecutor
        from src.cache_db import AdvisoryCacheDB

        _app_a, app_b, client_a, client_b = self._create_pair_clients()

        def login_and_select(client, username):
            res = client.post(
                "/api/auth/login",
                headers={"X-App-Token": "tok-sync"},
                json={"username": username, "password": "SyncPassword123!"},
            )
            tok = res.json()["token"]
            hdr = {"X-App-Token": "tok-sync", "Authorization": f"Bearer {tok}"}
            client.post("/api/auth/change-password", headers=hdr, json={"current_password": "SyncPassword123!", "new_password": "SyncPassword456!"})
            client.post("/api/orgs/select", headers=hdr, json={"org_id": "vil"})
            return hdr

        h_a = login_and_select(client_a, "admin")
        h_b = login_and_select(client_b, "analyst1")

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
                    "art-conc-1",
                    "Vodafone routers hit by Cisco IOS XR flaw CVE-2026-20001",
                    "Critical remote code execution CVE-2026-20001 in Cisco IOS XR.",
                    ts=int(now.timestamp()) - 1800,
                    link="https://vendor.example/conc-1",
                ),
                article(
                    "art-conc-2",
                    "Etisalat firewall hit by F5 BIG-IP flaw CVE-2026-30001",
                    "High severity flaw CVE-2026-30001 affecting F5 BIG-IP.",
                    ts=int(now.timestamp()) - 1200,
                    link="https://vendor.example/conc-2",
                ),
            ]),
            now=now,
            offline=True,
            close_excel=False,
            sync_db=sync_db,
        )
        pipe.run_daily(hours=24, end_at_now=True)
        today = now.strftime("%Y-%m-%d")
        rows = client_a.get(f"/api/advisories/{today}", headers=h_a).json()["records"]
        self.assertGreaterEqual(len(rows), 2)
        r1, r2 = rows[0], rows[1]

        # Concurrent updates on TWO DIFFERENT advisories in the SAME shared workbook
        def patch_one(client, hdr, rec, severity_val):
            return client.patch(
                f"/api/advisories/{today}",
                headers=hdr,
                json={"updates": [{"advisory_id": rec["advisory_id"], "article_id": rec["article_id"], "version": rec["version"], "severity": severity_val}]},
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(patch_one, client_a, h_a, r1, "CRITICAL")
            f2 = pool.submit(patch_one, client_b, h_b, r2, "MEDIUM")
            res1, res2 = f1.result(), f2.result()

        self.assertEqual(res1.status_code, 200, res1.text)
        self.assertEqual(res2.status_code, 200, res2.text)

        # Reload from BOTH DB + Excel workbook and verify BOTH updates survived with zero clobbering
        after = client_b.get(f"/api/advisories/{today}", headers=h_b).json()["records"]
        by_id = {x["advisory_id"]: x for x in after}
        self.assertEqual(by_id[r1["advisory_id"]]["severity"], "CRITICAL")
        self.assertEqual(by_id[r1["advisory_id"]]["updated_by"], "admin")
        self.assertEqual(by_id[r2["advisory_id"]]["severity"], "MEDIUM")
        self.assertEqual(by_id[r2["advisory_id"]]["updated_by"], "analyst1")

        # Concurrent updates to the SAME advisory -> strictly one 200 and one 409 conflict
        same_target = by_id[r1["advisory_id"]]
        with ThreadPoolExecutor(max_workers=2) as pool:
            s1 = pool.submit(patch_one, client_a, h_a, same_target, "HIGH")
            s2 = pool.submit(patch_one, client_b, h_b, same_target, "LOW")
            statuses = sorted([s1.result().status_code, s2.result().status_code])
        self.assertEqual(statuses, [200, 409])

        # Batched cache mark_seen_many works in a single transaction
        cdb = AdvisoryCacheDB(str(self.root / "batch_seen.db"))
        try:
            inserted = cdb.mark_seen_many([
                ("b1", "T1", "S1", "App1", "HIGH"),
                ("b2", "T2", "S2", "", "NOT_MATCHED"),
            ])
            self.assertEqual(inserted, 2)
            self.assertTrue(cdb.is_seen("b1"))
            self.assertTrue(cdb.is_seen("b2"))
        finally:
            cdb.close()

        # Cross-replica SSE on app_b observes sync_db distributed_jobs update
        async def _check_sse():
            runner_b = app_b.state.desktop.get_runner("vil")
            sync_db.upsert_job_state({
                "job_id": "remote-sse-1",
                "org_id": "vil",
                "job_type": "run_daily",
                "status": "running",
                "stage": "fetch",
                "current": 10,
                "total": 100,
                "percent": 10,
                "message": "Fetching on replica 1",
                "logs": [{"level": "INFO", "line": "started", "ts": "12:00:00"}],
            })
            gen = runner_b.sse_stream()
            first = await asyncio.wait_for(gen.__anext__(), timeout=3.0)
            sync_db.upsert_job_state({
                "job_id": "remote-sse-1",
                "org_id": "vil",
                "job_type": "run_daily",
                "status": "completed",
                "stage": "complete",
                "current": 100,
                "total": 100,
                "percent": 100,
                "message": "Completed on replica 1",
                "logs": [
                    {"level": "INFO", "line": "started", "ts": "12:00:00"},
                    {"level": "INFO", "line": "done", "ts": "12:00:05"},
                ],
            })
            ev_log = await asyncio.wait_for(gen.__anext__(), timeout=3.0)
            ev_done = await asyncio.wait_for(gen.__anext__(), timeout=3.0)
            await gen.aclose()
            return first, ev_log, ev_done

        evt_first, evt_log, evt_done = asyncio.run(_check_sse())
        self.assertIn("remote-sse-1", evt_first)
        self.assertIn("done", evt_log)
        self.assertIn("completed", evt_done)
        pipe.cache_db.close()


if __name__ == "__main__":
    unittest.main()
