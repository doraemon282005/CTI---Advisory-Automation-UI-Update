"""Tests for production ops: persistent worker runs, retries, metrics, learning API, and OIDC PKCE."""
from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app_backend.server import create_app
from app_backend.services import DesktopAppState
from src.config import BASE_DIR
from src.sso_oidc import OIDCConfig, build_authorization_url, generate_pkce_pair
from worker_main import run_due_scans_tick, send_alert_webhook


class ProductionOpsTests(unittest.TestCase):
    def test_worker_persistent_schedule_retry_and_no_rerun(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = DesktopAppState(
                defaults_dir=BASE_DIR,
                bootstrap_password="Worker!Vault#2026",
                app_data_dir=Path(tmp) / "appdata",
                db_url=f"sqlite:///{(Path(tmp) / 'w.db').as_posix()}",
            )
            try:
                now = datetime(2026, 12, 21, 6, 0, 0)
                calls = {"n": 0}

                def fail_once(_s, org_id, hours_back=24):
                    calls["n"] += 1
                    if calls["n"] == 1:
                        raise RuntimeError("transient network error")
                    return {"status": "completed", "org_id": org_id}

                # First attempt fails and records attempt=1 with backoff
                r1 = run_due_scans_tick(state, now=now, daily_hour=5, max_retries=3, retry_backoff_seconds=0, scan_fn=fail_once)
                self.assertEqual(r1[0]["status"], "failed")
                run_row = state.sync_db.get_worker_run("vil", "2026-12-21")
                self.assertEqual(run_row["attempts"], 1)

                # Retry succeeds and marks completed
                r2 = run_due_scans_tick(state, now=now, daily_hour=5, max_retries=3, retry_backoff_seconds=0, scan_fn=fail_once)
                self.assertEqual(r2[0]["status"], "completed")

                # Subsequent tick (even after simulated worker restart) skips completed run
                r3 = run_due_scans_tick(state, now=now, daily_hour=5, max_retries=3, retry_backoff_seconds=0, scan_fn=fail_once)
                self.assertEqual(r3, [])
                self.assertEqual(calls["n"], 2)
            finally:
                state.auth.close()
                state.sync_db.close()

    def test_alert_webhook_blocks_ssrf(self):
        self.assertFalse(send_alert_webhook("test", {"x": 1}, webhook_url="http://127.0.0.1:8090/hook"))
        self.assertFalse(send_alert_webhook("test", {"x": 1}, webhook_url="http://169.254.169.254/latest/meta-data/"))

    def test_metrics_request_id_providers_and_learning_api(self):
        with patch.dict(os.environ, {"CTI_METRICS_TOKEN": "metrics-secret-tok", "CTI_LOG_FORMAT": "json"}):
            with tempfile.TemporaryDirectory() as tmp:
                app = create_app(
                    defaults_dir=BASE_DIR,
                    app_token="tok-ops",
                    require_user_session=True,
                    bootstrap_password="Ops!Vault#2026",
                    app_data_dir=Path(tmp) / "appdata",
                    db_url=f"sqlite:///{(Path(tmp) / 'ops.db').as_posix()}",
                )
                client = TestClient(app)
                try:
                    # Migration v4 recorded
                    migs = app.state.desktop.sync_db.fetchall("SELECT version FROM schema_migrations ORDER BY version")
                    self.assertEqual([int(r["version"]) for r in migs], [1, 2, 3, 4])

                    # Unauthenticated metrics denied; token-authenticated metrics returns Prometheus gauges
                    self.assertEqual(client.get("/api/metrics").status_code, 403)
                    m = client.get("/api/metrics", headers={"X-Metrics-Token": "metrics-secret-tok"})
                    self.assertEqual(m.status_code, 200)
                    self.assertIn("cti_advisories_total", m.text)
                    self.assertIn("cti_sessions_active", m.text)
                    self.assertTrue(m.headers.get("x-request-id"))

                    # Auth providers endpoint
                    prov = client.get("/api/auth/providers")
                    self.assertEqual(prov.status_code, 200)
                    self.assertTrue(prov.json()["local"])
                    self.assertFalse(prov.json()["oidc_enabled"])

                    # Login and inspect/reset continuous learning status
                    login = client.post(
                        "/api/auth/login",
                        headers={"X-App-Token": "tok-ops"},
                        json={"username": "admin", "password": "Ops!Vault#2026"},
                    )
                    csrf = login.cookies.get("cti_csrf")
                    ls = client.get("/api/learning/status")
                    self.assertEqual(ls.status_code, 200)
                    self.assertEqual(ls.json()["total_edits_learned"], 0)
                    lr = client.post("/api/learning/reset", headers={"X-CSRF-Token": csrf})
                    self.assertEqual(lr.status_code, 200)
                    self.assertTrue(lr.json()["ok"])
                finally:
                    app.state.desktop.auth.close()
                    app.state.desktop.sync_db.close()

    def test_oidc_pkce_authorization_url(self):
        verifier, challenge = generate_pkce_pair()
        self.assertGreaterEqual(len(verifier), 43)
        self.assertNotEqual(verifier, challenge)
        cfg = OIDCConfig(
            issuer="https://login.example.com",
            client_id="cti-app",
            client_secret="sec",
            redirect_uri="https://cti.example.com/api/auth/oidc/callback",
        )
        out = build_authorization_url(
            cfg,
            {"authorization_endpoint": "https://login.example.com/oauth2/authorize"},
        )
        self.assertIn("code_challenge_method=S256", out["authorization_url"])
        self.assertIn("state=", out["authorization_url"])
        self.assertIn("nonce=", out["authorization_url"])


if __name__ == "__main__":
    unittest.main()
