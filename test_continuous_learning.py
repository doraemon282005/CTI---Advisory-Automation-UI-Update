import tempfile
import unittest
from pathlib import Path

from app_backend.auth import AuthStore, validate_password_strength
from app_backend.secrets_store import SyncSecretsStore
from app_backend.server import create_app
from fastapi.testclient import TestClient
from src.config import BASE_DIR
from src.continuous_learner import ContinuousLearner
from src.db_backend import SyncDatabase
from src.relevance_model import RelevanceModel, extract_features


class TestStrengthenedClassificationAndContinuousLearning(unittest.TestCase):
    def test_extract_features_includes_bigrams_cvss_and_threat_signals(self):
        rec = {
            "advisory_heading": "Critical CISA KEV Remote Code Execution in Apache HTTP Server",
            "impact_summary": "Actively exploited zero-day vulnerability allowing RCE.",
            "cvss_score": "9.8 (Base)",
            "cve_details": "CVE-2026-1234",
            "matched_app_name": "Apache HTTP Server",
        }
        feats = extract_features(rec)
        self.assertIn("cvss:critical", feats)
        self.assertIn("has:cve", feats)
        self.assertIn("signal:kev", feats)
        self.assertIn("signal:exploited", feats)
        self.assertIn("signal:zero_day", feats)
        self.assertIn("signal:rce", feats)
        self.assertTrue(any(f.startswith("bigram:") for f in feats))

    def test_relevance_model_partial_fit_and_explanation(self):
        model = RelevanceModel()
        selected = [
            {"advisory_heading": f"Critical RCE in Cisco IOS XE {i}", "severity": "CRITICAL", "review_decision": "Selected"}
            for i in range(5)
        ]
        rejected = [
            {"advisory_heading": f"Weekly marketing newsletter {i}", "severity": "LOW", "review_decision": "Rejected"}
            for i in range(5)
        ]
        model.partial_fit(selected + rejected)
        self.assertTrue(model.trained)
        prob, suggestion, top = model.predict_with_explanation(
            {"advisory_heading": "Critical RCE in Cisco IOS XE", "severity": "CRITICAL"}
        )
        self.assertIsNotNone(prob)
        self.assertGreater(prob, 0.5)
        self.assertTrue(len(top) > 0)

    def test_continuous_learner_learns_and_applies_across_restarts(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "continuous_learning.json"
            learner = ContinuousLearner(state_path)

            for i in range(3):
                before = {
                    "advisory_heading": f"Cisco IOS XE Patch {i}",
                    "matched_app_name": "Cisco IOS XE",
                    "advisory_type": "Advisory",
                    "severity": "MEDIUM",
                    "recipient_teams": ["SOC"],
                }
                after = {
                    "advisory_heading": f"Cisco IOS XE Patch {i}",
                    "matched_app_name": "Cisco IOS XE",
                    "advisory_type": "Patching",
                    "severity": "CRITICAL",
                    "recipient_teams": ["Network Security", "Infra"],
                }
                self.assertTrue(learner.learn_from_edit(before, after, actor="analyst1"))

            # Add contrasting samples so MultiClassNB has >= 2 classes
            for i in range(3):
                before = {
                    "advisory_heading": f"General Threat Brief {i}",
                    "matched_app_name": "Generic",
                    "advisory_type": "Patching",
                    "severity": "CRITICAL",
                    "recipient_teams": [],
                }
                after = {
                    "advisory_heading": f"General Threat Brief {i}",
                    "matched_app_name": "Generic",
                    "advisory_type": "Informational",
                    "severity": "LOW",
                    "recipient_teams": ["TI"],
                }
                learner.learn_from_edit(before, after, actor="analyst1")

            # Reload from disk to verify persistence
            reloaded = ContinuousLearner(state_path)
            stats = reloaded.stats()
            self.assertEqual(stats["total_edits_learned"], 6)

            new_rec = {
                "advisory_heading": "Cisco IOS XE Patch 99",
                "matched_app_name": "Cisco IOS XE",
                "advisory_type": "Patching",
                "severity": "MEDIUM",
            }
            reloaded.apply_learned_predictions(new_rec)
            self.assertEqual(new_rec["severity"], "CRITICAL")
            self.assertEqual(new_rec["recipient_teams"], ["Infra", "Network Security"])
            self.assertEqual(new_rec["team_routing_source"], "continuous_learner")

    def test_continuous_learner_syncs_across_two_replicas_via_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = SyncDatabase(f"sqlite:///{(Path(tmp) / 'sync.db').as_posix()}")
            try:
                learner_a = ContinuousLearner(Path(tmp) / "unused_a.json", sync_db=db, org_id="vil")
                learner_b = ContinuousLearner(Path(tmp) / "unused_b.json", sync_db=db, org_id="vil")
                for i in range(3):
                    learner_a.learn_from_edit(
                        {"advisory_heading": f"F5 BIG-IP {i}", "matched_app_name": "F5", "advisory_type": "Advisory", "severity": "LOW", "recipient_teams": []},
                        {"advisory_heading": f"F5 BIG-IP {i}", "matched_app_name": "F5", "advisory_type": "Patching", "severity": "CRITICAL", "recipient_teams": ["NetSec"]},
                        actor="alice",
                    )
                    learner_b.learn_from_edit(
                        {"advisory_heading": f"News Digest {i}", "matched_app_name": "Other", "advisory_type": "Patching", "severity": "CRITICAL", "recipient_teams": []},
                        {"advisory_heading": f"News Digest {i}", "matched_app_name": "Other", "advisory_type": "Informational", "severity": "LOW", "recipient_teams": ["TI"]},
                        actor="bob",
                    )
                # Reload verifies both replicas merged into DB without overwriting each other
                reloaded = ContinuousLearner(Path(tmp) / "unused_c.json", sync_db=db, org_id="vil")
                self.assertEqual(reloaded.stats()["total_edits_learned"], 6)
                rec = {"advisory_heading": "F5 BIG-IP 99", "matched_app_name": "F5", "advisory_type": "Patching", "severity": "LOW"}
                reloaded.apply_learned_predictions(rec)
                self.assertEqual(rec["severity"], "CRITICAL")
                self.assertEqual(rec["recipient_teams"], ["NetSec"])
            finally:
                db.close()

    def test_cookie_auth_blocks_query_token_leak_and_sets_security_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            app_data = Path(tmp) / "appdata"
            app = create_app(
                defaults_dir=BASE_DIR,
                app_token="tok-sec-test",
                require_user_session=True,
                bootstrap_password="StrongPassword123!",
                app_data_dir=app_data,
                db_url=f"sqlite:///{(Path(tmp) / 'auth.db').as_posix()}",
            )
            client = TestClient(app)
            try:
                login = client.post(
                    "/api/auth/login",
                    headers={"X-App-Token": "tok-sec-test"},
                    json={"username": "admin", "password": "StrongPassword123!"},
                )
                self.assertEqual(login.status_code, 200)
                self.assertEqual(login.headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(login.headers.get("x-frame-options"), "DENY")
                self.assertEqual(login.headers.get("cache-control"), "no-store")
                self.assertIn("cti_session", login.cookies)
                tok = login.json()["token"]

                # Cookie auth succeeds without putting tokens in the URL
                me_cookie = client.get("/api/auth/me")
                self.assertEqual(me_cookie.status_code, 200)

                # Query-string tokens are rejected by default to prevent access-log leaks
                client.cookies.clear()
                me_qs = client.get(f"/api/auth/me?token=tok-sec-test&session={tok}")
                self.assertEqual(me_qs.status_code, 401)
            finally:
                app.state.desktop.auth.close()
                app.state.desktop.sync_db.close()

    def test_prod_mode_fails_fast_without_secrets(self):
        import os
        from unittest.mock import patch

        class FakePG:
            is_pg = True

        with patch.dict(os.environ, {"CTI_ENV": "production", "CTI_SECRETS_MASTER_KEY": "", "CTI_BOOTSTRAP_PASSWORD": ""}):
            with self.assertRaises(RuntimeError):
                SyncSecretsStore(Path("."), FakePG(), org_id="vil", master_key="")
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(RuntimeError):
                    AuthStore(Path(tmp) / "a.db")

    def test_phase2_auth_csrf_rate_limit_logout_all_and_migrations(self):
        import os
        from unittest.mock import patch

        # Password policy rejects weak/common/username passwords in strict mode
        for bad in ("short", "alllowercase123", "ChangeMe!CTI2026", "AdminSuperPass!99"):
            with self.assertRaises(ValueError):
                validate_password_strength(bad, username="admin", strict=True)
        validate_password_strength("Str0ng!Vault#2026", username="admin", strict=True)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "sync.db"
            app = create_app(
                defaults_dir=BASE_DIR,
                app_token="tok-p2",
                require_user_session=True,
                bootstrap_password="StrongPassword!123",
                app_data_dir=Path(tmp) / "appdata",
                db_url=f"sqlite:///{db_path.as_posix()}",
            )
            client = TestClient(app)
            try:
                # Schema migrations recorded
                migs = app.state.desktop.sync_db.fetchall("SELECT version FROM schema_migrations ORDER BY version")
                self.assertTrue({1, 2, 3}.issubset({int(r["version"]) for r in migs}))

                # Unknown user returns generic message (anti-enumeration)
                bad_login = client.post(
                    "/api/auth/login",
                    headers={"X-App-Token": "tok-p2"},
                    json={"username": "no_such_user", "password": "WrongPassword!1"},
                )
                self.assertEqual(bad_login.status_code, 401)
                self.assertEqual(bad_login.json()["message"], "Invalid username or password")

                # Login creates two sessions (simulating two devices)
                r1 = client.post(
                    "/api/auth/login",
                    headers={"X-App-Token": "tok-p2"},
                    json={"username": "admin", "password": "StrongPassword!123"},
                )
                self.assertEqual(r1.status_code, 200)
                self.assertIn("default-src 'self'", r1.headers.get("content-security-policy", ""))
                self.assertEqual(r1.headers.get("cross-origin-opener-policy"), "same-origin")
                self.assertIn("cti_csrf", r1.cookies)
                tok1 = r1.json()["token"]
                csrf1 = r1.cookies.get("cti_csrf")

                # CSRF guard blocks cookie-auth POST without X-CSRF-Token
                blocked_csrf = client.post("/api/auth/logout")
                self.assertEqual(blocked_csrf.status_code, 403)
                self.assertEqual(blocked_csrf.json()["code"], "csrf_failed")

                # Second device login via fresh Bearer token
                client2 = TestClient(app)
                r2 = client2.post(
                    "/api/auth/login",
                    headers={"X-App-Token": "tok-p2"},
                    json={"username": "admin", "password": "StrongPassword!123"},
                )
                tok2 = r2.json()["token"]

                # Password change via device 1 revokes device 2's session while keeping device 1 alive
                cp = client.post(
                    "/api/auth/change-password",
                    headers={"X-CSRF-Token": csrf1},
                    json={"current_password": "StrongPassword!123", "new_password": "NewStrong!Pass#456"},
                )
                self.assertEqual(cp.status_code, 200)
                self.assertEqual(client.get("/api/auth/me").status_code, 200)
                self.assertEqual(
                    client2.get("/api/auth/me", headers={"X-App-Token": "tok-p2", "Authorization": f"Bearer {tok2}"}).status_code,
                    401,
                )

                # logout-all revokes device 1 as well
                la = client.post("/api/auth/logout-all", headers={"X-CSRF-Token": csrf1})
                self.assertEqual(la.status_code, 200)
                self.assertEqual(
                    client2.get("/api/auth/me", headers={"X-App-Token": "tok-p2", "Authorization": f"Bearer {tok1}"}).status_code,
                    401,
                )
            finally:
                app.state.desktop.auth.close()
                app.state.desktop.sync_db.close()

        # Verify in-app IP rate limiter returns 429
        with patch.dict(os.environ, {"CTI_LOGIN_RATE_LIMIT": "3", "CTI_LOGIN_RATE_WINDOW": "60"}):
            with tempfile.TemporaryDirectory() as tmp:
                app = create_app(
                    defaults_dir=BASE_DIR,
                    app_token="tok-rl",
                    require_user_session=True,
                    bootstrap_password="StrongPassword!123",
                    app_data_dir=Path(tmp) / "appdata",
                    db_url=f"sqlite:///{(Path(tmp) / 'rl.db').as_posix()}",
                )
                client = TestClient(app)
                try:
                    codes = [
                        client.post(
                            "/api/auth/login",
                            headers={"X-App-Token": "tok-rl"},
                            json={"username": "nobody", "password": "BadPassword!1"},
                        ).status_code
                        for _ in range(4)
                    ]
                    self.assertEqual(codes[:3], [401, 401, 401])
                    self.assertEqual(codes[3], 429)
                finally:
                    app.state.desktop.auth.close()
                    app.state.desktop.sync_db.close()


if __name__ == "__main__":
    unittest.main()
