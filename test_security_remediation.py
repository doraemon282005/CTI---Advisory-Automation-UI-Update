"""Targeted security regression tests for CTI Advisory Studio remediation."""
from __future__ import annotations

import hashlib
import http.server
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from app_backend.secrets_store import SecretsStore
from desktop.launcher import _wait_for_health
from src.cache_db import AdvisoryCacheDB
from src.text_utils import _py_simhash


class SecurityRemediationTests(unittest.TestCase):
    def test_wait_for_health_valid_and_invalid_ports(self):
        with self.assertRaises(ValueError):
            _wait_for_health(0, timeout_seconds=0.1)
        with self.assertRaises(ValueError):
            _wait_for_health(70000, timeout_seconds=0.1)

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/health":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format, *args):
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            self.assertTrue(_wait_for_health(port, timeout_seconds=2.0))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cache_db_delete_seen_treats_sql_injection_as_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = AdvisoryCacheDB(Path(tmp) / "cache.db")
            try:
                db.mark_seen("safe-1", "Safe", "test", "app1", "HIGH")
                db.mark_seen("x' OR '1'='1", "Quoted", "test", "app1", "LOW")
                deleted = db.delete_seen(["x' OR '1'='1", "a'; DROP TABLE processed_advisories; --"])
                self.assertEqual(deleted, 1)
                stats = db.get_stats()
                self.assertEqual(stats["total_tracked"], 1)
            finally:
                db.close()

    def test_secrets_store_sha256_and_legacy_sha1_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            s1 = SecretsStore(ws)
            s2 = SecretsStore(ws)
            self.assertEqual(s1.service_name, s2.service_name)
            ws_key = str(ws.resolve()).casefold().encode("utf-8")
            expected_sha256 = hashlib.sha256(ws_key).hexdigest()[:12]
            self.assertTrue(s1.service_name.endswith(expected_sha256))

            legacy_sha1 = hashlib.sha1(ws_key, usedforsecurity=False).hexdigest()[:12]
            legacy_service = f"CTIAdvisoryStudio:{legacy_sha1}"

            def fake_get(service, key):
                if service == legacy_service and key == "GEMINI_API_KEY":
                    return "legacy-secret-value"
                return None

            with patch("app_backend.secrets_store.keyring.get_password", side_effect=fake_get):
                self.assertEqual(s1.get_secret("GEMINI_API_KEY"), "legacy-secret-value")

    def test_simhash_deterministic(self):
        h1 = _py_simhash("critical vulnerability in cisco ios xe software")
        h2 = _py_simhash("critical vulnerability in cisco ios xe software")
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, 0)

    def test_dockerfiles_have_non_root_user_and_healthcheck(self):
        root = Path(__file__).resolve().parent
        for name in ("Dockerfile.api", "Dockerfile.worker", "Dockerfile.ai-gateway"):
            text = (root / name).read_text(encoding="utf-8")
            self.assertIn("USER ", text, f"{name} missing USER")
            self.assertIn("HEALTHCHECK ", text, f"{name} missing HEALTHCHECK")


if __name__ == "__main__":
    unittest.main()
