import json
import unittest
from pathlib import Path

from src.ai_evaluator import SecurityAIEvaluator
from src.ai_gateway import AIConfigView, IsolatedAIGatewayClient, build_isolated_worker_env, scrub_confidential_text
from src.ai_worker import handle_request
from src.config import Config
from tests_support import FakeResponse, FakeSession, cleanup, make_workspace, setup_workspace


class AIIsolationTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.cfg = setup_workspace(self.root)

    def tearDown(self):
        cleanup(self.root)

    def test_inventory_and_internal_names_never_reach_llm_prompts(self):
        self.cfg.data["gemini"].update({"api_key": "AIzaSecretKey1234567890", "requests_per_minute": 6000})
        ai_view = self.cfg.ai_only_config()
        self.assertIsInstance(ai_view, AIConfigView)
        self.assertIsNone(ai_view.get("paths", "inventory_excel"))
        self.assertIsNone(ai_view.get("inoreader", "token"))

        captured_prompts = []

        def post_fn(url, kwargs):
            captured_prompts.append(kwargs["json"]["contents"][0]["parts"][0]["text"])
            return FakeResponse(200, payload={"candidates": [{"content": {"parts": [{"text": json.dumps({
                "is_actionable_vulnerability": True, "rejection_reason": "",
                "translated_title": "Public Advisory CVE-2026-9999",
                "translated_content": "Public advisory details CVE-2026-9999.",
                "advisory_heading": "Public Advisory CVE-2026-9999",
                "advisory_type": "Patching", "severity": "HIGH", "cvss_score": 8.0,
                "affected_products": "Public Router OS", "affected_versions": "1.2",
                "impact_summary": "Denial of service.", "report_summary": "Summary.",
                "recommendation": "Patch.",
            })}]}}]})

        ev = SecurityAIEvaluator(self.cfg, session=FakeSession(post=[post_fn]))
        secret_internal_app = "INTERNAL_SECRET_BILLING_CORE_V9"
        ev.evaluate_advisory(
            {
                "title": "Public Router OS CVE-2026-9999 flaw",
                "content": "Vulnerability CVE-2026-9999 on 10.20.30.40 host app.internal.corp contact ops@example.com C:\\Secret\\inventory.xlsx",
            },
            matched_app=secret_internal_app,
        )
        ev.evaluate_batch([
            ({"title": "Public Switch CVE-2026-8888", "content": "Public Switch CVE-2026-8888 flaw patched."}, secret_internal_app),
            ({"title": "Public Firewall CVE-2026-7777", "content": "Public Firewall CVE-2026-7777 flaw patched."}, secret_internal_app),
        ])
        ev.adjudicate_duplicate_pair(
            {"advisory_heading": "Public Router OS CVE-2026-9999", "matched_app_name": secret_internal_app, "affected_products": "Public Router OS"},
            {"advisory_heading": "Public Router OS flaw", "matched_app_name": secret_internal_app, "affected_products": "Public Router OS"},
        )

        self.assertGreaterEqual(len(captured_prompts), 3)
        for p in captured_prompts:
            self.assertNotIn(secret_internal_app, p)
            self.assertNotIn("10.20.30.40", p)
            self.assertNotIn("app.internal.corp", p)
            self.assertNotIn("ops@example.com", p)
            self.assertNotIn("inventory.xlsx", p)
            self.assertNotIn("AIzaSecretKey1234567890", p)

    def test_dlp_scrubber_and_isolated_worker_env_and_subprocess(self):
        scrubbed = scrub_confidential_text(
            "Check 192.168.10.5 and core.corp and admin@company.com in C:\\App\\Team Mapping.xlsx",
            confidential_terms=["SuperSecretPlatform"],
        )
        self.assertIn("[REDACTED_INTERNAL_IP]", scrubbed)
        self.assertIn("[REDACTED_INTERNAL_HOST]", scrubbed)
        self.assertIn("[REDACTED_EMAIL]", scrubbed)
        self.assertIn("[REDACTED_PATH]", scrubbed)

        ai_cfg = AIConfigView(gemini={"api_key": "AIzaOnlyGemini"}, openai={"api_key": "", "enabled": False})
        env = build_isolated_worker_env(ai_cfg)
        self.assertEqual(env.get("GEMINI_API_KEY"), "AIzaOnlyGemini")
        self.assertNotIn("INOREADER_TOKEN", env)
        self.assertNotIn("NVD_API_KEY", env)
        self.assertNotIn("TENABLE_ACCESS_KEY", env)

        # Verify worker handles evaluation in isolated mode (rules fallback without external network)
        res = handle_request({
            "op": "evaluate_batch",
            "config": {"gemini": {"api_key": ""}, "openai": {"enabled": False}, "allow_openai": False},
            "payload": {"items": [{"title": "Critical CVE-2026-1234", "content": "Remote code execution vulnerability CVE-2026-1234 fixed."}]},
        })
        self.assertEqual(len(res["results"]), 1)
        self.assertEqual(res["results"][0]["evaluated_by"], "rules")

        # Real subprocess jail execution (runs in empty temp dir with stripped env)
        client = IsolatedAIGatewayClient(AIConfigView(gemini={"api_key": ""}))
        out = client.evaluate_advisory(
            {"title": "Critical CVE-2026-1234", "content": "Vulnerability CVE-2026-1234 affects 10.1.2.3."},
            matched_app="SHOULD_NOT_APPEAR",
        )
        self.assertEqual(out["evaluated_by"], "rules")
        self.assertNotIn("10.1.2.3", out["translated_content"])
        self.assertEqual(client.stats["isolated_dispatches"], 1)

        # Pipeline calls _rule_based_fallback on clustered siblings; must work locally without error
        fb = client._rule_based_fallback(
            {"title": "Critical CVE-2026-1234", "content": "Remote code execution CVE-2026-1234."},
            matched_app="SHOULD_NOT_APPEAR",
        )
        self.assertEqual(fb["evaluated_by"], "rules")

    def test_ai_worker_module_never_imports_inventory_or_db(self):
        worker_src = (Path(__file__).resolve().parent / "src" / "ai_worker.py").read_text(encoding="utf-8")
        for forbidden in ("inventory_manager", "team_router", "cache_db", "excel_exporter", "org_manager", "inoreader_client"):
            self.assertNotIn(forbidden, worker_src)


if __name__ == "__main__":
    unittest.main()
