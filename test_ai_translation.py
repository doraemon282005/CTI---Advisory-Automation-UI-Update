import json
import unittest

import requests

from src import ai_evaluator
from src.ai_evaluator import SecurityAIEvaluator
from src.config import Config
from src.inoreader_client import InoreaderClient
from tests_support import FakeResponse, FakeSession


def gemini_payload(obj):
    return {"candidates": [{"content": {"parts": [{"text": json.dumps(obj)}]}}]}


def evaluator(session, key="k", rpm=6000, openai=False, allow_openai=False):
    cfg = Config("__none__.json")
    cfg.data["gemini"].update(api_key=key, requests_per_minute=rpm)
    cfg.data["openai"].update(api_key="ok" if openai else "", enabled=openai)
    ev = SecurityAIEvaluator(cfg, session=session, allow_openai=allow_openai)
    ev.retry_delay = 0
    return ev


GERMAN = {"title": "Kritische Sicherheitslücke CVE-2026-5555 in Cisco IOS XR",
          "content": "Eine Schwachstelle (CVE-2026-5555) in Cisco IOS XR 7.9 erlaubt Remote Code Execution. Update auf 7.11.2."}


class TranslationTests(unittest.TestCase):
    def test_tls_verification_enabled_by_default(self):
        cfg = Config("__none__.json")
        self.assertTrue(cfg.get("inoreader", "verify_ssl"))
        self.assertTrue(cfg.get("gemini", "verify_ssl"))
        cfg.data["inoreader"].pop("verify_ssl")
        cfg.data["gemini"].pop("verify_ssl")
        self.assertTrue(SecurityAIEvaluator(cfg, session=FakeSession()).verify_ssl)
        self.assertTrue(InoreaderClient(cfg).verify_ssl)

    def test_llm_translation_used_and_cves_preserved(self):
        session = FakeSession(post=[FakeResponse(200, gemini_payload({
            "is_actionable_vulnerability": True, "rejection_reason": "",
            "translated_title": "Critical vulnerability CVE-2026-5555 in Cisco IOS XR",
            "translated_content": "A vulnerability (CVE-2026-5555) in Cisco IOS XR 7.9 allows remote code execution. Update to 7.11.2.",
            "advisory_heading": "Cisco IOS XR remote code execution", "advisory_type": "Patching",
            "severity": "critical", "cvss_score": None, "affected_products": "Cisco IOS XR",
            "affected_versions": "7.9", "impact_summary": "Remote code execution in IOS XR.",
            "report_summary": "Cisco IOS XR 7.9 is affected by remote code execution.", "recommendation": "Update to 7.11.2."}))])
        out = evaluator(session).evaluate_advisory(GERMAN, "Cisco IOS XR")
        self.assertEqual(out["evaluated_by"], "llm")
        self.assertTrue(out["translated_title"].startswith("Critical vulnerability"))
        self.assertIn("CVE-2026-5555", out["translated_content"])
        self.assertIn("CVE-2026-5555", out["advisory_heading"])  # injected when LLM drops it
        self.assertEqual(out["severity"], "CRITICAL")
        self.assertEqual(out["cvss_score"], "9.8 (Base)")
        body = session.post_calls[0]["json"]
        self.assertEqual(body["generationConfig"], {"temperature": 0.1, "responseMimeType": "application/json"})
        self.assertNotIn("key=", session.post_calls[0]["url"])  # key travels in a header, not the URL

    def test_empty_translation_falls_back_to_source(self):
        session = FakeSession(post=[FakeResponse(200, gemini_payload({"translated_title": "", "translated_content": "",
                                                                      "severity": "HIGH", "advisory_heading": "X"}))])
        out = evaluator(session).evaluate_advisory(GERMAN, "Cisco IOS XR")
        self.assertTrue(out["translated_title"])
        self.assertTrue(out["translated_content"])

    def test_hallucinated_impacts_are_removed(self):
        session = FakeSession(post=[FakeResponse(200, gemini_payload({
            "translated_title": "Kafka flaw CVE-2026-7777", "translated_content": "A denial of service flaw CVE-2026-7777 in Kafka.",
            "impact_summary": "Attackers gain remote code execution. The flaw causes denial of service.", "severity": "MEDIUM"}))])
        out = evaluator(session).evaluate_advisory({"title": "Kafka flaw CVE-2026-7777", "content": "A denial of service flaw in Kafka."}, "Kafka")
        self.assertNotIn("remote code execution", out["impact_summary"].lower())
        self.assertIn("denial of service", out["impact_summary"].lower())

    def test_non_english_without_llm_is_marked(self):
        out = SecurityAIEvaluator(None).evaluate_advisory(
            {"title": "Уязвимость CVE-2026-1 в Cisco IOS XR", "content": "Обнаружена критическая уязвимость в маршрутизаторах, позволяющая выполнить код. патч"}, "Cisco IOS XR")
        self.assertIn("Original language retained", out["translated_content"])


class RateLimitTests(unittest.TestCase):
    def test_429_retries_then_succeeds(self):
        ok = FakeResponse(200, gemini_payload({"translated_title": "t", "translated_content": "c CVE-2026-5555", "severity": "LOW"}))
        session = FakeSession(post=[FakeResponse(429), FakeResponse(429), ok])
        ev = evaluator(session)
        out = ev.evaluate_advisory(GERMAN, "Cisco IOS XR")
        self.assertEqual(out["evaluated_by"], "llm")
        self.assertFalse(ev.gemini_disabled)
        self.assertEqual(len(session.post_calls), 3)

    def test_three_consecutive_429_disables_gemini(self):
        session = FakeSession(post=[FakeResponse(429)] * 3)
        ev = evaluator(session)
        out = ev.evaluate_advisory(GERMAN, "Cisco IOS XR")
        self.assertEqual(out["evaluated_by"], "rules")
        self.assertTrue(ev.gemini_disabled)
        ev.evaluate_advisory(GERMAN, "Cisco IOS XR")
        self.assertEqual(len(session.post_calls), 3)  # no further calls once disabled

    def test_404_and_request_exception_disable(self):
        for failure in (FakeResponse(404), requests.ConnectionError("down")):
            ev = evaluator(FakeSession(post=[failure]))
            ev.evaluate_advisory(GERMAN, "x")
            self.assertTrue(ev.gemini_disabled)

    def test_constants(self):
        self.assertEqual((ai_evaluator.GEMINI_429_RETRY_DELAY_SECONDS, ai_evaluator.GEMINI_429_MAX_RETRIES,
                          ai_evaluator.GEMINI_MAX_CONSECUTIVE_429), (8, 2, 3))
        self.assertAlmostEqual(evaluator(FakeSession(), rpm=12).min_interval, 5.0)

    def test_openai_only_when_explicitly_allowed(self):
        session = FakeSession(post=[FakeResponse(404)])
        ev = evaluator(session, openai=True, allow_openai=False)
        self.assertFalse(ev.openai_enabled)
        ev.evaluate_advisory(GERMAN, "x")
        self.assertEqual(len(session.post_calls), 1)
        oa = {"choices": [{"message": {"content": json.dumps({"translated_title": "T", "translated_content": "C CVE-2026-5555", "severity": "HIGH"})}}]}
        session = FakeSession(post=[FakeResponse(404), FakeResponse(200, oa)])
        ev = evaluator(session, openai=True, allow_openai=True)
        out = ev.evaluate_advisory(GERMAN, "x")
        self.assertEqual(out["evaluated_by"], "llm")
        self.assertEqual(session.post_calls[1]["json"]["response_format"], {"type": "json_object"})


class AdjudicationAndReportTests(unittest.TestCase):
    def test_adjudicate_pair_schema(self):
        session = FakeSession(post=[FakeResponse(200, gemini_payload({"same_event": True, "confidence": 1.4, "reason": "same CVE", "conflicts": "versions"}))])
        verdict = evaluator(session).adjudicate_duplicate_pair({"advisory_heading": "a"}, {"advisory_heading": "b"})
        self.assertEqual(verdict, {"same_event": True, "confidence": 1.0, "reason": "same CVE", "conflicts": ["versions"]})
        self.assertIn("lifecycle", session.post_calls[0]["json"]["contents"][0]["parts"][0]["text"])
        self.assertIsNone(SecurityAIEvaluator(None).adjudicate_duplicate_pair({}, {}))

    def test_summarize_merged_keeps_only_grounded_cves(self):
        session = FakeSession(post=[FakeResponse(200, gemini_payload({
            "impact_summary": "DoS in Kafka.", "report_summary": "Kafka denial of service.", "severity": "HIGH",
            "cve_details": ["CVE-2026-7777", "CVE-2099-1111"], "conflicts": ["versions differ"]}))])
        out = evaluator(session).summarize_merged_advisory({"advisory_heading": "Kafka CVE-2026-7777",
                                                           "source_references": [{"source_name": "A", "content": "Kafka denial of service CVE-2026-7777"}]})
        self.assertEqual(out["cve_details"], ["CVE-2026-7777"])
        self.assertEqual(out["severity"], "HIGH")
        self.assertEqual(out["conflicts"], ["versions differ"])

    def test_detailed_report_validation(self):
        payload = {"summary_points": ["p%d" % i for i in range(20)], "why_it_matters": "because", "scope_note": "N/A",
                   "immediate_actions": "Patch now\nRestrict access", "yara_content": ["rule a {}", "rule b {}"], "unknown": 1}
        session = FakeSession(post=[FakeResponse(200, gemini_payload(payload))])
        record = {"advisory_heading": "x", "advisory_intel": {"full_evidence_text": "E" * 9000}}
        out = evaluator(session).generate_detailed_advisory_report(record)
        self.assertEqual(len(out["summary_points"]), 12)
        self.assertEqual(out["immediate_actions"], ["Patch now", "Restrict access"])
        self.assertNotIn("scope_note", out)
        self.assertNotIn("unknown", out)
        self.assertIn("rule b", out["yara_content"])
        prompt = session.post_calls[0]["json"]["contents"][0]["parts"][0]["text"]
        self.assertIn("E" * 6000, prompt)
        self.assertNotIn("E" * 6001, prompt)
        self.assertEqual(session.post_calls[0]["timeout"], 60)


if __name__ == "__main__":
    unittest.main()
