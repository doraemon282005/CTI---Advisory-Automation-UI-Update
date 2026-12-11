import gzip
import json
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import openpyxl

from src.advisory_deduplicator import split_advisory_cluster
from src.ai_evaluator import SecurityAIEvaluator
from src.cache_db import AdvisoryCacheDB
from src.detailed_report_generator import DetailedAdvisoryReportGenerator
from src.intel_fetcher import AdvisoryIntelFetcher
from src.pipeline import AdvisoryPipeline
from src.template_builder import build_detailed_report_template, build_team_mapping
from tests_support import FakeInoreader, FakeResponse, FakeSession, article, base_record, cleanup, make_workspace, setup_workspace, ts


def _gemini_json_resp(obj):
    return FakeResponse(200, payload={"candidates": [{"content": {"parts": [{"text": json.dumps(obj)}]}}]})


class Phase4SpeedTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.cfg = setup_workspace(self.root)
        build_team_mapping(self.root / "Team Mapping.xlsx")

    def tearDown(self):
        cleanup(self.root)

    def test_triage_cache_and_batch_and_model_split(self):
        self.cfg.data["gemini"].update({
            "api_key": "AIzaTestKey1234567890",
            "model": "gemini-3.5-flash-lite",
            "triage_model": "gemini-fast-triage",
            "report_model": "gemini-strong-report",
            "triage_batch_size": 4,
            "requests_per_minute": 6000,
        })
        seen_urls = []

        def post_fn(url, kwargs):
            seen_urls.append(url)
            prompt = kwargs["json"]["contents"][0]["parts"][0]["text"]
            if "ITEMS:" in prompt:
                items = json.loads(prompt.split("ITEMS:\n", 1)[1])
                return _gemini_json_resp({
                    "results": [
                        {
                            "id": it["id"],
                            "is_actionable_vulnerability": True,
                            "rejection_reason": "",
                            "translated_title": it["title"],
                            "translated_content": it["content"],
                            "advisory_heading": it["title"],
                            "advisory_type": "Patching",
                            "severity": "HIGH",
                            "cvss_score": 8.1,
                            "affected_products": it.get("app") or "Vendor Product",
                            "affected_versions": "1.0",
                            "impact_summary": "Vulnerability patched.",
                            "report_summary": "Detailed summary.",
                            "recommendation": "Upgrade.",
                        }
                        for it in items
                    ]
                })
            return _gemini_json_resp({"ttps": []})

        db = AdvisoryCacheDB(str(self.root / "cache.db"))
        try:
            ev = SecurityAIEvaluator(self.cfg, session=FakeSession(post=[post_fn]), cache_db=db)
            batch_items = [
                ({"title": "Cisco IOS XR CVE-2026-1001 flaw", "content": "Cisco IOS XR vulnerability CVE-2026-1001 patched.", "link": "https://a.example/1"}, "Cisco IOS XR"),
                ({"title": "F5 BIG-IP CVE-2026-1002 flaw", "content": "F5 BIG-IP vulnerability CVE-2026-1002 patched.", "link": "https://a.example/2"}, "F5 BIG-IP"),
                ({"title": "Firefox extensions steal data", "content": "Browser extension warning only.", "link": "https://a.example/3"}, "Cisco IOS XR"),
            ]
            out1 = ev.evaluate_batch(batch_items)
            self.assertEqual(len(out1), 3)
            self.assertEqual(out1[0]["evaluated_by"], "llm")
            self.assertEqual(out1[1]["evaluated_by"], "llm")
            self.assertEqual(out1[2]["evaluated_by"], "pre-filter")
            # 2 actionable items batched into 1 triage call using triage_model
            self.assertEqual(ev.stats["gemini_calls"], 1)
            self.assertIn("gemini-fast-triage", seen_urls[0])

            # Second run with identical canonical URL & content hits SQLite triage_cache -> 0 LLM calls
            out2 = ev.evaluate_batch(batch_items[:2])
            self.assertEqual(ev.stats["gemini_calls"], 1)
            self.assertEqual(ev.stats["triage_cache_hits"], 2)
            self.assertEqual(out2[0]["advisory_heading"], out1[0]["advisory_heading"])

            # Detailed report generation uses report_model
            ev.generate_detailed_advisory_report({"advisory_heading": "x", "source_content": "CVE-2026-1001"})
            self.assertIn("gemini-strong-report", seen_urls[-1])
        finally:
            db.close()

    def test_pre_triage_dedup_reduces_llm_calls_and_preserves_lossless_split(self):
        self.cfg.data["gemini"].update({"api_key": "AIzaTestKey1234567890", "requests_per_minute": 6000, "triage_batch_size": 5})

        def post_fn(url, kwargs):
            prompt = kwargs["json"]["contents"][0]["parts"][0]["text"]
            if "ITEMS:" in prompt:
                items = json.loads(prompt.split("ITEMS:\n", 1)[1])
                return _gemini_json_resp({
                    "results": [{
                        "id": it["id"], "is_actionable_vulnerability": True, "rejection_reason": "",
                        "translated_title": it["title"], "translated_content": it["content"],
                        "advisory_heading": it["title"], "advisory_type": "Patching",
                        "severity": "CRITICAL", "cvss_score": 9.8, "affected_products": "Cisco IOS XR",
                        "affected_versions": "7.11.2", "impact_summary": "Remote code execution.",
                        "report_summary": "Remote code execution in Cisco IOS XR.", "recommendation": "Upgrade.",
                    } for it in items]
                })
            return _gemini_json_resp({
                "is_actionable_vulnerability": True, "rejection_reason": "",
                "translated_title": "Cisco IOS XR flaw", "translated_content": "Cisco IOS XR CVE-2026-20001 RCE.",
                "advisory_heading": "Cisco IOS XR flaw CVE-2026-20001", "advisory_type": "Patching",
                "severity": "CRITICAL", "cvss_score": 9.8, "affected_products": "Cisco IOS XR",
                "affected_versions": "7.11.2", "impact_summary": "Remote code execution.",
                "report_summary": "RCE.", "recommendation": "Upgrade.",
            })

        now = datetime(2026, 11, 25, 5, 0)
        y = ts(2026, 11, 24, 10)
        # 6 duplicate articles across 2 CVEs (3 sources each) -> should collapse to 2 clusters = 1 batched triage call
        dups = [
            article("c1_a", "Cisco IOS XR flaw CVE-2026-20001", "Cisco IOS XR vulnerability CVE-2026-20001 RCE fixed in 7.11.2.", y, link="https://s1.example/1", source="Src1"),
            article("c1_b", "Cisco IOS XR RCE CVE-2026-20001 patched", "Cisco IOS XR vulnerability CVE-2026-20001 RCE patched in 7.11.2.", y + 10, link="https://s2.example/1", source="Src2"),
            article("c1_c", "Critical Cisco IOS XR CVE-2026-20001", "Cisco IOS XR vulnerability CVE-2026-20001 remote code execution.", y + 20, link="https://s3.example/1", source="Src3"),
            article("c2_a", "F5 BIG-IP flaw CVE-2026-30001", "F5 BIG-IP vulnerability CVE-2026-30001 auth bypass fixed in 17.1.", y + 30, link="https://s1.example/2", source="Src1"),
            article("c2_b", "F5 BIG-IP bypass CVE-2026-30001", "F5 BIG-IP vulnerability CVE-2026-30001 auth bypass fixed in 17.1.", y + 40, link="https://s2.example/2", source="Src2"),
            article("c2_c", "F5 BIG-IP update CVE-2026-30001", "F5 BIG-IP vulnerability CVE-2026-30001 auth bypass fixed in 17.1.", y + 50, link="https://s3.example/2", source="Src3"),
        ]
        ev = SecurityAIEvaluator(self.cfg, session=FakeSession(post=[post_fn]))
        pipe = AdvisoryPipeline(self.cfg, inoreader=FakeInoreader(dups), evaluator=ev, now=now, offline=True, close_excel=False)
        try:
            res = pipe.run_daily()
            self.assertEqual(res["records"], 2)
            # Without pre-triage clustering + batching this would have been 6+ LLM calls; now 1 batched call
            self.assertEqual(res["llm"]["gemini_calls"], 1)
            day_rows = pipe.load_day_records("2026-11-25")["records"]
            self.assertEqual(len(day_rows), 2)
            for row in day_rows:
                self.assertEqual(len(row["source_references"]), 3)
                split_parts = split_advisory_cluster(row)
                self.assertEqual(len(split_parts), 3)
        finally:
            pipe.cache_db.close()

    def test_bulk_epss_and_nvd_analyzed_ttl_and_incremental_sync(self):
        csv_body = "#model_version:v2023.03.01,score_date:2026-12-01\ncve,epss,percentile\nCVE-2026-1111,0.9123,0.991\n"
        gz_bytes = gzip.compress(csv_body.encode("utf-8"))

        class _BytesResp(FakeResponse):
            def __init__(self, content_bytes):
                super().__init__(200, text="")
                self.content = content_bytes

        nvd_mod_payload = {
            "totalResults": 1,
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2026-5555",
                    "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": "Updated NVD desc"}],
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.1, "vectorString": "CVSS:3.1/AV:N", "baseSeverity": "CRITICAL"}}]},
                }
            }],
        }

        def getter(url, _kwargs):
            if "epss_scores-current.csv.gz" in url:
                return _BytesResp(gz_bytes)
            if "nvd.nist.gov" in url:
                return FakeResponse(200, payload=nvd_mod_payload)
            raise AssertionError("Unexpected URL: " + url)

        fetcher = AdvisoryIntelFetcher(cache_dir=self.root / "intel", session=FakeSession(get=[getter]))
        bulk = fetcher.load_bulk_epss()
        self.assertIn("CVE-2026-1111", bulk)
        epss = fetcher.fetch_epss(["CVE-2026-1111"])
        self.assertAlmostEqual(epss["CVE-2026-1111"]["epss"], 0.9123)

        # Incremental NVD modified-since sync populates cache with 30-day TTL for Analyzed CVEs
        updated = fetcher.refresh_nvd_modified_since("2026-12-01T00:00:00.000", "2026-12-02T00:00:00.000")
        self.assertEqual(updated, 1)
        # Age cache entry by 20 days -> still fresh because vulnStatus == Analyzed (30d TTL)
        fetcher._nvd_cache["CVE-2026-5555"]["fetched_at"] = time.time() - (20 * 86400)
        fresh, data = fetcher._nvd_entry_fresh(fetcher._nvd_cache["CVE-2026-5555"])
        self.assertTrue(fresh)
        self.assertEqual(data["cvss_score"], 9.1)

    def test_cached_word_template_and_parallel_doc_export(self):
        tpl = build_detailed_report_template(self.root / "tpl.docx")
        gen = DetailedAdvisoryReportGenerator(tpl)
        rec1 = base_record("r1", advisory_heading="First Advisory CVE-2026-1111", advisory_intel={})
        rec2 = base_record("r2", advisory_heading="Second Advisory CVE-2026-2222", advisory_intel={})
        with patch.object(Path, "read_bytes", wraps=tpl.read_bytes) as spy_read:
            p1 = gen.generate(rec1, self.root / "word")
            p2 = gen.generate(rec2, self.root / "word")
            self.assertTrue(p1.exists() and p2.exists())
            # Template file is read from disk only once across both generate() calls
            self.assertEqual(spy_read.call_count, 1)


if __name__ == "__main__":
    unittest.main()
