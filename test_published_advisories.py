import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import openpyxl

from src.intel_fetcher import AdvisoryIntelFetcher
from src.pipeline import AdvisoryPipeline
from src.template_builder import build_team_mapping
from tests_support import FakeInoreader, FakeResponse, FakeSession, article, cleanup, make_workspace, setup_workspace, ts


class PublishedAdvisoriesAndFixesTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.cfg = setup_workspace(self.root)
        build_team_mapping(self.root / "Team Mapping.xlsx")

    def tearDown(self):
        cleanup(self.root)

    def test_require_approval_gates_publication_without_clobbering_summary(self):
        self.cfg.data.setdefault("review", {})["require_approval_for_publication"] = True
        now = datetime(2026, 11, 25, 5, 0)
        y = ts(2026, 11, 24, 10)
        pipe = AdvisoryPipeline(
            self.cfg,
            inoreader=FakeInoreader([
                article("v1", "F5 BIG-IP flaw CVE-2026-1111 patched", "F5 BIG-IP CVE-2026-1111 fixed in 17.1.2.", y),
                article("t1", "Vodafone routers hit by Cisco IOS XR flaw CVE-2026-20001", "Cisco IOS XR CVE-2026-20001 RCE.", y + 60),
            ]),
            now=now,
            offline=True,
            close_excel=False,
        )
        try:
            pipe.run_daily()
            day_rows = pipe.load_day_records("2026-11-25")["records"]
            self.assertEqual(len(day_rows), 2)
            # Approve only the first advisory; leave the second Selected but unapproved
            approved_id = day_rows[0]["advisory_id"]
            unapproved_id = day_rows[1]["advisory_id"]
            pipe.approve_advisory("2026-11-25", approved_id, username="approver_alice")

            res = pipe.process_reviewed(target_date="2026-11-25", published_by="publisher_bob")
            self.assertEqual(res["published"], 1)

            # Summary sheet must keep Review Decision = Selected for both (not clobbered to Pending)
            reloaded = {r["advisory_id"]: r for r in pipe.load_day_records("2026-11-25")["records"]}
            self.assertEqual(reloaded[approved_id]["review_decision"], "Selected")
            self.assertEqual(reloaded[unapproved_id]["review_decision"], "Selected")
            self.assertTrue(reloaded[approved_id]["report_sheet"].startswith("Report - "))
            self.assertEqual(reloaded[unapproved_id]["report_sheet"], "")
            self.assertEqual(reloaded[approved_id]["approved_by"], "approver_alice")
            self.assertEqual(reloaded[approved_id]["published_by"], "publisher_bob")
            self.assertEqual(reloaded[unapproved_id]["published_by"], "")

            # Daily Published Advisories sheet has only the approved & published advisory
            daily_pub_path = Path(res["published_daily"]["2026-11-25"])
            self.assertTrue(daily_pub_path.exists())
            wb_daily = openpyxl.load_workbook(daily_pub_path)
            self.assertEqual(wb_daily.sheetnames, ["Published Advisories"])
            daily_pub_rows = pipe.exporter.read_published_sheet(daily_pub_path)
            self.assertEqual(len(daily_pub_rows), 1)
            self.assertEqual(daily_pub_rows[0]["advisory_id"], approved_id)
            self.assertEqual(daily_pub_rows[0]["approved_by"], "approver_alice")
            self.assertEqual(daily_pub_rows[0]["published_by"], "publisher_bob")
            self.assertTrue(daily_pub_rows[0]["published_at"])
            self.assertTrue(daily_pub_rows[0]["approved_at"])
            wb_daily.close()

            # Master Published Advisories has the same cumulative record
            master_pub_path = Path(res["master_published"])
            self.assertTrue(master_pub_path.exists())
            master_pub_rows = pipe.exporter.read_published_sheet(master_pub_path)
            self.assertEqual(len(master_pub_rows), 1)
            self.assertEqual(master_pub_rows[0]["advisory_id"], approved_id)

            # Saving an edit/approval afterwards preserves generated Report tabs
            pipe.save_review_updates("2026-11-25", [{"advisory_id": unapproved_id, "severity": "HIGH"}])
            reloaded_after = {r["advisory_id"]: r for r in pipe.load_day_records("2026-11-25")["records"]}
            self.assertTrue(reloaded_after[approved_id]["report_sheet"].startswith("Report - "))
        finally:
            pipe.cache_db.close()

    def test_published_master_accumulates_across_days_without_duplicates(self):
        day1 = datetime(2026, 11, 25, 5, 0)
        y1 = ts(2026, 11, 24, 10)
        pipe1 = AdvisoryPipeline(
            self.cfg,
            inoreader=FakeInoreader([
                article("v1", "F5 BIG-IP flaw CVE-2026-1111 patched", "F5 BIG-IP CVE-2026-1111 fixed in 17.1.2.", y1),
            ]),
            now=day1,
            offline=True,
            close_excel=False,
        )
        try:
            pipe1.run_daily()
            res1 = pipe1.process_reviewed(target_date="2026-11-25", published_by="analyst1")
            self.assertEqual(res1["published"], 1)
        finally:
            pipe1.cache_db.close()

        day2 = datetime(2026, 11, 26, 5, 0)
        y2 = ts(2026, 11, 25, 10)
        pipe2 = AdvisoryPipeline(
            self.cfg,
            inoreader=FakeInoreader([
                article("m1", "Apache Kafka DoS flaw CVE-2026-2222 fixed", "Apache Kafka 3.6.1 fixes CVE-2026-2222.", y2),
            ]),
            now=day2,
            offline=True,
            close_excel=False,
        )
        try:
            pipe2.run_daily()
            res2 = pipe2.process_reviewed(target_date="2026-11-26", published_by="analyst2")
            master_pub_path = Path(res2["master_published"])
            rows = pipe2.exporter.read_published_sheet(master_pub_path)
            self.assertEqual(len(rows), 2)
            by_date = {r["recorded_date"]: r for r in rows}
            self.assertEqual(by_date["2026-11-25"]["published_by"], "analyst1")
            self.assertEqual(by_date["2026-11-26"]["published_by"], "analyst2")

            # Re-running process_reviewed on day2 does not duplicate Master rows
            pipe2.process_reviewed(target_date="2026-11-26", published_by="analyst2")
            self.assertEqual(len(pipe2.exporter.read_published_sheet(master_pub_path)), 2)

            reports_info = pipe2.list_reports_for_date("2026-11-26")
            self.assertTrue(any(d["category"] == "published" for d in reports_info["daily_workbooks"]))
            self.assertTrue(any(m["category"] == "published" for m in reports_info["masters"]))
        finally:
            pipe2.cache_db.close()

    def test_nvd_cache_ttl_enforced(self):
        calls = {"n": 0}
        nvd_payload = {
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2026-7777",
                    "descriptions": [{"lang": "en", "value": "Test flaw"}],
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N", "baseSeverity": "HIGH"}}]},
                }
            }]
        }

        def getter(url, _kwargs):
            calls["n"] += 1
            return FakeResponse(200, payload=nvd_payload)

        fetcher = AdvisoryIntelFetcher(cache_dir=self.root / "intel", session=FakeSession(get=[getter]))
        fetcher._nvd_cache["CVE-2026-8888"] = {"data": {}, "fetched_at": time.time() - (2 * 86400)}  # expired miss (>24h)
        res_fresh = fetcher.fetch_nvd_cve("CVE-2026-8888")
        self.assertIsNotNone(res_fresh)
        self.assertEqual(calls["n"], 1)

        # Within 7-day hit TTL -> uses cache (no new HTTP call)
        res_cached = fetcher.fetch_nvd_cve("CVE-2026-8888")
        self.assertEqual(res_cached["cvss_score"], 7.5)
        self.assertEqual(calls["n"], 1)


if __name__ == "__main__":
    unittest.main()
