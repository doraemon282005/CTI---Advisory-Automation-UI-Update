import unittest
from datetime import datetime

import openpyxl

from src.excel_exporter import ExcelExporter
from src.pipeline import AdvisoryPipeline, _primary_advisory_content
from src.template_builder import build_advisory_formats
from tests_support import FakeInoreader, article, base_record, cleanup, make_workspace, setup_workspace, ts

NOW = datetime(2026, 11, 25, 5, 0)
Y = ts(2026, 11, 24, 10)


def feed():
    return [
        article("t1", "Vodafone routers hit by Cisco IOS XR flaw CVE-2026-20001",
                "Cisco IOS XR vulnerability CVE-2026-20001 allows remote code execution; Vodafone confirmed patching. CVSS 9.8.", Y),
        article("v1", "F5 BIG-IP authentication bypass CVE-2026-1111 patched",
                "F5 released a security update fixing CVE-2026-1111 in BIG-IP TMUI. Upgrade to 17.1.2.", Y + 60),
        article("m1", "Apache Kafka denial of service flaw CVE-2026-2222 fixed",
                "Apache Kafka 3.6.1 fixes CVE-2026-2222, a denial of service flaw. Related posts: Vodafone earnings and Cisco news.", Y + 120),
        article("i1", "Week in review: PostgreSQL security research and trends",
                "This week in security: researchers discussed PostgreSQL vulnerability trends and patch adoption statistics.", Y + 180),
        article("x1", "Cooking recipes for the weekend", "Nothing to do with security.", Y + 200),
        article("old", "Cisco IOS XR exploit", "CVE-2026-20001 exploit", ts(2026, 11, 22)),
    ]


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.cfg = setup_workspace(self.root)
        self.pipe = AdvisoryPipeline(self.cfg, inoreader=FakeInoreader(feed()), now=NOW, offline=True, close_excel=False)

    def tearDown(self):
        self.pipe.cache_db.close()
        cleanup(self.root)

    def test_related_story_footer_stripped(self):
        self.assertEqual(_primary_advisory_content("Main text. Related Posts: other"), "Main text.")
        self.assertEqual(_primary_advisory_content("Body. Follow me on Mastodon"), "Body.")

    def test_exclusive_routing_priority(self):
        routes = {a["article_id"]: (self.pipe.route_advisory(a) or {}).get("route") for a in feed()}
        self.assertEqual(routes["t1"], "telecom")       # telecom wins over vendor (Cisco)
        self.assertEqual(routes["v1"], "vendor")
        self.assertEqual(routes["m1"], "miscellaneous")  # footer mentions of Vodafone/Cisco ignored
        self.assertIsNone(routes["x1"])                  # inventory match is mandatory

    def test_daily_run_writes_four_workbooks_with_isolated_informational(self):
        summary = self.pipe.run_daily()
        self.assertEqual(summary["in_window"], 5)
        day = self.root / "reports" / "daily" / "2026-11-25"
        files = sorted(p.name for p in day.glob("*.xlsx"))
        self.assertEqual(files, ["Daily_Informational_Advisories_2026-11-25.xlsx", "Daily_Miscellaneous_Advisories_2026-11-25.xlsx",
                                 "Daily_Telecom_Advisories_2026-11-25.xlsx", "Daily_Vendor_Advisories_2026-11-25.xlsx"])
        ex = self.pipe.exporter
        info = ex.read_sheet(day / "Daily_Informational_Advisories_2026-11-25.xlsx")
        self.assertEqual([r["article_id"] for r in info], ["i1"])
        for name in files[1:]:
            wb = openpyxl.load_workbook(day / name)
            self.assertEqual(wb.sheetnames[0], "Summary")
            self.assertNotIn("Informational", wb.sheetnames)
            self.assertEqual(wb["Summary"].freeze_panes, "A2")
            types = [r["advisory_type"] for r in ex.read_sheet(day / name)]
            self.assertNotIn("Information", types)
        self.assertEqual([r["article_id"] for r in ex.read_sheet(day / files[2])], ["t1"])

        vendor_path = self.pipe.category_path("vendor", NOW)
        stale = base_record("stale", advisory_heading="Stale row from previous same-day output", route="vendor")
        ex.export_daily([stale], vendor_path, preserve_existing=True, enrich=False)
        self.assertIn("stale", [r["article_id"] for r in ex.read_sheet(vendor_path)])

        # A same-day rerun clears the seen state and replaces prior daily rows.
        again = self.pipe.run_daily()
        self.assertTrue(again["same_day_reset"])
        self.assertEqual(again["unseen"], 5)
        self.assertEqual([r["article_id"] for r in ex.read_sheet(vendor_path)], ["v1"])
        self.assertNotIn("stale", [r["article_id"] for r in ex.read_all(vendor_path)])

    def test_empty_day_still_creates_all_workbooks(self):
        self.pipe.inoreader = FakeInoreader([])
        self.pipe.run_daily()
        day = self.root / "reports" / "daily" / "2026-11-25"
        self.assertEqual(len(list(day.glob("*.xlsx"))), 4)
        wb = openpyxl.load_workbook(day / "Daily_Informational_Advisories_2026-11-25.xlsx")
        self.assertEqual([c.value for c in wb["Summary"][1]][:3], ["Source Name", "Advisory Type", "Advisory Heading"])


class WorkbookIsolationTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.ex = ExcelExporter(formats_path=build_advisory_formats(self.root / "f.xlsx"), nvd_cache_path=self.root / "n.json", offline=True)

    def tearDown(self):
        cleanup(self.root)

    def test_rule_a_migrates_information_rows_out_of_summary(self):
        path = self.root / "Daily_Vendor_Advisories_2026-11-25.xlsx"
        # simulate a legacy workbook with an Information row inside Summary
        legacy = base_record("legacy", advisory_type="Information", advisory_heading="Legacy info row")
        self.ex.export_daily([legacy], path, informational_only=True, enrich=False)  # writes it into Summary
        self.assertEqual(len(self.ex.read_sheet(path, "Summary")), 1)
        self.ex.export_daily([base_record("p1", advisory_heading="Patch row")], path, enrich=False)
        wb = openpyxl.load_workbook(path)
        self.assertEqual(wb.sheetnames, ["Summary", "Informational"])
        self.assertEqual([r["article_id"] for r in self.ex.read_sheet(path, "Summary")], ["p1"])
        self.assertEqual([r["article_id"] for r in self.ex.read_sheet(path, "Informational")], ["legacy"])
        self.assertEqual(wb["Informational"].freeze_panes, "A2")
        # when nothing informational remains the sheet is removed
        self.ex.export_daily([base_record("p1")], path, preserve_existing=False, enrich=False)
        self.assertNotIn("Informational", openpyxl.load_workbook(path).sheetnames)

    def test_rule_c_master_split_and_rule_d_ordering(self):
        master = self.root / "Master.xlsx"
        recs = [base_record("m1"), base_record("m2", advisory_type="Information", advisory_heading="Info"),
                base_record("m3", review_decision="Previously Reported")]
        self.ex.append_to_master(recs, master, "2026-11-24")
        wb = openpyxl.load_workbook(master)
        self.assertEqual(wb.sheetnames, ["Summary", "Informational"])
        for name in ("Summary", "Informational"):
            ws = wb[name]
            self.assertEqual(ws["A1"].value, "Recorded Date")
            self.assertEqual(ws.freeze_panes, "B2")
            self.assertEqual(ws.column_dimensions["A"].width, 18)
        self.assertEqual([r["article_id"] for r in self.ex.read_sheet(master)], ["m1"])
        self.assertEqual([r["article_id"] for r in self.ex.read_sheet(master, "Informational")], ["m2"])
        # replace_recorded_date: re-running the same date replaces rather than duplicates
        self.ex.append_to_master([base_record("m1"), base_record("m2", advisory_type="Information")], master, "2026-11-24")
        self.assertEqual(len(self.ex.read_all(master)), 2)
        self.ex.append_to_master([base_record("m9", advisory_id="ADV-9")], master, "2026-11-25")
        self.assertEqual(sorted(r["recorded_date"] for r in self.ex.read_all(master)), ["2026-11-24", "2026-11-24", "2026-11-25"])

    def test_summary_columns_order_validation_and_formats(self):
        path = self.ex.export_daily([base_record("c1", iocs=["http://evil.example.com/x"], cve_metrics={
            "CVE-2026-20001": {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L", "av_type": "Network", "source": "NVD"}})],
            self.root / "c.xlsx", enrich=True)
        ws = openpyxl.load_workbook(path)["Summary"]
        headers = [c.value for c in ws[1]]
        self.assertEqual(headers[:19], ["Source Name", "Advisory Type", "Advisory Heading", "Review Decision", "Link of Advisory",
                                        "View Report", "View Detailed Report", "Other Sources", "Duplicate Check", "Severity", "CVSS",
                                        "Published Date & Time", "Security Impact / Summary", "Matched Application / Component",
                                        "CVE Details", "CVE Risk Score", "Attack Vector", "AV Type", "IOCs"])
        row = {h: c for h, c in zip(headers, ws[2])}
        self.assertEqual(row["Matched Application / Component"].value, "Cisco IOS XR")
        self.assertEqual(row["IOCs"].value, "hxxp://evil[.]example[.]com/x")
        self.assertEqual(row["AV Type"].value, "Network")
        self.assertEqual(row["Link of Advisory"].hyperlink.target, "https://example.com/c1")
        self.assertEqual(ws.column_dimensions["M"].width, 65)
        formulas = sorted(dv.formula1 for dv in ws.data_validations.dataValidation)
        self.assertEqual(formulas, ['"Same Event,Keep Separate"', '"\u2610 Pending,\u2611 Selected,\u2612 Rejected"'])
        self.assertTrue(ws.column_dimensions["T"].hidden)  # Model Suggestion


if __name__ == "__main__":
    unittest.main()
