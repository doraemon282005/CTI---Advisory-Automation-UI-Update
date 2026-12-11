import unittest

import openpyxl

from src.excel_exporter import ExcelExporter
from src.team_router import FALLBACK_TEAM, TeamRouter
from src.template_builder import build_advisory_formats, build_team_mapping
from tests_support import base_record, cleanup, make_workspace


class TeamRoutingAndExcelTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.mapping_path = build_team_mapping(
            self.root / "Team Mapping.xlsx",
            rows=[
                ["VA Team", "Vulnerability scans", "Patching, Actionable", "CVE>=2, Patching:Critical", "openssl", "Scan all hosts."],
                ["IAM Team", "Identity", "Actionable, Patching", "Credential", "okta, active directory", "Rotate exposed credentials."],
                ["SOC Team", "Threat Hunt", "Actionable", "IOC, Exploited, IP, Domain, URL, YARA", "kev", "Sweep SIEM and block IOCs."],
                [FALLBACK_TEAM, "Default fallback", "Actionable, Patching, Information", "", "", "Default CDC ask."],
            ],
        )
        self.router = TeamRouter(self.mapping_path)

    def tearDown(self):
        cleanup(self.root)

    def test_triggers_count_type_qualified_and_keywords(self):
        rec = base_record(
            "t1",
            advisory_type="Patching",
            severity="CRITICAL",
            cve_details="CVE-2026-1001, CVE-2026-1002",
            impact_summary="Critical vulnerability affecting Active Directory and OpenSSL.",
        )
        self.router.route_record(rec, content_hash="h1")
        self.assertIn("VA Team", rec["recipient_teams"])
        self.assertIn("IAM Team", rec["recipient_teams"])
        self.assertNotIn("SOC Team", rec["recipient_teams"])  # Actionable only
        email = rec["email_content"]["VA Team"]
        self.assertIn("Regards,\nVi Threat Intel", email["body"])
        self.assertIn("Scan all hosts.", email["body"])

    def test_fallback_cdc_when_no_specific_team_matches(self):
        rec = base_record(
            "t2",
            advisory_type="Information",
            severity="LOW",
            cve_details="",
            impact_summary="General industry commentary with no specific trigger.",
        )
        self.router.route_record(rec, content_hash="h2")
        self.assertEqual(rec["recipient_teams"], [FALLBACK_TEAM])

    def test_reviewer_edits_preserved_unless_content_hash_changes(self):
        rec = base_record("t3", advisory_type="Patching", severity="CRITICAL")
        rec["recipient_teams"] = ["Custom Reviewer Team"]
        rec["email_content"] = {"Custom Reviewer Team": {"subject": "Custom", "body": "Custom body"}}
        rec["team_routing_edited"] = True
        rec["team_routing_content_hash"] = "hash-v1"

        self.router.route_record(rec, content_hash="hash-v1")
        self.assertEqual(rec["recipient_teams"], ["Custom Reviewer Team"])

        self.router.route_record(rec, content_hash="hash-v2")
        self.assertNotEqual(rec["recipient_teams"], ["Custom Reviewer Team"])

    def test_excel_tab_override_shrink_distribution_and_formula_guard(self):
        formats = build_advisory_formats(self.root / "Advisory Formats.xlsx")
        ex = ExcelExporter(
            formats_path=formats,
            nvd_cache_path=self.root / "n.json",
            offline=True,
            report_tab_templates={"Patching": "Patching1"},
        )
        rec = base_record(
            "f1",
            advisory_heading="=CMD|'/C calc'!A0",
            cve_details="CVE-2026-20001",
            iocs=["45.77.12.9"],
            cve_metrics={"CVE-2026-20001": {"score": 9.8, "av_type": "Network"}},
        )
        self.router.route_record(rec, content_hash="h3")
        path = ex.export_daily([rec], self.root / "daily.xlsx", generate_documents=True, enrich=False)
        wb = openpyxl.load_workbook(path)
        summary_ws = wb["Summary"]
        self.assertEqual(summary_ws["C2"].value, "'=CMD|'/C calc'!A0")

        report_name = next(s for s in wb.sheetnames if s.startswith("Report - "))
        tab = wb[report_name]
        # Shrunk from 3 template rows (10..12) to 1 CVE row (10), moving Recommendation to row 11
        self.assertEqual(tab["A11"].value, "Recommendation")
        self.assertEqual(tab["A12"].value, "References")
        merged = {str(r) for r in tab.merged_cells.ranges}
        self.assertIn("A9:A10", merged)
        self.assertIn("F9:F10", merged)
        all_col_a = [tab.cell(row=r, column=1).value for r in range(1, tab.max_row + 1)]
        self.assertIn("IOCs (Defanged)", all_col_a)
        self.assertIn("Distribution", all_col_a)
        self.assertIn("Recipient Teams", all_col_a)


if __name__ == "__main__":
    unittest.main()
