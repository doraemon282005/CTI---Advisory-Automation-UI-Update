"""Tests for structured Threat Details (Impact + Attack Scenarios), Versions, Numeric Recommendations, and Conditional CVE Details."""
from __future__ import annotations

import unittest
from pathlib import Path

from docx import Document

from src.ai_evaluator import SecurityAIEvaluator
from src.ai_gateway import AIConfigView
from src.detailed_report_generator import DetailedAdvisoryReportGenerator
from src.excel_exporter import ExcelExporter
from src.intel_fetcher import AdvisoryIntelFetcher
from src.pdf_exporter import PDFExporter
from src.team_router import TeamRouter
from src.template_builder import build_advisory_formats, build_detailed_report_template
from tests_support import FakeResponse, FakeSession, base_record, cleanup, make_workspace


def _docx_text(path: Path) -> str:
    doc = Document(str(path))
    parts = [p.text for p in doc.paragraphs]
    for tbl in doc.tables:
        for row in tbl.rows:
            parts.extend(c.text for c in row.cells)
    return "\n".join(parts)


class AdvisoryReportSectionsTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.docx_tpl = build_detailed_report_template(self.root / "tpl.docx")
        self.xlsx_tpl = build_advisory_formats(self.root / "formats.xlsx")

    def tearDown(self):
        cleanup(self.root)

    def test_separated_threat_details_versions_numeric_recos_and_cve_present(self):
        evidence = (
            "Cisco IOS XR versions before 7.11.2 contain CVE-2026-20001 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H). "
            "An unauthenticated remote attacker can send crafted packets to achieve remote code execution. "
            "1. Upgrade Cisco IOS XR to 7.11.2 or later. "
            "2. Restrict management interface exposure via ACLs. "
            "3. Monitor firewall and syslog events for exploitation attempts."
        )
        rec = base_record(
            "cve-yes",
            advisory_heading="Cisco IOS XR RCE (CVE-2026-20001)",
            affected_products="Cisco IOS XR",
            affected_versions="Versions before 7.11.2",
            cve_details="CVE-2026-20001",
            impact_summary="Remote attackers can achieve remote code execution.",
            attack_scenarios="An unauthenticated remote attacker can send crafted packets over the network.",
            recommendation="Upgrade Cisco IOS XR to 7.11.2 or later.\nRestrict management interface exposure via ACLs.\nMonitor firewall and syslog events for exploitation attempts.",
            source_content=evidence,
            content=evidence,
            advisory_intel={
                "full_evidence_text": evidence,
                "nvd": {
                    "CVE-2026-20001": {
                        "cve_id": "CVE-2026-20001",
                        "cvss_score": 9.8,
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "severity": "CRITICAL",
                        "description": "Improper input validation in Cisco IOS XR allows RCE.",
                        "affected_versions": "cisco ios xr (< 7.11.2)",
                    }
                },
                "epss": {"CVE-2026-20001": {"epss": 0.45, "percentile": 0.96}},
                "kev": {},
            },
        )

        word_path = DetailedAdvisoryReportGenerator(self.docx_tpl).generate(rec, self.root / "word")
        wtext = _docx_text(word_path)
        self.assertIn("Threat Details — Impact", wtext)
        self.assertIn("Threat Details — Attack Scenarios", wtext)
        self.assertIn("Affected Applications & Versions", wtext)
        self.assertIn("Cisco IOS XR — Affected Versions: Versions before 7.11.2", wtext)
        self.assertIn("CVE Details", wtext)
        self.assertIn("CVE-2026-20001", wtext)
        self.assertIn("1. Upgrade Cisco IOS XR to 7.11.2 or later.", wtext)
        self.assertIn("2. Restrict management interface exposure via ACLs.", wtext)
        self.assertIn("3. Monitor firewall and syslog events for exploitation attempts.", wtext)

        pdf_path = PDFExporter().generate(rec, self.root / "pdf")
        self.assertTrue(pdf_path.exists() and pdf_path.stat().st_size > 1000)

        ex = ExcelExporter(formats_path=self.xlsx_tpl, offline=True)
        facts = ex._report_facts(rec)
        self.assertTrue(any(d.startswith("Impact:") for d in facts["details"]))
        self.assertTrue(any(d.startswith("Attack Scenarios:") for d in facts["details"]))
        self.assertTrue(any("Affected Versions: Versions before 7.11.2" in p for p in facts["products"]))

    def test_cve_section_omitted_when_no_cve_found_and_no_fake_cve(self):
        evidence = (
            "Threat actors abused SS7 signaling links to track subscriber locations. "
            "Operators should enable SS7 firewall filtering and audit roaming partner rules."
        )
        rec = base_record(
            "no-cve",
            advisory_heading="SS7 signaling location tracking abuse",
            affected_products="SS7 Signaling Gateway",
            affected_versions="",
            cve_details="",
            impact_summary="Threat actors abused SS7 signaling links to track subscriber locations.",
            attack_scenarios="Attackers sent spoofed MAP location queries over roaming interconnects.",
            recommendation="Enable SS7 firewall filtering.\nAudit roaming partner rules.",
            source_content=evidence,
            content=evidence,
            advisory_intel={"full_evidence_text": evidence, "nvd": {}, "epss": {}, "kev": {}},
        )
        word_path = DetailedAdvisoryReportGenerator(self.docx_tpl).generate(rec, self.root / "word2")
        wtext = _docx_text(word_path)
        self.assertIn("Threat Details — Impact", wtext)
        self.assertIn("Threat Details — Attack Scenarios", wtext)
        self.assertNotIn("CVE Details", wtext)
        self.assertNotIn("CVE-", wtext)

        # Email drafting also omits CVE Details when no CVE was found
        router = TeamRouter(self.root / "missing_tm.xlsx")
        router.route_record(rec)
        email_body = next(iter((rec.get("email_content") or {}).values()))["body"]
        self.assertNotIn("CVE Details:", email_body)
        self.assertNotIn("None published", email_body)
        self.assertIn("Attack Scenarios:", email_body)

    def test_rule_based_fallback_produces_attack_scenarios_and_numbered_recommendations(self):
        ev = SecurityAIEvaluator(AIConfigView())
        res = ev._rule_based_fallback(
            {
                "title": "Apache HTTP Server path traversal",
                "content": (
                    "Apache HTTP Server 2.4.49 and 2.4.50 allow an unauthenticated remote attacker to map URLs "
                    "to files outside the document root via a crafted request."
                ),
            },
            matched_app="Apache HTTP Server",
        )
        self.assertTrue(res["attack_scenarios"])
        self.assertIn("1. ", res["recommendation"])
        self.assertIn("2. ", res["recommendation"])
        self.assertEqual(res["cve_details"], "")  # never invents a fake CVE

    def test_nvd_cautious_search_finds_verified_cve_and_cpe_versions(self):
        nvd_search_resp = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2026-55555",
                        "descriptions": [
                            {"lang": "en", "value": "A command injection flaw in ExampleGateway allows remote code execution."}
                        ],
                        "metrics": {
                            "cvssMetricV31": [{
                                "type": "Primary",
                                "cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
                            }]
                        },
                        "configurations": [{
                            "nodes": [{
                                "cpeMatch": [{
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:example:examplegateway:*:*:*:*:*:*:*:*",
                                    "versionEndExcluding": "4.2.0",
                                }]
                            }]
                        }],
                    }
                }
            ]
        }
        sess = FakeSession(get=[
            FakeResponse(status_code=200, text="<html><body><article>ExampleGateway command injection bug</article></body></html>"),
            FakeResponse(status_code=200, payload=nvd_search_resp),
            FakeResponse(status_code=200, payload=nvd_search_resp),
            FakeResponse(status_code=200, payload={"vulnerabilities": []}),  # KEV
            FakeResponse(status_code=200, payload={"data": []}),  # EPSS
        ])
        fetcher = AdvisoryIntelFetcher(cache_dir=self.root / "intel", session=sess)
        rec = {
            "title": "ExampleGateway command injection vulnerability",
            "advisory_heading": "ExampleGateway command injection vulnerability",
            "matched_app": "ExampleGateway",
            "advisory_type": "Patching",
            "link": "https://vendor.example.com/advisory/1",
            "content": "ExampleGateway has a command injection vulnerability.",
        }
        fetcher.enrich_record_with_intel(rec)
        self.assertEqual(rec["cve_details"], "CVE-2026-55555")
        self.assertIn("< 4.2.0", rec["affected_versions"])


if __name__ == "__main__":
    unittest.main()
