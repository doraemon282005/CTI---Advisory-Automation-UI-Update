import re
import unittest

from docx import Document
from docx.oxml.ns import qn

from src.detailed_report_generator import PREPARED_BY, DetailedAdvisoryReportGenerator
from src.template_builder import build_detailed_report_template
from tests_support import base_record, cleanup, make_workspace


class FakeAI:
    def __init__(self, payload):
        self.payload = payload
        self.calls = 0

    def generate_detailed_advisory_report(self, record):
        self.calls += 1
        return self.payload


class FakeIntel:
    def __init__(self):
        self.calls = 0

    def enrich_record_with_intel(self, record):
        self.calls += 1
        record["advisory_intel"] = {"vulnerability_class": "Path Traversal & Arbitrary File Access", "iocs": [], "kev": {}}


def all_text(doc):
    parts = [p.text for p in doc.paragraphs]
    for t in doc.tables:
        for row in t.rows:
            parts.extend(c.text for c in row.cells)
    return "\n".join(parts)


class DetailedReportTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.template = build_detailed_report_template(self.root / "tpl.docx")

    def tearDown(self):
        cleanup(self.root)

    def test_requires_template(self):
        with self.assertRaises(FileNotFoundError):
            DetailedAdvisoryReportGenerator(self.root / "missing.docx")

    def test_full_report_structure(self):
        intel = FakeIntel()
        gen = DetailedAdvisoryReportGenerator(self.template, intel_fetcher=intel)
        rec = base_record("a1", advisory_id="ADV-0123456789ABCDEF1234", iocs=["a" * 64, "45.77.12.9"],
                          link="https://vendor/advisory\nhttps://news/item",
                          source_content=("Cisco disclosed CVE-2026-20001 in IOS XR allowing remote code execution. "
                                          "Versions before 7.11.2 are affected. Published indicators: %s and 45.77.12.9."
                                          % ("a" * 64)),
                          content=("Cisco disclosed CVE-2026-20001 in IOS XR allowing remote code execution. "
                                   "Versions before 7.11.2 are affected. Published indicators: %s and 45.77.12.9."
                                   % ("a" * 64)))
        path = gen.generate(rec, self.root / "out" / "Detailed Advisory Reports")
        self.assertEqual(intel.calls, 1)
        self.assertRegex(path.name, r"^Cisco_IOS_XR_flaw_CVE_2026_20001_[A-Za-z_]+_89ABCDEF1234\.docx$")
        self.assertLessEqual(len(path.stem), 60 + 13)
        doc = Document(str(path))
        self.assertEqual(doc.paragraphs[0].style.name, "Title")
        self.assertTrue(doc.paragraphs[0].text.startswith("Threat Intel Advisory: Cisco IOS XR"))
        text = all_text(doc)
        for heading in ("1. Summary", "2. Why this matters to us", "3. Indicators of Compromise",
                        "4. Tactics, Techniques and Procedures", "5. Threat Hunt Direction", "6. Detection Content",
                        "7. Compensating Control Check Required", "8. Recommended Actions", "9. References"):
            self.assertIn(heading, [p.text for p in doc.paragraphs if p.style.name == "Heading 1"])
        self.assertIn(PREPARED_BY, text)
        self.assertIn("45[.]77[.]12[.]9", text)
        self.assertEqual(len(doc.tables), 7)
        self.assertIn("No relevant info found.", text)
        self.assertEqual(len(doc.tables[4].rows), 2)
        code = [p.text for p in doc.paragraphs if p.text.startswith('import "hash"')]
        self.assertTrue(code and "hash.sha256" in code[0])
        labels = [row.cells[0].text for row in doc.tables[0].rows]
        self.assertEqual(labels, ["Date", "Classification", "Severity", "Confidence", "Sources", "Prepared by"])
        self.assertEqual(doc.tables[0].rows[1].cells[1].text, "TLP:AMBER")
        self.assertEqual(doc.tables[0].rows[4].cells[1].text, "Source a1")
        links = doc.element.body.findall(".//" + qn("w:hyperlink"))
        self.assertEqual(len(links), 3)  # 2 source links + NVD
        color = links[0].find(".//" + qn("w:color")).get(qn("w:val"))
        self.assertEqual(color, "0563C1")
        self.assertIn("THREAT ADVISORY | TLP:AMBER", doc.sections[0].header.paragraphs[0].text)
        footer_xml = doc.sections[0].footer._element.xml
        self.assertIn('w:instr="PAGE"', footer_xml)
        self.assertIn("Page", doc.sections[0].footer.paragraphs[0].text)

    def test_ai_narrative_is_ignored_without_source_evidence(self):
        ai = FakeAI({"summary_points": ["AI point one", "AI point two"], "threat_actors": "Salt Typhoon", "severity": "LOW"})
        gen = DetailedAdvisoryReportGenerator(self.template, ai_evaluator=ai)
        path = gen.generate(base_record("a2", advisory_intel={"vulnerability_class": "Remote Code Execution (RCE)"}), self.root)
        text = all_text(Document(str(path)))
        self.assertNotIn("AI point one", text)
        self.assertNotIn("Threat actors: Salt Typhoon", text)
        self.assertIn("Threat actors: Not stated in source reporting.", text)
        self.assertIn("CRITICAL", text)  # pipeline severity stays authoritative
        self.assertEqual(ai.calls, 1)

    def test_generic_playbooks_are_not_inserted(self):
        gen = DetailedAdvisoryReportGenerator(self.template)
        sig = base_record("s", title="SS7 location tracking abuse", advisory_heading="SS7 location tracking abuse at operators",
                          impact_summary="Attackers abused SS7 to track subscribers.", cve_details="", advisory_intel={})
        text = all_text(Document(str(gen.generate(sig, self.root))))
        self.assertIn("No relevant info found.", text)
        self.assertNotIn("T1430", text)
        self.assertNotIn("Signaling firewall", text)
        trav = base_record("t", advisory_heading="Path traversal in portal", impact_summary="A path traversal flaw.", advisory_intel={})
        text = all_text(Document(str(gen.generate(trav, self.root))))
        self.assertIn("No relevant info found.", text)
        self.assertNotIn("T1190", text)
        self.assertNotIn("'../'", text)
        self.assertNotIn("No file hashes were published", text)

    def test_ttp_rows_require_exact_source_evidence_and_explicit_mapping(self):
        evidence = (
            "The activity maps to the MITRE ATT&CK technique T1190 Exploit Public-Facing Application "
            "under Initial Access. Attackers exploited the public-facing application."
        )
        ai = FakeAI({"ttps": [
            {"tactic": "Initial Access", "technique": "T1190 Exploit Public-Facing Application",
             "observation": "Attackers exploited the public-facing application.", "evidence": evidence},
            {"tactic": "Execution", "technique": "T1059 Command and Scripting Interpreter",
             "observation": "Attackers executed commands.", "evidence": "This fabricated quote is not in the source."},
            {"tactic": "Execution", "technique": "T1059 Command and Scripting Interpreter",
             "observation": "Attackers executed commands.", "evidence": evidence},
        ]})
        record = base_record("supported-ttp", source_content=evidence, content=evidence,
                             advisory_intel={"full_evidence_text": evidence})
        path = DetailedAdvisoryReportGenerator(self.template, ai_evaluator=ai).generate(record, self.root)
        doc = Document(str(path))
        ttp_text = "\n".join(cell.text for row in doc.tables[3].rows for cell in row.cells)
        self.assertIn("T1190 Exploit Public-Facing Application", ttp_text)
        self.assertIn("Attackers exploited the public-facing application.", ttp_text)
        self.assertNotIn("T1059", ttp_text)

    def test_body_paragraphs_do_not_inherit_template_run_bold(self):
        gen = DetailedAdvisoryReportGenerator(self.template)
        rec = base_record("bold", advisory_intel={})
        text = all_text(Document(str(gen.generate(rec, self.root))))
        doc = Document(str(gen.generate(rec, self.root)))
        generated_list_items = [p for p in doc.paragraphs if p.style.name == "List Paragraph" and p.text != "{summary}"]
        self.assertTrue(generated_list_items)
        self.assertTrue(all(not run.bold for p in generated_list_items for run in p.runs))

    def test_unsupported_products_versions_and_recommendations_are_omitted(self):
        gen = DetailedAdvisoryReportGenerator(self.template)
        rec = base_record(
            "ungrounded",
            title="Service advisory",
            advisory_heading="Service advisory",
            source_content="A service issue was reported.",
            content="A service issue was reported.",
            affected_products="Unmentioned Product",
            affected_versions="9.9",
            recommendation="Upgrade Unmentioned Product to 9.9.",
            impact_summary="Unmentioned Product version 9.9 has a critical flaw.",
        )
        doc = Document(str(gen.generate(rec, self.root)))
        text = all_text(doc)
        self.assertNotIn("Unmentioned Product", text)
        self.assertNotIn("9.9", text)
        self.assertIn("No relevant info found.", text)

    def test_template_table_headers_and_column_mapping(self):
        gen = DetailedAdvisoryReportGenerator(self.template)
        doc = Document(str(gen.generate(base_record("tables", advisory_intel={}), self.root)))
        self.assertEqual([cell.text for cell in doc.tables[2].rows[0].cells], ["Type", "Value", "Note"])
        self.assertEqual([cell.text for cell in doc.tables[3].rows[0].cells], ["Tactic", "Technique", "Detail"])
        self.assertEqual(
            [cell.text for cell in doc.tables[4].rows[0].cells],
            ["Technology", "Tool", "Signature Status", "Remarks", "Applicability"],
        )
        self.assertEqual([cell.text for cell in doc.tables[5].rows[0].cells], ["#", "Control", "What to verify", "Status"])
        self.assertEqual([cell.text for cell in doc.tables[6].rows[0].cells], ["#", "Control", "Instruction for SecOps"])
        self.assertEqual(doc.tables[4].rows[1].cells[1].text, "No relevant info found.")
        self.assertEqual(doc.tables[5].rows[1].cells[1].text, "No relevant info found.")
        self.assertEqual(doc.tables[6].rows[1].cells[2].text, "No relevant info found.")


if __name__ == "__main__":
    unittest.main()
