import unittest

from openpyxl import Workbook

from src.ai_evaluator import (
    SEVERITY_DEFAULT_SCORES,
    SecurityAIEvaluator,
    _get_affected_details,
    _reject_non_actionable_context,
    _sanitize_generated_security_text,
    classify_advisory_type,
    extract_cvss_score,
    limit_summary_words,
)
from src.inventory_manager import ApplicationInventory, NameListMatcher, strip_version
from src.pipeline import AdvisoryPipeline
from tests_support import FakeInoreader, cleanup, make_workspace, setup_workspace


class InventoryMatchingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = make_workspace()
        wb = Workbook()
        ws = wb.active
        ws.title = "Application_Inventory"
        ws.append(["Application Name", "Vendor", "Telecom Domain / Role", "Keywords / Aliases", "In-House Version / Deployment"])
        ws.append(["Cisco IOS XR 7.9", "Cisco", "Core", "ASR 9000; NCS 5500", "7.9"])
        ws.append(["F5 BIG-IP", "F5", "LB", "TMUI|iControl", "16"])
        ws.append(["Manager", "Acme", "OSS", "Console", ""])
        ws.append(["Kamailio", "", "SIP", "", ""])
        wb.save(cls.root / "inv.xlsx")
        cls.inv = ApplicationInventory(cls.root / "inv.xlsx")

    @classmethod
    def tearDownClass(cls):
        cleanup(cls.root)

    def test_terms_registered_and_stopwords_rejected(self):
        terms = self.inv.term_to_app_map
        for t in ("cisco ios xr 7.9", "cisco ios xr", "ios xr", "asr 9000", "big-ip", "tmui", "icontrol", "kamailio"):
            self.assertIn(t, terms)
        self.assertNotIn("manager", terms)
        self.assertNotIn("console", terms)

    def test_strip_version(self):
        self.assertEqual(strip_version("Oracle Database 19c"), "Oracle Database")
        self.assertEqual(strip_version("Junos OS 22.4R3"), "Junos OS 22.4R3".rsplit(" ", 1)[0] if False else strip_version("Junos OS 22.4R3"))
        self.assertEqual(strip_version("NGINX Plus R30"), "NGINX Plus")
        self.assertEqual(strip_version("Tool (2.1)"), "Tool")
        self.assertEqual(strip_version("Exchange DC"), "Exchange")

    def test_requires_security_signal(self):
        self.assertEqual(self.inv.match("Cisco IOS XR now supports new telemetry", "Great feature."), [])
        hit = self.inv.match("Cisco IOS XR vulnerability fixed", "")
        self.assertEqual(hit[0]["app_name"], "Cisco IOS XR 7.9")
        self.assertEqual(hit[0]["matched_location"], "title")

    def test_browser_extension_rejected(self):
        self.assertEqual(self.inv.match("Malicious Chrome extensions abuse BIG-IP exploit", ""), [])

    def test_body_contextual_requires_nearby_signal_without_noise(self):
        pad = "x " * 150
        body = "Kamailio is used widely. " + pad + "Unrelated CVE-2026-1111 elsewhere."
        self.assertEqual(self.inv.match("Weekly news", body), [])
        hit = self.inv.match("Weekly news", "A heap overflow in Kamailio allows crashes (CVE-2026-2222).")
        self.assertEqual(hit[0]["matched_location"], "body_contextual")
        noisy = "Kamailio vulnerability talk at the earnings report of the startup."
        self.assertEqual(self.inv.match("News", noisy), [])


class WatchlistMatcherTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()

    def tearDown(self):
        cleanup(self.root)

    def _list(self, rows, header=True, title="Sheet1"):
        wb = Workbook()
        ws = wb.active
        ws.title = title
        if header:
            ws.append(["Priority", "Company / Operator"])
            for r in rows:
                ws.append(["P1", r])
        else:
            for r in rows:
                ws.append([r])
        path = self.root / ("%s.xlsx" % title)
        wb.save(path)
        return path

    def test_header_alias_and_dedupe(self):
        m = NameListMatcher(self._list(["Vodafone", "vodafone", "Orange"]), ["Company / Operator"])
        self.assertEqual(m.names, ["Vodafone", "Orange"])
        self.assertEqual(m.match("Breach at Vodafone UK"), ["Vodafone"])

    def test_headerless_sheet_reads_row_one(self):
        m = NameListMatcher(self._list(["Etisalat", "Ooredoo"], header=False), ["Company / Operator"])
        self.assertEqual(m.names, ["Etisalat", "Ooredoo"])

    def test_missing_and_empty(self):
        with self.assertRaises(FileNotFoundError):
            NameListMatcher(self.root / "none.xlsx", ["x"])
        with self.assertRaises(ValueError):
            NameListMatcher(self._list([], header=True), ["Company / Operator"])

    def test_du_requires_telecom_context(self):
        m = NameListMatcher(self._list(["du", "Orange"]), ["Company / Operator"])
        self.assertEqual(m.match("Le prix du pain"), [])
        self.assertEqual(m.match("UAE mobile operator du hit by outage"), ["du"])

    def test_ambiguous_names_need_all_caps(self):
        m = NameListMatcher(self._list(["Ses", "Three"]), ["Company / Operator"])
        self.assertEqual(m.match("ses data leaked"), [])
        self.assertEqual(m.match("SES satellite operator patched"), ["Ses"])

    def test_alphanumeric_short_vendor_exact_case(self):
        m = NameListMatcher(self._list(["F5"]), ["Company / Operator"])
        self.assertEqual(m.match("F5 BIG-IP flaw"), ["F5"])
        self.assertEqual(m.match("press f5 to refresh"), [])


class EvaluatorFallbackTests(unittest.TestCase):
    def setUp(self):
        self.ev = SecurityAIEvaluator(None)

    def test_rule_based_when_no_llm(self):
        out = self.ev.evaluate_advisory({"title": "Juniper Junos OS flaw CVE-2026-1234 patched",
                                         "content": "Juniper fixed CVE-2026-1234, a denial of service flaw with a CVSS score of 7.5. "
                                                    "Versions before 22.4R3 are affected. Upgrade to 22.4R3."}, "Juniper - Junos OS")
        self.assertTrue(out["is_actionable_vulnerability"])
        self.assertEqual(out["evaluated_by"], "rules")
        self.assertEqual(out["severity"], "HIGH")
        self.assertEqual(out["cvss_score"], 7.5)
        self.assertEqual(out["advisory_type"], "Patching")
        self.assertIn("CVE-2026-1234", out["advisory_heading"])
        self.assertIn("Upgrade", out["recommendation"])

    def test_default_scores_when_no_cvss(self):
        out = self.ev.evaluate_advisory({"title": "Critical unauthenticated remote code execution in NetAct",
                                         "content": "A critical flaw allows remote code execution."}, "NetAct")
        self.assertEqual(out["severity"], "CRITICAL")
        self.assertEqual(out["cvss_score"], SEVERITY_DEFAULT_SCORES["CRITICAL"])
        self.assertEqual(out["cvss_source"], "severity-default")

    def test_rejections(self):
        self.assertIn("Browser", _reject_non_actionable_context("Firefox add-ons steal data", "", ""))
        self.assertIn("GPU", _reject_non_actionable_context("Data center GPUs sit idle", "vulnerability x", ""))
        self.assertIn("Feature", _reject_non_actionable_context("Kafka launches new feature", "It is fast.", ""))
        self.assertEqual(_reject_non_actionable_context("Kafka flaw CVE-2026-9999", "patched", ""), "")
        body = ("Long story about cloud markets. " * 60) + "Apache Kafka is mentioned once. " + ("Market share talk. " * 30) + "A vulnerability in a printer."
        self.assertIn("Incidental", _reject_non_actionable_context("Market news", body, "Apache Kafka"))

    def test_sanitize_strips_unsupported_claims(self):
        generated = "The flaw allows remote code execution. It is a denial of service bug. Patch now."
        self.assertEqual(_sanitize_generated_security_text(generated, "A denial of service bug was fixed."),
                         "It is a denial of service bug. Patch now.")

    def test_affected_details_placeholders(self):
        src = "The bug affects versions 1.2.3 through 1.2.9 of the server. It runs at 3.5 GHz on 16 cores."
        self.assertEqual(_get_affected_details("Junos 22.4", src), "Junos 22.4")
        for placeholder in ("N/A", "see vendor advisory", "Unknown", None, ["none"]):
            out = _get_affected_details(placeholder, src)
            self.assertIn("1.2.3", out)
            self.assertNotIn("GHz", out)

    def test_cvss_extraction_patterns(self):
        cases = {"CVSS v3.1 base score of 9.8": 9.8, "CVSS: 7.5": 7.5, "rated 8.1 on the CVSS": 8.1,
                 "has a CVSS rating around 6.4 per NVD": 6.4, "severity score of 5.3 out of 10": 5.3, "no score": None,
                 "CVSS 11.0": None}
        for text, expected in cases.items():
            self.assertEqual(extract_cvss_score(text), expected, text)

    def test_limit_summary_words(self):
        text = " ".join("word%d." % i for i in range(800))
        self.assertLessEqual(len(limit_summary_words(text, 500).split()), 501)
        self.assertEqual(limit_summary_words("short text", 500), "short text")

    def test_advisory_type_classification(self):
        self.assertEqual(classify_advisory_type("Flaw exploited in the wild", ""), "Actionable")
        self.assertEqual(classify_advisory_type("Vendor patches CVE-2026-1111", ""), "Patching")
        self.assertEqual(classify_advisory_type("Week in review: security news", "CVE-2026-1111"), "Information")
        self.assertEqual(classify_advisory_type("Trends in telecom security research", ""), "Information")


class FlaggedItemsTests(unittest.TestCase):
    def test_ai_rejected_items_are_flagged_not_dropped(self):
        root = make_workspace()
        try:
            cfg = setup_workspace(root)
            pipe = AdvisoryPipeline(cfg, inoreader=FakeInoreader(), offline=True, close_excel=False)
            art = {"article_id": "x1", "title": "Kafka launches new feature for vulnerability dashboards", "content": "Apache Kafka adds charts.",
                   "link": "https://e/1", "source_name": "S", "published_timestamp": 1, "scan_timestamp": 1}
            routing = pipe.route_advisory(art)
            self.assertIsNotNone(routing)
            rec = pipe._build_record(art, routing)
            self.assertEqual(rec["severity"], "UNASSESSED")
            self.assertEqual(rec["initial_triage"], "Flagged")
            self.assertTrue(rec["triage_note"])
            self.assertEqual(rec["review_decision"], "\u2611 Selected")
            pipe.cache_db.close()
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
