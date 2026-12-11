import json
import time
import unittest
from unittest import mock

import openpyxl

from src.excel_exporter import (
    EXCEL_CELL_TEXT_LIMIT,
    RECOMMENDATION_FALLBACK,
    ExcelExporter,
    _recover_cve_metrics,
    unique_report_title,
)
from src.intel_fetcher import AdvisoryIntelFetcher, _classify_vulnerability
from src.template_builder import build_advisory_formats
from tests_support import FakeResponse, FakeSession, base_record, cleanup, make_workspace


def nvd_payload(score=9.8, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", v40=None):
    metrics = {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "vectorString": vector, "baseSeverity": "CRITICAL"}}]}
    if v40:
        metrics["cvssMetricV40"] = [{"type": "Primary", "cvssData": {"baseScore": v40, "vectorString": "CVSS:4.0/AV:A/AC:L", "baseSeverity": "HIGH"}}]
    return {"vulnerabilities": [{"cve": {"id": "CVE-2026-20001", "metrics": metrics,
                                         "descriptions": [{"lang": "en", "value": "RCE in IOS XR"}],
                                         "weaknesses": [{"description": [{"value": "CWE-78"}]}],
                                         "references": [{"url": "https://r/%d" % i} for i in range(9)]}}]}


class FakeTenable:
    def __init__(self, plugin=None):
        self.plugin = plugin

    def is_configured(self):
        return True

    def lookup_cve(self, cve):
        return self.plugin


class NvdEnrichmentTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()

    def tearDown(self):
        cleanup(self.root)

    def exporter(self, session=None, **kw):
        return ExcelExporter(nvd_cache_path=self.root / "nvd.json", session=session or FakeSession(), nvd_api_key="key", **kw)

    @mock.patch("src.excel_exporter.time.sleep")
    def test_nvd_prefers_v40_and_caches(self, _sleep):
        session = FakeSession(get=[FakeResponse(200, nvd_payload(v40=8.7))])
        ex = self.exporter(session)
        metrics = ex.fetch_nvd_metrics(["CVE-2026-20001"])
        m = metrics["CVE-2026-20001"]
        self.assertEqual((m["score"], m["version"], m["av_type"], m["source"]), (8.7, "4.0", "Adjacent", "NVD"))
        self.assertEqual(session.get_calls[0]["timeout"], (4, 12))
        self.assertEqual(session.get_calls[0]["headers"], {"apiKey": "key"})
        ex2 = self.exporter(FakeSession())  # cache hit: no HTTP queued
        self.assertEqual(ex2.fetch_nvd_metrics(["CVE-2026-20001"])["CVE-2026-20001"]["score"], 8.7)

    def test_cache_ttl_for_misses(self):
        ex = self.exporter()
        ex._nvd_cache = {"CVE-1": {"data": None, "fetched_at": time.time() - 3600},
                         "CVE-2": {"data": None, "fetched_at": time.time() - 90000},
                         "CVE-3": {"data": {"score": 1}, "fetched_at": time.time() - 6 * 86400},
                         "CVE-4": {"data": {"score": 1}, "fetched_at": time.time() - 8 * 86400}}
        self.assertEqual([ex._cache_fresh(ex._nvd_cache[k]) for k in ("CVE-1", "CVE-2", "CVE-3", "CVE-4")], [True, False, True, False])

    @mock.patch("src.excel_exporter.time.sleep")
    def test_fallback_chain_tenable_then_regex_then_recommendation(self, _sleep):
        miss = FakeResponse(200, {"vulnerabilities": []})
        ex = self.exporter(FakeSession(get=[miss, miss]), tenable_client=FakeTenable(
            {"id": 1234, "name": "Cisco IOS XR plugin", "cvss_base_score": 7.2, "cvss_vector": "CVSS:3.0/AV:L/AC:L", "solution": "Upgrade to 7.11.2"}))
        r1 = base_record("t1", cvss_score="9.8 (Base)", recommendation="")
        ex.enrich_records([r1])
        m = r1["cve_metrics"]["CVE-2026-20001"]
        self.assertEqual((m["source"], m["av_type"]), ("Tenable", "Local"))
        self.assertEqual(r1["cvss_score"], 7.2)
        self.assertEqual(r1["recommendation"], "Upgrade to 7.11.2")
        ex = self.exporter(FakeSession(get=[miss]), offline=False)
        r2 = base_record("t2", recommendation="", source_content="CVE-2026-20001 has a CVSS score of 6.1 per the vendor.")
        ex.enrich_records([r2])
        self.assertEqual(r2["cve_metrics"]["CVE-2026-20001"]["source"], "source text")
        self.assertEqual(r2["recommendation"], RECOMMENDATION_FALLBACK)

    def test_source_content_validation(self):
        rec = base_record("v")
        self.assertTrue(ExcelExporter._source_content_matches_record("... CVE-2026-20001 ...", rec))
        self.assertTrue(ExcelExporter._source_content_matches_record("about cisco ios xr", dict(rec, cve_details="")))
        self.assertFalse(ExcelExporter._source_content_matches_record("unrelated cookie banner page", rec))

    def test_risk_score_only_for_patching(self):
        ex = self.exporter()
        rec = base_record("r", cve_metrics={"CVE-2026-20001": {"score": 9.1}})
        self.assertEqual(ex.cve_risk_score(rec), "9.1")
        self.assertEqual(ex.cve_risk_score(dict(rec, advisory_type="Actionable")), "")


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()

    def tearDown(self):
        cleanup(self.root)

    def test_large_json_is_chunked_and_round_trips(self):
        ex = ExcelExporter(nvd_cache_path=self.root / "n.json", offline=True)
        metrics = {"CVE-2026-%05d" % i: {"score": 5.0, "vector": "V" * 400, "source": "NVD"} for i in range(1000, 1200)}
        refs = [{"article_id": "r%d" % i, "source_name": "S", "content": "C" * 5000} for i in range(10)]
        rec = base_record("big", cve_metrics=metrics, source_references=refs)
        path = ex.export_daily([rec], self.root / "d.xlsx", enrich=False)
        wb = openpyxl.load_workbook(path)
        headers = [c.value for c in wb["Summary"][1]]
        self.assertIn("CVE Metrics JSON Part 2", headers)
        self.assertIn("Source References Part 2", headers)
        for h, c in zip(headers, wb["Summary"][2]):
            self.assertLessEqual(len(str(c.value or "")), EXCEL_CELL_TEXT_LIMIT)
            if h.startswith(("CVE Metrics", "Source References", "Article ID")):
                self.assertTrue(wb["Summary"].column_dimensions[openpyxl.utils.get_column_letter(headers.index(h) + 1)].hidden)
        back = ex.read_all(path)[0]
        self.assertEqual(back["cve_metrics"], metrics)
        self.assertEqual(len(back["source_references"]), 10)

    def test_recover_damaged_metrics(self):
        good = json.dumps({"CVE-2026-1111": {"score": 7.0}, "CVE-2026-2222": {"score": 8.0}})
        self.assertEqual(_recover_cve_metrics(good + "TRAILING"), json.loads(good))
        damaged = good[:-15]
        self.assertEqual(list(_recover_cve_metrics(damaged)), ["CVE-2026-1111"])
        self.assertEqual(_recover_cve_metrics(""), {})

    def test_unique_report_titles(self):
        t1 = unique_report_title("A very long advisory heading: with [bad] chars?", [])
        self.assertLessEqual(len(t1), 31)
        self.assertTrue(t1.startswith("Report - "))
        self.assertNotRegex(t1, r"[\[\]:*?/\\]")
        t2 = unique_report_title("A very long advisory heading: with [bad] chars?", [t1])
        self.assertTrue(t2.endswith(" (2)"))
        self.assertLessEqual(len(t2), 31)

    def test_safe_save_falls_back_when_locked(self):
        ex = ExcelExporter(nvd_cache_path=self.root / "n.json", offline=True)
        wb = openpyxl.Workbook()
        target = self.root / "locked.xlsx"
        real_replace = __import__("os").replace
        calls = {"n": 0}

        def flaky(src, dst):
            calls["n"] += 1
            if calls["n"] == 1:
                raise PermissionError("locked")
            return real_replace(src, dst)
        with mock.patch("src.excel_exporter.os.replace", side_effect=flaky):
            out = ex._safe_save(wb, target)
        self.assertIn("_retry_", out.name)
        self.assertTrue(out.exists())
        self.assertTrue(ex.save_warnings)


class ReportTabTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.formats = build_advisory_formats(self.root / "Advisory Formats.xlsx")
        self.ex = ExcelExporter(formats_path=self.formats, nvd_cache_path=self.root / "n.json", offline=True)

    def tearDown(self):
        cleanup(self.root)

    def test_tabs_only_for_selected_non_low(self):
        recs = [base_record("s1", advisory_heading="Selected critical"),
                base_record("s2", advisory_heading="Low one", severity="LOW"),
                base_record("s3", advisory_heading="Rejected one", review_decision="\u2612 Rejected"),
                base_record("s4", advisory_heading="Actionable one", advisory_type="Actionable", iocs=["45.77.12.9"]),
                base_record("s5", advisory_heading="Info one", advisory_type="Information")]
        path = self.ex.export_daily(recs, self.root / "d.xlsx", generate_documents=True, enrich=False)
        wb = openpyxl.load_workbook(path)
        self.assertEqual(wb.sheetnames, ["Summary", "Report - Selected critical", "Report - Actionable one",
                                         "Report - Info one", "Informational"])
        act = wb["Report - Actionable one"]
        self.assertEqual(act["A2"].value, "Actionable one")
        self.assertIn("45[.]77[.]12[.]9", act["B19"].value)
        info = wb["Report - Info one"]
        self.assertTrue(info["B10"].value.startswith("https://"))
        ws = wb["Summary"]
        headers = [c.value for c in ws[1]]
        col = headers.index("View Report")
        values = {ws.cell(row=r, column=3).value: ws.cell(row=r, column=col + 1) for r in range(2, ws.max_row + 1)}
        self.assertEqual(values["Selected critical"].value, "Open Report")
        self.assertEqual(values["Selected critical"].hyperlink.location, "'Report - Selected critical'!A1")
        self.assertEqual(values["Low one"].value, "Not generated")

    def test_patching_table_grows_and_remerges(self):
        cves = ", ".join("CVE-2026-%d" % n for n in range(10001, 10006))
        rec = base_record("p", cve_details=cves, advisory_heading="Five CVEs",
                          cve_metrics={"CVE-2026-10001": {"score": 9.8, "av_type": "Network"}})
        path = self.ex.export_daily([rec], self.root / "p.xlsx", generate_documents=True, enrich=False)
        ws = openpyxl.load_workbook(path)["Report - Five CVEs"]
        self.assertEqual([ws.cell(row=r, column=2).value for r in range(10, 15)], ["CVE-2026-%d" % n for n in range(10001, 10006)])
        self.assertEqual((ws["C10"].value, ws["D10"].value, ws["E10"].value), ("9.8", "Network", "9.8"))
        merged = {str(r) for r in ws.merged_cells.ranges}
        self.assertIn("A9:A14", merged)
        self.assertIn("F9:F14", merged)
        self.assertIn("B15:E15", merged)
        self.assertIn("B16:E16", merged)
        self.assertEqual(ws["A15"].value, "Recommendation")
        self.assertTrue(ws["B15"].value.startswith("\u2022"))
        self.assertTrue(ws["B16"].value.startswith("https://"))

    def test_patching_table_suppresses_na_cve_metrics(self):
        rec = base_record(
            "na-metrics",
            cvss_score="N/A",
            av_type="NA",
            attack_vector="N/A",
            cve_metrics={"CVE-2026-20001": {"score": "N/A", "av_type": "NA", "vector": "N/A"}},
        )
        path = self.ex.export_daily([rec], self.root / "na-metrics.xlsx", generate_documents=True, enrich=False)
        wb = openpyxl.load_workbook(path)
        ws = next(sheet for sheet in wb.worksheets if sheet.title.startswith("Report - "))
        self.assertEqual([ws.cell(row=10, column=col).value for col in range(2, 6)],
                         ["CVE-2026-20001", None, None, None])
        summary = self.ex._summary_values(rec)
        self.assertEqual((summary["CVE Risk Score"], summary["Attack Vector"], summary["AV Type"]), ("", "", ""))

    def test_patching_table_leaves_cve_rows_blank_when_no_cve_is_published(self):
        rec = base_record("no-cve", cve_details="", cve_metrics={},
                          advisory_heading="Security update with no CVE")
        path = self.ex.export_daily([rec], self.root / "no-cve.xlsx", generate_documents=True, enrich=False)
        wb = openpyxl.load_workbook(path)
        ws = next(sheet for sheet in wb.worksheets if sheet.title.startswith("Report - "))
        self.assertEqual([ws.cell(row=10, column=col).value for col in range(2, 6)],
                         [None, None, None, None])


class IntelFetcherTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()

    def tearDown(self):
        cleanup(self.root)

    def test_fetch_url_article_extracts_text_cves_and_public_iocs(self):
        html = ("<html><nav>menu</nav><script>x=1</script><article><p>CVE-2026-20001 exploited from 45.77.12.9 and 10.0.0.5, "
                "192.168.1.1, 172.20.1.1, 8.8.8.8 and hash %s.</p></article><footer>foot</footer></html>" % ("a" * 64))
        f = AdvisoryIntelFetcher(self.root / "c", session=FakeSession(get=[FakeResponse(200, text=html)]))
        page = f.fetch_url_article("https://x")
        self.assertTrue(page["ok"])
        self.assertNotIn("menu", page["text"])
        self.assertEqual(page["cves"], ["CVE-2026-20001"])
        self.assertEqual(page["iocs"], ["a" * 64, "45.77.12.9", "8.8.8.8"])

    def test_nvd_parse_and_kev_cache(self):
        kev = {"vulnerabilities": [{"cveID": "CVE-2026-20001", "vulnerabilityName": "IOS XR RCE", "dateAdded": "2026-11-20"}]}
        session = FakeSession(get=[FakeResponse(200, nvd_payload()), FakeResponse(200, kev)])
        f = AdvisoryIntelFetcher(self.root / "c", session=session)
        info = f.fetch_nvd_cve("CVE-2026-20001")
        self.assertEqual((info["cvss_score"], info["cvss_version"]), (9.8, "3.1"))
        self.assertEqual(info["cwes"][0], {"id": "CWE-78", "title": "OS Command Injection"})
        self.assertEqual(len(info["references"]), 6)
        self.assertIn("CVE-2026-20001", f.load_cisa_kev())
        f2 = AdvisoryIntelFetcher(self.root / "c", session=FakeSession())  # both served from disk cache
        self.assertEqual(f2.fetch_nvd_cve("CVE-2026-20001")["cvss_score"], 9.8)
        self.assertIn("CVE-2026-20001", f2.load_cisa_kev())

    def test_enrich_record_backfills(self):
        f = AdvisoryIntelFetcher(self.root / "c", offline=True)
        f._nvd_cache["CVE-2026-20001"] = {"cvss_score": 9.8, "severity": "CRITICAL", "cwes": [{"id": "CWE-22"}], "description": "x"}
        rec = {"title": "Router bug CVE-2026-20001", "content": "details", "link": "", "severity": ""}
        f.enrich_record_with_intel(rec)
        self.assertEqual(rec["cve_details"], "CVE-2026-20001")
        self.assertEqual(rec["cvss_score"], 9.8)
        self.assertEqual(rec["severity"], "CRITICAL")
        self.assertEqual(rec["advisory_intel"]["vulnerability_class"], "Path Traversal & Arbitrary File Access")
        self.assertIn("[NVD CVE-2026-20001]", rec["advisory_intel"]["full_evidence_text"])

    def test_classifier(self):
        self.assertEqual(_classify_vulnerability("SS7 location tracking of subscribers"), "Telecom Signaling / Interconnect Interception")
        self.assertEqual(_classify_vulnerability("hard-coded credentials found"), "Credential & Secret Exposure")
        self.assertEqual(_classify_vulnerability("SQL injection in portal"), "Injection Vulnerability")
        self.assertEqual(_classify_vulnerability("something odd"), "Vulnerability Exploitation")


if __name__ == "__main__":
    unittest.main()
