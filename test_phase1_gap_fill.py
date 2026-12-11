import json
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import openpyxl
from docx import Document

from app_backend.auth import AuthStore, PBKDF2_ITERATIONS, hash_password, verify_password
from app_backend.dev_server import create_dev_server
from app_backend.server import create_app
from src.advisory_editor import approve_advisory_record, is_approval_valid, validate_advisory_patch
from src.config import Config
from src.detailed_report_generator import DetailedAdvisoryReportGenerator
from src.diagnostics import run_check
from src.intel_fetcher import AdvisoryIntelFetcher
from src.manual_intake import ensure_manual_links_workbook, read_pending_manual_links
from src.net import configure_tls, redact_secrets, validate_safe_url
from src.pdf_exporter import PDFExporter
from src.pipeline import AdvisoryPipeline, calculate_scan_window
from src.template_builder import build_detailed_report_template, build_team_mapping
from tests_support import FakeInoreader, FakeResponse, FakeSession, article, base_record, cleanup, make_workspace, setup_workspace, ts


class Phase1GapFillTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.cfg = setup_workspace(self.root)
        build_team_mapping(self.root / "Team Mapping.xlsx")

    def tearDown(self):
        cleanup(self.root)

    def test_net_tls_ssrf_and_secret_redaction(self):
        self.assertIsInstance(configure_tls(), bool)
        self.assertFalse(validate_safe_url("file:///C:/Windows/win.ini")[0])
        self.assertFalse(validate_safe_url("http://127.0.0.1:8080/api")[0])
        self.assertFalse(validate_safe_url("http://169.254.169.254/latest/meta-data")[0])
        self.assertFalse(validate_safe_url("http://10.0.0.5/internal")[0])
        self.assertTrue(validate_safe_url("https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-test")[0])
        redacted = redact_secrets("https://example.com?api_key=MYSECRET123 Authorization: Bearer abcdef1234", ["MYSECRET123"])
        self.assertNotIn("MYSECRET123", redacted)
        self.assertNotIn("abcdef1234", redacted)

    def test_config_in_memory_secrets_not_persisted(self):
        cfg = Config(workspace_dir=self.root, apply_env=False, secrets={"GEMINI_API_KEY": "AIzaSecret9999"})
        self.assertEqual(cfg.get("gemini", "api_key"), "AIzaSecret9999")
        saved_path = cfg.save_settings()
        raw = json.loads(saved_path.read_text(encoding="utf-8"))
        self.assertEqual(raw["gemini"]["api_key"], "")

    def test_intel_fetcher_epss_v40_metadata_and_vendor_link_first(self):
        article_html = (
            "<html><head><title>News Coverage</title><meta property='og:site_name' content='SecNews'>"
            "<meta property='article:published_time' content='2026-12-01T10:00:00Z'></head>"
            "<body><article><p>See vendor advisory at "
            "<a href='https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxr-1'>Cisco</a> "
            "for CVE-2026-20001 details.</p></article></body></html>"
        )
        vendor_html = (
            "<html><head><title>Cisco Advisory</title></head>"
            "<body><article><p>Official Cisco advisory for CVE-2026-20001 in IOS XR 7.11.2.</p></article></body></html>"
        )
        nvd_payload = {
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2026-20001",
                    "descriptions": [{"lang": "en", "value": "IOS XR RCE"}],
                    "metrics": {"cvssMetricV40": [{"type": "Primary", "cvssData": {"baseScore": 9.9, "vectorString": "CVSS:4.0/AV:N", "baseSeverity": "CRITICAL"}}]},
                    "weaknesses": [{"description": [{"value": "CWE-94"}]}],
                }
            }]
        }
        epss_payload = {"data": [{"cve": "CVE-2026-20001", "epss": "0.8123", "percentile": "0.975", "date": "2026-12-01"}]}

        def router(url, _kwargs):
            if "news.example" in url:
                return FakeResponse(200, text=article_html)
            if "cisco.com" in url:
                return FakeResponse(200, text=vendor_html)
            if "nvd.nist.gov" in url:
                return FakeResponse(200, payload=nvd_payload)
            if "cisa.gov" in url:
                return FakeResponse(200, payload={"vulnerabilities": []})
            if "first.org" in url:
                return FakeResponse(200, payload=epss_payload)
            raise AssertionError("Unexpected URL: " + url)

        sess = FakeSession(get=[router])
        fetcher = AdvisoryIntelFetcher(cache_dir=self.root / "intel", session=sess)
        rec = base_record("e1", link="https://news.example/story", cve_details="CVE-2026-20001")
        fetcher.enrich_record_with_intel(rec)
        intel = rec["advisory_intel"]
        self.assertEqual(intel["nvd"]["CVE-2026-20001"]["cvss_version"], "4.0")
        self.assertAlmostEqual(intel["epss"]["CVE-2026-20001"]["epss"], 0.8123)
        self.assertTrue(intel["official_vendor_links"][0].startswith("https://sec.cloudapps.cisco.com"))
        self.assertTrue(intel["full_evidence_text"].startswith("[Official vendor advisory:"))
        self.assertEqual(intel["fetched_pages"][0]["url"], "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxr-1")

    def test_word_digest_mode_header_preservation_and_tool_rows(self):
        tpl = build_detailed_report_template(self.root / "tpl.docx")
        doc_tpl = Document(str(tpl))
        doc_tpl.sections[0].header.paragraphs[0].text = "CUSTOM BRAND | TLP:GREEN"
        doc_tpl.tables[4].rows[1].cells[0].text = "EDR"
        doc_tpl.tables[4].rows[1].cells[1].text = "CrowdStrike Falcon"
        doc_tpl.save(str(tpl))

        gen = DetailedAdvisoryReportGenerator(tpl)
        digest_rec = base_record(
            "d1",
            advisory_heading="Weekly Roundup: 5 Top Vulnerabilities",
            title="Weekly Roundup: 5 Top Vulnerabilities",
            advisory_type="Information",
            advisory_intel={},
        )
        out_digest = gen.generate(digest_rec, self.root / "word")
        d_doc = Document(str(out_digest))
        self.assertTrue(d_doc.paragraphs[0].text.startswith("Threat Intel Digest:"))
        self.assertEqual(d_doc.sections[0].header.paragraphs[0].text, "CUSTOM BRAND | TLP:GREEN")

        std_rec = base_record("s1", advisory_intel={})
        out_std = gen.generate(std_rec, self.root / "word")
        s_doc = Document(str(out_std))
        self.assertEqual(s_doc.tables[4].rows[1].cells[1].text, "CrowdStrike Falcon")

    def test_manual_links_pdf_export_and_approval_stale_on_merge(self):
        now = datetime(2026, 11, 25, 5, 0)
        y = ts(2026, 11, 24, 10)
        pipe = AdvisoryPipeline(self.cfg, inoreader=FakeInoreader([
            article("v1", "F5 BIG-IP flaw CVE-2026-1111 patched", "F5 BIG-IP CVE-2026-1111 fixed in 17.1.2.", y)
        ]), now=now, offline=True, close_excel=False)
        try:
            summary = pipe.run_daily()
            ml_path = Path(summary["outputs"]["manual_links"])
            self.assertTrue(ml_path.exists())
            wb = openpyxl.load_workbook(ml_path)
            wb.active.append(["https://example.com/manual-advisory", "Cisco IOS XR CVE-2026-20001 note", "Actionable"])
            wb.active.append(["http://127.0.0.1/blocked", "Should fail SSRF and stay Pending/Failed", ""])
            wb.save(ml_path)

            # ensure_manual_links_workbook must not overwrite user edits
            ensure_manual_links_workbook(pipe.daily_dir, "2026-11-25")
            self.assertEqual(len(read_pending_manual_links(ml_path)), 2)

            # Ingest direct text + URL manually
            manual_rec = pipe.ingest_manual_item(
                url="https://vendor.example.com/iosxr-advisory",
                text="Cisco IOS XR CVE-2026-20001 remote code execution fixed in 7.11.2.",
                notes="Manual analyst check",
                type_override="Actionable",
                target_date="2026-11-25",
            )
            self.assertEqual(manual_rec["advisory_type"], "Actionable")

            # Approval tied to source set becomes stale if another source merges
            loaded = pipe.load_day_records("2026-11-25")
            target_id = loaded["records"][0]["advisory_id"]
            approved = pipe.approve_advisory("2026-11-25", target_id, username="analyst1")
            self.assertTrue(approved["approval_valid"])

            rec_copy = dict(approved)
            rec_copy["member_article_ids"] = list(approved["member_article_ids"]) + ["extra-source-2"]
            self.assertFalse(is_approval_valid(rec_copy))

            # Run process_reviewed -> creates PDFs in Advisory PDFs/ and retries failed manual link rows
            proc = pipe.process_reviewed(target_date="2026-11-25")
            self.assertGreaterEqual(proc["manual_links"]["failed"], 1)
            pdf_dir = pipe.day_dir(now) / "Advisory PDFs"
            self.assertTrue(list(pdf_dir.glob("*.pdf")))
        finally:
            pipe.cache_db.close()

    def test_diagnostics_check_and_now_window(self):
        start, end = calculate_scan_window(24, datetime(2026, 12, 9, 14, 30), end_at_now=True)
        self.assertEqual((end - start).total_seconds(), 24 * 3600)

        self.cfg.apply_secrets({"GEMINI_API_KEY": "AIzaTopSecret123456", "INOREADER_APP_ID": "id", "INOREADER_APP_KEY": "key", "INOREADER_TOKEN": "tok"})

        def diag_router(url, _kwargs):
            return FakeResponse(200, payload={"userName": "analyst", "vulnerabilities": [], "data": []})

        report = run_check(self.cfg, check_network=True, session=FakeSession(get=[diag_router]))
        dumped = json.dumps(report)
        self.assertNotIn("AIzaTopSecret123456", dumped)
        self.assertIn("inoreader", report["providers"])
        self.assertIn("epss", report["providers"])

    def test_auth_rbac_lockout_last_admin_and_dev_server(self):
        pw = hash_password("StrongPass!2026")
        self.assertTrue(pw.startswith("pbkdf2_sha256$%d$" % PBKDF2_ITERATIONS))
        self.assertTrue(verify_password("StrongPass!2026", pw))

        auth = AuthStore(self.root / "auth.db", bootstrap_password="InitPassword!99")
        try:
            users = auth.list_users()
            self.assertEqual(len(users), 8)  # 1 admin + 7 analysts
            sess = auth.authenticate("admin", "InitPassword!99")
            self.assertTrue(sess["user"]["must_change_password"])
            auth.change_password("admin", "NewAdminPass!2026", current_password="InitPassword!99")
            with self.assertRaises(ValueError):
                auth.update_user("admin", disabled=True)  # last active admin protection

            for _ in range(5):
                with self.assertRaises(PermissionError):
                    auth.authenticate("analyst1", "WrongPass!")
            with self.assertRaises(PermissionError):
                auth.authenticate("analyst1", "InitPassword!99")  # locked out
        finally:
            auth.close()

        # Test FastAPI RBAC & stdlib dev_server
        from fastapi.testclient import TestClient

        app = create_app(workspace_dir=self.root, require_user_session=True, bootstrap_password="InitPassword!99")
        try:
            client = TestClient(app)
            self.assertEqual(client.get("/api/workspace").status_code, 401)
            admin_tok = client.post("/api/auth/login", json={"username": "admin", "password": "InitPassword!99"}).json()["token"]
            client.post("/api/users", headers={"Authorization": f"Bearer {admin_tok}"}, json={"username": "viewer1", "password": "ViewerPass!99", "role": "viewer"})
            viewer_tok = client.post("/api/auth/login", json={"username": "viewer1", "password": "ViewerPass!99"}).json()["token"]
            self.assertEqual(client.get("/api/workspace", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code, 200)
            self.assertEqual(client.get("/api/users", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code, 403)
            self.assertEqual(client.put("/api/settings", headers={"Authorization": f"Bearer {viewer_tok}"}, json={"settings": {}, "secrets": {}}).status_code, 403)
        finally:
            if app.state.desktop.auth is not None:
                app.state.desktop.auth.close()

        srv = create_dev_server(port=0, workspace_dir=self.root)
        try:
            import urllib.request
            port = srv.server_address[1]
            import threading
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read().decode())["status"], "ok")
        finally:
            srv.shutdown()
            srv.server_close()
            if srv.desktop_state.auth is not None:
                srv.desktop_state.auth.close()

    def test_advisory_editor_validation(self):
        with self.assertRaises(ValueError):
            validate_advisory_patch({"cvss_score": "11.5"})
        with self.assertRaises(ValueError):
            validate_advisory_patch({"cve_details": "NOT-A-CVE"})
        valid = validate_advisory_patch({"cvss_score": "9.8", "cve_details": "cve-2026-1234", "severity": "critical"})
        self.assertEqual(valid["cve_details"], "CVE-2026-1234")
        self.assertEqual(valid["severity"], "CRITICAL")


if __name__ == "__main__":
    unittest.main()
