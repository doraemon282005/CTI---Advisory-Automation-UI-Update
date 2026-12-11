import http.server
import json
import os
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from src import advisory_deduplicator, intel_fetcher, inventory_manager, net, rust_bridge, text_utils
from tests_support import cleanup, make_workspace, setup_workspace

BASE_DIR = Path(__file__).resolve().parent


class _TransientRetryHandler(http.server.BaseHTTPRequestHandler):
    attempts = {}
    lock = threading.Lock()

    def log_message(self, format, *args):  # pragma: no cover
        return

    def do_GET(self):
        with self.lock:
            count = self.attempts.get(self.path, 0) + 1
            self.attempts[self.path] = count
        if self.path == "/retry-twice" and count < 3:
            code = 429 if count == 1 else 503
            self.send_response(code)
            self.end_headers()
            self.wfile.write(b"transient error")
            return
        if self.path.startswith("/nvd-fail"):
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"nvd error")
            return
        body = f"<html><body><h1>Advisory {self.path}</h1><p>CVE-2026-9999 patched.</p></body></html>".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Phase3RustParityTests(unittest.TestCase):
    URL_FIXTURES = [
        "",
        "https://www.example.com/advisories/cisco-sa-2026/amp/?utm_source=rss&b=2&a=1#frag",
        "http://amp.bleepingcomputer.com/news/security/flaw-1/?fbclid=123&id=99",
        "https://example.com/",
        "https://example.com/path/to/item///",
        "not a valid ://[ url",
    ]

    TITLE_FIXTURES = [
        "Cisco IOS XE Software Critical Vulnerability | SecurityWeek",
        "Short | Site",
        "Apache HTTP Server CVE-2026-1234 Remote Code Execution \u2014 The Hacker News",
        "  Multiple   spaces   in   advisory  title - Dark Reading ",
    ]

    TEXT_FIXTURES = [
        "",
        "one two",
        (
            "Cisco disclosed CVE-2026-1001 affecting IOS XE devices on Wednesday. "
            "Attackers can exploit the flaw remotely via HTTPS. "
            "Administrators should upgrade to 17.12.3 immediately!"
        ),
        (
            "CISA added CVE-2026-2002 to the Known Exploited Vulnerabilities catalog. "
            "CISA added CVE-2026-2002 to the Known Exploited Vulnerabilities catalog. "
            "Vendor patches are available for affected versions (1.0 through 2.4)."
        ),
    ]

    def setUp(self):
        self.ws = make_workspace()

    def tearDown(self):
        cleanup(self.ws)

    def test_rust_crate_files_and_bridge_env_toggle(self):
        crate = BASE_DIR / "rust" / "cti_core"
        self.assertTrue((crate / "Cargo.toml").exists())
        self.assertTrue((crate / "pyproject.toml").exists())
        for src_name in ("lib.rs", "text_dedup.rs", "stage1_match.rs", "http_enrich.rs"):
            self.assertTrue((crate / "src" / src_name).exists())

        with patch.dict(os.environ, {"CTI_USE_RUST": "0"}):
            st = rust_bridge.rust_status()
            self.assertEqual(st["backend"], "python_fallback")
            self.assertIsNone(rust_bridge.get_cti_core())

        with patch.dict(os.environ, {"CTI_USE_RUST": "auto"}):
            st = rust_bridge.rust_status()
            self.assertIn(st["backend"], ("rust", "python_fallback"))

        with patch("src.rust_bridge.importlib.import_module", side_effect=ImportError("no cti_core")):
            with patch.dict(os.environ, {"CTI_USE_RUST": "1"}):
                with self.assertRaises(ImportError):
                    rust_bridge.get_cti_core()
            with patch.dict(os.environ, {"CTI_USE_RUST": "auto"}):
                self.assertIsNone(rust_bridge.get_cti_core())

    def test_order1_text_dedup_fallback_and_parity(self):
        with patch.dict(os.environ, {"CTI_USE_RUST": "0"}):
            for u in self.URL_FIXTURES:
                self.assertEqual(text_utils.canonical_url(u), text_utils._py_canonical_url(u))
            for t in self.TITLE_FIXTURES:
                self.assertEqual(text_utils.normalize_title(t), text_utils._py_normalize_title(t))
            for txt in self.TEXT_FIXTURES:
                self.assertEqual(text_utils.tokenize(txt), text_utils._py_tokenize(txt))
                sh = text_utils.simhash(txt)
                self.assertEqual(sh, text_utils._py_simhash(txt))
                self.assertEqual(text_utils.hamming(sh, 0), text_utils._py_hamming(sh, 0))
                sents = text_utils.split_sentences(txt)
                self.assertEqual(sents, text_utils._py_split_sentences(txt))
                self.assertEqual(text_utils.unique_sentences(sents), text_utils._py_unique_sentences(sents))

        # Verify delegate wiring cleanly even before native wheel is built
        fake_core = type(
            "FakeCore",
            (),
            {
                "canonical_url": staticmethod(text_utils._py_canonical_url),
                "normalize_title": staticmethod(text_utils._py_normalize_title),
                "tokenize": staticmethod(text_utils._py_tokenize),
                "simhash": staticmethod(text_utils._py_simhash),
                "hamming": staticmethod(text_utils._py_hamming),
                "split_sentences": staticmethod(text_utils._py_split_sentences),
                "unique_sentences": staticmethod(text_utils._py_unique_sentences),
                "article_sentence_overlap": staticmethod(
                    lambda a, b: advisory_deduplicator._py_article_sentence_overlap({"content": a}, {"content": b})
                ),
                "merge_unique_sentences": staticmethod(advisory_deduplicator._py_merge_unique_sentences),
            },
        )()
        with patch("src.text_utils.get_cti_core", return_value=fake_core), patch(
            "src.advisory_deduplicator.get_cti_core", return_value=fake_core
        ):
            self.assertEqual(text_utils.canonical_url(self.URL_FIXTURES[1]), text_utils._py_canonical_url(self.URL_FIXTURES[1]))
            self.assertEqual(text_utils.simhash(self.TEXT_FIXTURES[2]), text_utils._py_simhash(self.TEXT_FIXTURES[2]))

        # Full compiled Rust parity check when cti_core is present in .venv
        with patch.dict(os.environ, {"CTI_USE_RUST": "auto"}):
            core = rust_bridge.get_cti_core()
        if core is not None:
            for u in self.URL_FIXTURES:
                self.assertEqual(core.canonical_url(u), text_utils._py_canonical_url(u), msg=u)
            for t in self.TITLE_FIXTURES:
                self.assertEqual(core.normalize_title(t), text_utils._py_normalize_title(t), msg=t)
            for txt in self.TEXT_FIXTURES:
                self.assertEqual(list(core.tokenize(txt, True)), text_utils._py_tokenize(txt, True))
                self.assertEqual(list(core.tokenize(txt, False)), text_utils._py_tokenize(txt, False))
                sh_rust = int(core.simhash(txt, 64))
                sh_py = text_utils._py_simhash(txt, 64)
                self.assertEqual(sh_rust, sh_py)
                self.assertEqual(int(core.hamming(sh_rust, sh_py ^ 0xF)), text_utils._py_hamming(sh_py, sh_py ^ 0xF))
                sents_py = text_utils._py_split_sentences(txt)
                self.assertEqual(list(core.split_sentences(txt)), sents_py)
                self.assertEqual(list(core.unique_sentences(sents_py, 0.85)), text_utils._py_unique_sentences(sents_py, 0.85))
            a_txt = self.TEXT_FIXTURES[2]
            b_txt = self.TEXT_FIXTURES[2] + " Additional vendor remediation details are published today."
            self.assertAlmostEqual(
                float(core.article_sentence_overlap(a_txt, b_txt)),
                advisory_deduplicator._py_article_sentence_overlap({"content": a_txt}, {"content": b_txt}),
                places=6,
            )
            self.assertEqual(
                str(core.merge_unique_sentences(a_txt, b_txt, None)),
                advisory_deduplicator._py_merge_unique_sentences(a_txt, b_txt, max_words=None),
            )

    def test_order2_stage1_inventory_and_watchlists_parity(self):
        cfg = setup_workspace(self.ws)
        inv = inventory_manager.ApplicationInventory(cfg.resolve_path("paths", "inventory_excel"))
        tel = inventory_manager.NameListMatcher(cfg.resolve_path("paths", "telecom_list_excel"), ["Company / Operator"])
        ven = inventory_manager.NameListMatcher(cfg.resolve_path("paths", "vendor_list_excel"), ["Vendor"])

        inv_cases = [
            ("Critical Cisco IOS XR CVE-2026-1001 RCE", "Patch now."),
            ("Weekly tech digest", ("padding " * 80) + "CVE-2026-5555 vulnerability affects Cisco IOS XR deployments." + (" tail" * 80)),
            ("Product update", "Cisco IOS XR launches a new feature for network automation."),
            ("Chrome extension warning", "Malicious browser extension steals cookies affecting Cisco IOS XR users."),
            ("Chrome extension notice with CVE", "See Chrome extension footer. Real flaw CVE-2026-4444 impacts Cisco IOS XR."),
            ("Advisory cisco-sa-iosxr-999", "Cisco IOS XR security bulletin."),
        ]
        watch_cases = [
            "Vodafone and Etisalat impacted by network outage",
            "du telecom announces security upgrade",
            "du wrote this sentence without operator words",
            "F5 BIG-IP K1234567 vulnerability patched",
            "f5 lowercase key press should not match",
            "Vendor Juniper released PSIRT advisory",
        ]

        with patch.dict(os.environ, {"CTI_USE_RUST": "0"}):
            py_inv = [inv.match(title, body) for title, body in inv_cases]
            py_tel = [tel.match(t) for t in watch_cases]
            py_ven = [ven.match(t) for t in watch_cases]
            for idx, (title, body) in enumerate(inv_cases):
                self.assertEqual(py_inv[idx], inv._py_match(title, body))
            for idx, txt in enumerate(watch_cases):
                self.assertEqual(py_tel[idx], tel._py_match(txt))
                self.assertEqual(py_ven[idx], ven._py_match(txt))

        with patch.dict(os.environ, {"CTI_USE_RUST": "auto"}):
            core = rust_bridge.get_cti_core()
        if core is not None:
            for idx, (title, body) in enumerate(inv_cases):
                self.assertEqual(inv.match(title, body), py_inv[idx], msg=title)
            for idx, txt in enumerate(watch_cases):
                self.assertEqual(tel.match(txt), py_tel[idx], msg=txt)
                self.assertEqual(ven.match(txt), py_ven[idx], msg=txt)

    def test_order3_concurrent_http_retries_pacing_and_ssrf(self):
        _TransientRetryHandler.attempts.clear()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TransientRetryHandler)
        port = srv.server_port
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            ok_url = f"http://127.0.0.1:{port}/ok"
            retry_url = f"http://127.0.0.1:{port}/retry-twice"
            # SSRF blocks 127.0.0.1 unless allow_private=True
            blocked = net.concurrent_fetch_urls([ok_url], allow_private=False)
            self.assertEqual(len(blocked), 1)
            self.assertFalse(blocked[0]["ok"])
            self.assertIn("blocked", blocked[0]["error"].lower())

            # Pure-Python concurrent fetcher with retries on 429/503
            res = net._py_concurrent_fetch_urls(
                [ok_url, retry_url],
                allow_private=True,
                per_host_delay_ms=10,
                retry_delays=(0.05, 0.05),
            )
            self.assertEqual(len(res), 2)
            self.assertTrue(res[0]["ok"])
            self.assertEqual(res[0]["status_code"], 200)
            self.assertTrue(res[1]["ok"])
            self.assertEqual(res[1]["status_code"], 200)
            self.assertIn("CVE-2026-9999", res[1]["body"])

            # Intel fetcher NVD batch with offline=False + clean mocked session fallback
            fetcher = intel_fetcher.AdvisoryIntelFetcher(cache_dir=self.ws / "intel_cache", offline=True)
            self.assertEqual(fetcher.fetch_nvd_cves_batch(["CVE-2026-9999"]), {})

            # Test compiled Rust HTTP fetcher when cti_core is present
            with patch.dict(os.environ, {"CTI_USE_RUST": "auto"}):
                core = rust_bridge.get_cti_core()
            if core is not None:
                _TransientRetryHandler.attempts.clear()
                rust_res = core.fetch_urls_concurrent([ok_url, retry_url], 8.0, 4, 10, True)
                self.assertEqual(len(rust_res), 2)
                self.assertTrue(rust_res[0]["ok"])
                self.assertTrue(rust_res[1]["ok"])
                self.assertIn("CVE-2026-9999", rust_res[1]["body"])

                nvd_res = core.fetch_nvd_batch(
                    ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"],
                    f"http://127.0.0.1:{port}/nvd-fail",
                    "",
                    4.0,
                    10,
                )
                self.assertEqual(len(nvd_res), 4)
                self.assertFalse(nvd_res[3]["ok"])
                self.assertIn("3 consecutive", nvd_res[3]["error"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
