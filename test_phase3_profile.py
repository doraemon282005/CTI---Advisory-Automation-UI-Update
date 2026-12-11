import json
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from src.pipeline import AdvisoryPipeline, build_arg_parser, main
from tests_support import FakeInoreader, article, cleanup, make_workspace, setup_workspace, ts


class Phase3ProfileTests(unittest.TestCase):
    def setUp(self):
        self.ws = make_workspace()

    def tearDown(self):
        cleanup(self.ws)

    def test_arg_parser_accepts_profile_flag(self):
        args = build_arg_parser().parse_args(["--profile", "--now"])
        self.assertTrue(args.profile)
        self.assertTrue(args.now)

    def test_run_daily_and_process_reviewed_write_profile_json(self):
        now = datetime(2026, 5, 20, 9, 0)
        cfg = setup_workspace(self.ws)
        items = [
            article(
                1,
                "Critical Cisco IOS XE CVE-2026-1001 Remote Code Execution Advisory",
                "Security advisory: remote code execution vulnerability in Cisco IOS XE Software.",
                ts(2026, 5, 19, 10),
                link="https://sec.example.com/advisories/cisco-1001",
            ),
            article(
                2,
                "Vodafone Italy security update for Edge Router",
                "Vulnerability CVE-2026-1002 affects Edge Router deployments.",
                ts(2026, 5, 19, 11),
                link="https://sec.example.com/advisories/vodafone-1002",
            ),
        ]
        pipe = AdvisoryPipeline(
            cfg,
            inoreader=FakeInoreader(items),
            now=now,
            offline=True,
            close_excel=False,
        )
        res = pipe.run_daily(profile=True)
        prof_path = self.ws / "logs" / "profile.json"
        self.assertTrue(prof_path.exists())
        self.assertEqual(Path(res["profile_path"]).resolve(), prof_path.resolve())
        payload = json.loads(prof_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["mode"], "run_daily")
        self.assertGreater(payload["total_seconds"], 0.0)
        stage_names = [s["stage"] for s in payload["stages"]]
        self.assertIn("inoreader_fetch", stage_names)
        self.assertIn("stage1_match", stage_names)
        self.assertIn("deduplicate", stage_names)
        self.assertIn("excel_daily_export", stage_names)

        # Mark Selected and run process_reviewed(profile=True)
        for day_file in (self.ws / "reports" / "daily" / "2026-05-19").glob("Daily_*.xlsx"):
            rows = pipe.exporter.read_all(day_file)
            if rows:
                pipe.save_review_updates(
                    "2026-05-19",
                    [{"advisory_id": r["advisory_id"], "review_decision": "Selected"} for r in rows],
                )
        pr = pipe.process_reviewed(profile=True)
        self.assertEqual(Path(pr["profile_path"]).resolve(), prof_path.resolve())
        payload2 = json.loads(prof_path.read_text(encoding="utf-8"))
        self.assertEqual(payload2["mode"], "process_reviewed")
        stage_names2 = [s["stage"] for s in payload2["stages"]]
        self.assertIn("export_daily_tabs_word_pdf", stage_names2)
        self.assertIn("update_masters", stage_names2)

    def test_cli_profile_writes_org_log_profile_json(self):
        fake_inoreader = FakeInoreader([
            article(
                10,
                "Critical Apache Tomcat CVE-2026-2222 Patch Available",
                "Security advisory for Apache Tomcat HTTP server vulnerability CVE-2026-2222.",
                ts(2026, 5, 19, 10),
                link="https://vendor.example.com/tomcat-2222",
            )
        ])
        fake_inoreader.client = type("C", (), {"verify_ssl": True, "close": lambda self: None})()
        with (
            patch("src.org_manager.get_default_app_data_dir", return_value=self.ws / "appdata"),
            patch("src.pipeline.InoreaderClient", return_value=fake_inoreader),
        ):
            code = main(["--org", "vil", "--profile", "--hours", "48", "--now"])
        self.assertEqual(code, 0)
        prof = self.ws / "appdata" / "orgs" / "vil" / "logs" / "profile.json"
        self.assertTrue(prof.exists())
        data = json.loads(prof.read_text(encoding="utf-8"))
        self.assertEqual(data["org_id"], "vil")
        self.assertEqual(data["mode"], "run_daily")


if __name__ == "__main__":
    unittest.main()
