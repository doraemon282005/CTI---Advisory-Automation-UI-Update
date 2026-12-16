import unittest
from datetime import datetime

from src.pipeline import AdvisoryPipeline, build_arg_parser, calculate_scan_window, filter_articles_to_window
from tests_support import FakeInoreader, article, cleanup, make_workspace, setup_workspace, ts


class ScanWindowTests(unittest.TestCase):
    def test_default_window_is_previous_local_calendar_day(self):
        start, end = calculate_scan_window(24, datetime(2026, 11, 25, 5, 0, 12))
        self.assertEqual(end, datetime(2026, 11, 25, 0, 0, 0))
        self.assertEqual(start, datetime(2026, 11, 24, 0, 0, 0))

    def test_custom_hours_extend_backwards_from_midnight(self):
        start, end = calculate_scan_window(72, datetime(2026, 11, 25, 23, 59))
        self.assertEqual(end, datetime(2026, 11, 25))
        self.assertEqual(start, datetime(2026, 11, 22))

    def test_run_just_after_midnight(self):
        start, end = calculate_scan_window(24, datetime(2026, 1, 1, 0, 0, 1))
        self.assertEqual((start, end), (datetime(2025, 12, 31), datetime(2026, 1, 1)))

    def test_filter_uses_scan_timestamp_with_half_open_interval(self):
        start, end = datetime(2026, 11, 24), datetime(2026, 11, 25)
        articles = [
            {"id": "before", "scan_timestamp": start.timestamp() - 1},
            {"id": "start", "scan_timestamp": start.timestamp()},
            {"id": "inside", "scan_timestamp": start.timestamp() + 3600, "published_timestamp": 1},
            {"id": "end", "scan_timestamp": end.timestamp()},
            {"id": "fallback", "published_timestamp": start.timestamp() + 10},
        ]
        kept = [a["id"] for a in filter_articles_to_window(articles, start, end)]
        self.assertEqual(kept, ["start", "inside", "fallback"])

    def test_run_daily_defaults_to_rolling_24h_from_exact_moment(self):
        root = make_workspace()
        try:
            cfg = setup_workspace(root)
            now = datetime(2026, 12, 16, 14, 30, 0)
            items = [
                # Too old (25h ago) -> excluded
                article("old25", "Cisco IOS XR CVE-2026-9001", "CVE-2026-9001 remote code execution.", ts(2026, 12, 15, 13, 29)),
                # Yesterday afternoon (23h ago) -> included
                article("y23", "Cisco IOS XR CVE-2026-9002", "CVE-2026-9002 remote code execution.", ts(2026, 12, 15, 15, 30)),
                # Same calendar day before run moment (11:00 today) -> included!
                article("today11", "F5 BIG-IP CVE-2026-9003", "F5 BIG-IP flaw CVE-2026-9003 patched.", ts(2026, 12, 16, 11, 0)),
                # Exact run moment (14:30 today) -> included!
                article("exact_now", "Apache Kafka CVE-2026-9004", "Apache Kafka flaw CVE-2026-9004 fixed.", ts(2026, 12, 16, 14, 30)),
            ]
            pipe = AdvisoryPipeline(cfg, inoreader=FakeInoreader(items), now=now, offline=True, close_excel=False)
            try:
                summary = pipe.run_daily()
            finally:
                pipe.cache_db.close()
            self.assertEqual(summary["in_window"], 3)
            self.assertEqual(summary["window"][0], datetime(2026, 12, 15, 14, 30, 0).isoformat())
            self.assertEqual(summary["window"][1], now.isoformat())
            parser = build_arg_parser()
            self.assertFalse(parser.parse_args(["--hours", "24"]).midnight)
            self.assertTrue(parser.parse_args(["--midnight"]).midnight)
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
