import unittest
from datetime import datetime

from src.pipeline import calculate_scan_window, filter_articles_to_window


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


if __name__ == "__main__":
    unittest.main()
