import sqlite3
import unittest

from src.cache_db import AdvisoryCacheDB
from tests_support import cleanup, make_workspace


class CacheDBTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.db = AdvisoryCacheDB(str(self.root / "nested" / "dir" / "cache.db"))

    def tearDown(self):
        self.db.close()
        cleanup(self.root)

    def test_creates_parent_dirs_and_uses_wal(self):
        self.assertTrue((self.root / "nested" / "dir" / "cache.db").exists())
        mode = self.db.conn.execute("PRAGMA journal_mode;").fetchone()[0]
        self.assertEqual(mode.lower(), "wal")
        self.assertEqual(self.db.conn.execute("PRAGMA busy_timeout;").fetchone()[0], 5000)
        tables = {r[0] for r in self.db.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"processed_advisories", "pair_decisions", "sent_ledger"} <= tables)

    def test_seen_and_stats(self):
        self.assertFalse(self.db.is_seen("a"))
        self.db.mark_seen("a", "t", "s", "app", "HIGH", 100)
        self.db.mark_seen("b", "t", "s", "app", "HIGH", 100)
        self.db.mark_seen("c", "t", "s", "app", "LOW", 100)
        self.db.mark_seen("a", "t2", "s", "app", "CRITICAL", 200)  # INSERT OR REPLACE
        self.assertTrue(self.db.is_seen("a"))
        stats = self.db.get_stats()
        self.assertEqual(stats["total_tracked"], 3)
        self.assertEqual(stats["by_severity"], {"CRITICAL": 1, "HIGH": 1, "LOW": 1})

    def test_delete_seen_removes_only_selected_articles(self):
        for article_id in ("a", "b", "c"):
            self.db.mark_seen(article_id, article_id, "source", "", "HIGH")
        self.db.record_pair_decision("a", "b", False, "human", "Keep Separate")

        self.assertEqual(self.db.delete_seen(["a", "a", "missing", None]), 1)
        self.assertFalse(self.db.is_seen("a"))
        self.assertTrue(self.db.is_seen("b"))
        self.assertTrue(self.db.is_seen("c"))
        self.assertEqual(self.db.get_pair_decision("a", "b")["decided_by"], "human")

    def test_pair_ids_validation_and_sorting(self):
        self.assertEqual(AdvisoryCacheDB._pair_ids("z", "a"), ("a", "z"))
        for left, right in (("", "a"), ("a", ""), ("a", "a"), (None, "b"), ("  ", "b")):
            with self.assertRaises(ValueError):
                AdvisoryCacheDB._pair_ids(left, right)

    def test_record_pair_decision_upserts(self):
        self.db.record_pair_decision("b", "a", True, "auto", "first", 0.9)
        self.db.record_pair_decision("a", "b", False, "auto", "second", 0.4)
        decisions = self.db.get_pair_decisions()
        self.assertEqual(list(decisions), [("a", "b")])
        self.assertFalse(decisions[("a", "b")]["same_event"])
        self.assertEqual(decisions[("a", "b")]["reason"], "second")
        with self.assertRaises(ValueError):
            self.db.record_pair_decision("a", "b", True, "robot")

    def test_human_decision_not_overwritten_by_auto(self):
        self.db.record_pair_decision("a", "b", False, "human", "reviewer")
        self.db.record_pair_decision("a", "b", True, "auto", "model", 0.99)
        d = self.db.get_pair_decision("b", "a")
        self.assertEqual((d["decided_by"], d["same_event"]), ("human", False))
        self.db.record_pair_decision("a", "b", True, "human", "reviewer changed mind")
        self.assertTrue(self.db.get_pair_decision("a", "b")["same_event"])

    def test_prune_only_stale_auto_rows(self):
        self.db.record_pair_decision("a", "b", True, "auto")
        self.db.record_pair_decision("c", "d", True, "human")
        self.db.record_pair_decision("e", "f", True, "auto")
        self.db.conn.execute("UPDATE pair_decisions SET decided_at = datetime('now', '-120 days') WHERE article_id_low IN ('a', 'c')")
        self.db.conn.commit()
        self.assertEqual(self.db.prune_stale_pair_decisions(90), 1)
        self.assertEqual(set(self.db.get_pair_decisions()), {("c", "d"), ("e", "f")})
        for bad in (0, -1, True, 1.5, "10"):
            with self.assertRaises(ValueError):
                self.db.prune_stale_pair_decisions(bad)

    def test_sent_ledger(self):
        self.assertTrue(self.db.record_sent("ADV-1", "telecom", "2026-11-25T10:00", "h1"))
        self.assertFalse(self.db.record_sent("ADV-1", "telecom", "2026-11-25T11:00", "h1"))
        self.assertTrue(self.db.record_sent("ADV-1", "telecom", "2026-11-26T10:00", "h2"))
        self.assertTrue(self.db.has_sent_content("ADV-1", "telecom", "h1"))
        self.assertFalse(self.db.has_sent_content("ADV-1", "vendor", "h1"))
        self.assertEqual([r["content_hash"] for r in self.db.get_sent_ledger("ADV-1")], ["h1", "h2"])

    def test_check_constraint_enforced(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.conn.execute("INSERT INTO pair_decisions (article_id_low, article_id_high, same_event, decided_by) VALUES ('x','y',2,'auto')")


if __name__ == "__main__":
    unittest.main()
