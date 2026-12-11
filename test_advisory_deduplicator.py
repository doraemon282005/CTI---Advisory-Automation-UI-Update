import unittest

from src.advisory_deduplicator import (
    PENDING_DECISION,
    PREVIOUSLY_REPORTED,
    AdvisoryDeduplicator,
    _lifecycle_stages,
    _merge_unique_sentences,
    _versions_overlap,
    split_advisory_cluster,
)
from src.cache_db import AdvisoryCacheDB
from tests_support import base_record, cleanup, make_workspace, ts


def dedup(**kw):
    return AdvisoryDeduplicator(**kw)


class ComparisonTests(unittest.TestCase):
    def test_same_cve_different_sources_merge(self):
        a = base_record("a1", source_name="SecurityWeek", published_timestamp=ts(2026, 11, 24, 9))
        b = base_record("a2", source_name="BleepingComputer", link="https://bc.com/x", severity="HIGH",
                        title="Cisco fixes IOS XR CVE-2026-20001 RCE bug", advisory_heading="Cisco fixes IOS XR CVE-2026-20001 RCE bug",
                        published_timestamp=ts(2026, 11, 24, 11), iocs=["45.77.12.9"])
        out = dedup().deduplicate([b, a])
        self.assertEqual(len(out["records"]), 1)
        merged = out["records"][0]
        self.assertEqual(merged["source_name"], "SecurityWeek, BleepingComputer")
        self.assertEqual(merged["severity"], "CRITICAL")
        self.assertEqual(merged["link"].splitlines(), ["https://example.com/a1", "https://bc.com/x"])
        self.assertEqual(merged["member_article_ids"], ["a1", "a2"])
        self.assertEqual(merged["published_timestamp"], ts(2026, 11, 24, 9))  # earliest kept
        self.assertEqual(len(merged["source_references"]), 2)
        self.assertIn("[BleepingComputer]", merged["source_content"])
        self.assertIn("45.77.12.9", merged["iocs"])
        self.assertIn("Severity differs", merged["summary_conflicts"])

    def test_disjoint_cves_stay_separate(self):
        a = base_record("a1")
        b = base_record("a2", cve_details="CVE-2026-30000", title="Cisco IOS XR flaw CVE-2026-30000", advisory_heading="Cisco IOS XR flaw CVE-2026-30000")
        self.assertEqual(len(dedup().deduplicate([a, b])["records"]), 2)

    def test_canonical_url_duplicate(self):
        a = base_record("a1", link="https://www.site.com/story/?utm_source=rss", cve_details="")
        b = base_record("a2", link="https://site.com/story", cve_details="", matched_app_name="Other App", matched_vendor="")
        label, score, info = dedup()._comparison(a, b)
        self.assertEqual((label, info["rule"]), ("duplicate", "canonical_url"))

    def test_syndicated_copy_detected(self):
        text = ("Researchers detailed a remote code execution chain in Cisco IOS XR routers deployed by carriers. " * 3 +
                "The attack abuses a crafted packet sent to the management interface and requires no credentials. " * 3 +
                "Operators should restrict management access and apply the fixed release as soon as possible. " * 3)
        a = base_record("a1", content=text, cve_details="", title="Cisco router chain", advisory_heading="Cisco router chain")
        b = base_record("a2", content=text + " Reporting by Wire.", cve_details="", link="https://mirror/x",
                        title="Router flaw chain detailed", advisory_heading="Router flaw chain detailed")
        label, _, info = dedup()._comparison(a, b)
        self.assertEqual((label, info["rule"]), ("duplicate", "syndicated_copy"))

    def test_lifecycle_conflict_is_cross_referenced_not_merged(self):
        a = base_record("a1", title="Cisco patches IOS XR flaw CVE-2026-20001", advisory_heading="Cisco patches IOS XR flaw CVE-2026-20001",
                        impact_summary="Patch released.")
        b = base_record("a2", title="Hackers actively exploited CVE-2026-20001 in Cisco IOS XR",
                        advisory_heading="Hackers actively exploited CVE-2026-20001 in Cisco IOS XR", impact_summary="Exploited in the wild.",
                        published_timestamp=ts(2026, 11, 24, 15))
        self.assertEqual(_lifecycle_stages(a), {"patch"})
        self.assertEqual(_lifecycle_stages(b), {"exploitation"})
        calls = []
        adjudicator = lambda x, y: calls.append(1) or {"same_event": True, "confidence": 0.99, "reason": "same cve"}
        out = dedup(adjudicator=adjudicator).deduplicate([a, b])
        self.assertEqual(len(out["records"]), 2)
        self.assertIn("different lifecycle stage", out["records"][1]["duplicate_note"])

    def test_possible_pair_merged_only_above_threshold(self):
        a = base_record("a1", cve_details="", title="Cisco IOS XR memory leak bug in BGP", advisory_heading="Cisco IOS XR memory leak bug in BGP",
                        impact_summary="Memory leak in BGP process of Cisco IOS XR leads to crash.", content="Memory leak bug in IOS XR BGP.",
                        affected_versions="")
        b = base_record("a2", cve_details="", title="IOS XR BGP issue causes router reload", advisory_heading="IOS XR BGP issue causes router reload",
                        impact_summary="A BGP issue in Cisco IOS XR leads to a crash and reload.", content="Router reload issue.",
                        link="https://x/2", affected_versions="")
        label, score, info = dedup()._comparison(a, b)
        self.assertEqual(label, "possible", info)
        low = dedup(adjudicator=lambda x, y: {"same_event": True, "confidence": 0.6, "reason": "unsure"}).deduplicate([dict(a), dict(b)])
        self.assertEqual(len(low["records"]), 2)
        flagged = low["records"][1]
        self.assertEqual((flagged["initial_triage"], flagged["review_decision"]), ("Flagged", PENDING_DECISION))
        self.assertEqual(flagged["duplicate_candidate_ids"], ["a1"])
        self.assertIn("Possible duplicate", flagged["duplicate_note"])
        high = dedup(adjudicator=lambda x, y: {"same_event": True, "confidence": 0.9, "reason": "same"}).deduplicate([dict(a), dict(b)])
        self.assertEqual(len(high["records"]), 1)
        none = dedup(adjudicator=None).deduplicate([dict(a), dict(b)])
        self.assertEqual(none["records"][1]["initial_triage"], "Flagged")

    def test_product_mismatch_without_cves(self):
        a = base_record("a1", cve_details="", matched_app_name="Oracle Database", matched_vendor="Oracle", title="Oracle DB patch", advisory_heading="Oracle DB patch")
        b = base_record("a2", cve_details="", matched_app_name="Apache Kafka", matched_vendor="Apache", title="Kafka patch", advisory_heading="Kafka patch", link="https://k")
        self.assertIsNone(dedup()._comparison(a, b)[0])

    def test_primary_cve_match_with_version_conflict_is_possible(self):
        a = base_record("a1", affected_versions="7.9.1")
        b = base_record("a2", affected_versions="6.5.3", link="https://other")
        label, score, info = dedup()._comparison(a, b)
        self.assertEqual((label, score, info["rule"]), ("possible", 0.75, "primary_cve_conflict"))

    def test_versions_overlap_ignores_cvss_and_percent(self):
        self.assertIsNone(_versions_overlap({"affected_versions": "CVSS 9.8; 45.5%"}, {"affected_versions": "1.2.3"}))
        self.assertTrue(_versions_overlap({"affected_versions": "1.2.3, 2.0.1"}, {"affected_versions": "before 2.0.1"}))

    def test_merge_unique_sentences(self):
        merged = _merge_unique_sentences("The flaw is critical. Patch now.", "The flaw is critical! Attackers exploit it.")
        self.assertEqual(merged, "The flaw is critical. Patch now. Attackers exploit it.")


class PoolTests(unittest.TestCase):
    def setUp(self):
        self.root = make_workspace()
        self.db = AdvisoryCacheDB(str(self.root / "c.db"))

    def tearDown(self):
        self.db.close()
        cleanup(self.root)

    def test_pair_memory_negative_keeps_separate(self):
        self.db.record_pair_decision("a1", "a2", False, "human", "reviewer")
        out = dedup(cache_db=self.db).deduplicate([base_record("a1"), base_record("a2", link="https://b")])
        self.assertEqual(len(out["records"]), 2)

    def test_heuristic_decisions_are_remembered(self):
        dedup(cache_db=self.db).deduplicate([base_record("a1"), base_record("a2", link="https://b")])
        decision = self.db.get_pair_decision("a1", "a2")
        self.assertTrue(decision["same_event"])
        self.assertEqual(decision["decided_by"], "auto")

    def test_dry_run_does_not_persist(self):
        dedup(cache_db=self.db, dry_run=True).deduplicate([base_record("a1"), base_record("a2", link="https://b")])
        self.assertIsNone(self.db.get_pair_decision("a1", "a2"))

    def test_pending_rows_pulled_forward_and_marked(self):
        pending = base_record("old1", workbook_date="2026-11-20", advisory_id="ADV-OLD", review_decision=PENDING_DECISION)
        new = base_record("new1", link="https://new", source_name="NewSource")
        out = dedup().deduplicate([new], pending_records=[pending])
        self.assertEqual(len(out["records"]), 1)
        forward = out["records"][0]
        self.assertEqual(forward["advisory_id"], "ADV-OLD")
        self.assertEqual(forward["member_article_ids"], ["old1", "new1"])
        self.assertEqual(out["previously_reported"][0]["review_decision"], PREVIOUSLY_REPORTED)

    def test_archived_duplicate_suppressed_or_updated(self):
        archived = base_record("arch1", advisory_id="ADV-ARCH", review_decision="\u2611 Selected")
        same = base_record("arch1-copy", link="https://example.com/arch1")
        out = dedup().deduplicate([same], archived_records=[archived])
        self.assertEqual(out["records"], [])
        self.assertEqual(len(out["suppressed"]), 1)
        news = base_record("n2", link="https://new/2", cve_details="CVE-2026-20001, CVE-2026-20002", severity="CRITICAL",
                           title="Cisco IOS XR CVE-2026-20001 and CVE-2026-20002", advisory_heading="Cisco IOS XR CVE-2026-20001 and CVE-2026-20002")
        out = dedup().deduplicate([news], archived_records=[archived])
        self.assertEqual(len(out["records"]), 1)
        update = out["records"][0]
        self.assertTrue(update["is_update_of_archived"])
        self.assertEqual(update["advisory_id"], "ADV-ARCH")
        self.assertIn("New CVEs: CVE-2026-20002", update["update_summary"])
        self.assertEqual(update["review_decision"], PENDING_DECISION)

    def test_route_and_type_escalation_on_merge(self):
        a = base_record("a1", route="vendor", advisory_type="Patching")
        b = base_record("a2", route="telecom", advisory_type="Actionable", link="https://b")
        merged = dedup().deduplicate([a, b])["records"][0]
        self.assertEqual((merged["route"], merged["advisory_type"]), ("telecom", "Actionable"))

    def test_summarizer_runs_on_changed_clusters(self):
        seen = []

        def summarizer(record):
            seen.append(record["article_id"])
            return {"impact_summary": "Merged summary.", "conflicts": ["versions differ"]}
        out = dedup(summarizer=summarizer).deduplicate([base_record("a1"), base_record("a2", link="https://b"), base_record("solo", cve_details="CVE-2026-40000", title="Kafka CVE-2026-40000", advisory_heading="Kafka CVE-2026-40000", matched_app_name="Apache Kafka", matched_vendor="Apache")])
        self.assertEqual(seen, ["a1"])
        self.assertEqual(out["records"][0]["impact_summary"], "Merged summary.")
        self.assertIn("versions differ", out["records"][0]["summary_conflicts"])

    def test_human_same_event_merge(self):
        self.db.record_pair_decision("p1", "p2", True, "human")
        d = dedup(cache_db=self.db)
        merged = d.apply_human_merges([base_record("p1"), base_record("p2", cve_details="", link="https://z", duplicate_note="Possible duplicate")])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["member_article_ids"], ["p1", "p2"])


class SplitTests(unittest.TestCase):
    def test_split_cluster_restores_sources(self):
        merged = dedup().deduplicate([base_record("a1", source_name="One"), base_record("a2", link="https://b", source_name="Two")])["records"][0]
        merged["advisory_id"] = "ADV-CLUSTER"
        parts = split_advisory_cluster(merged)
        self.assertEqual([p["source_name"] for p in parts], ["One", "Two"])
        self.assertEqual(len({p["advisory_id"] for p in parts}), 2)
        for p in parts:
            self.assertEqual(p["review_decision"], PENDING_DECISION)
            self.assertTrue(p["advisory_id"].startswith("ADV-"))
            self.assertEqual(len(p["member_article_ids"]), 1)
            self.assertIn("Keep Separate", p["duplicate_note"])

    def test_single_record_split_is_noop(self):
        self.assertEqual(len(split_advisory_cluster(base_record("x"))), 1)


if __name__ == "__main__":
    unittest.main()
