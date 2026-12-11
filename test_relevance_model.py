import unittest

import openpyxl

from src.relevance_model import MIN_LABELS_PER_CLASS, TRACKER_SHEET, RelevanceModel, normalize_decision
from tests_support import base_record


class RelevanceModelTests(unittest.TestCase):
    def test_requires_minimum_five_selected_and_five_rejected(self):
        rows = [base_record("s%d" % i, review_decision="\u2611 Selected") for i in range(5)]
        rows += [base_record("r%d" % i, review_decision="\u2612 Rejected") for i in range(4)]
        model = RelevanceModel().fit(rows)
        self.assertFalse(model.trained)
        self.assertIsNone(model.predict(base_record("x")))
        self.assertEqual(model.suggestion(None), "")

        rows.append(base_record("r4", review_decision="\u2612 Rejected"))
        model = RelevanceModel().fit(rows)
        self.assertTrue(model.trained)
        self.assertIsNotNone(model.predict(base_record("x")))

    def test_excludes_pending_and_previously_reported_from_training(self):
        rows = [base_record("s%d" % i, review_decision="Selected", advisory_heading="Cisco IOS XR critical RCE") for i in range(MIN_LABELS_PER_CLASS)]
        rows += [base_record("r%d" % i, review_decision="Rejected", advisory_heading="Marketing webinar recap") for i in range(MIN_LABELS_PER_CLASS)]
        rows.append(base_record("p1", review_decision="Pending"))
        rows.append(base_record("pr1", review_decision="Previously Reported"))
        model = RelevanceModel().fit(rows)
        self.assertEqual(model.label_counts["Selected"], 5)
        self.assertEqual(model.label_counts["Rejected"], 5)
        self.assertGreater(model.predict(base_record("q1", advisory_heading="Cisco IOS XR critical RCE")), 0.7)
        self.assertLess(model.predict(base_record("q2", advisory_heading="Marketing webinar recap", matched_app_name="Other")), 0.3)

    def test_suggestions_and_tracker_sheet(self):
        self.assertEqual(RelevanceModel.suggestion(0.85), "Likely relevant")
        self.assertEqual(RelevanceModel.suggestion(0.15), "Likely not relevant")
        self.assertEqual(RelevanceModel.suggestion(0.50), "Needs review")
        self.assertEqual(normalize_decision("\u2611 Selected"), "Selected")
        self.assertEqual(normalize_decision("\u2612 Rejected"), "Rejected")
        self.assertEqual(normalize_decision("Previously Reported"), "Previously Reported")
        self.assertEqual(normalize_decision(""), "Pending")

        rows = [base_record("s%d" % i, review_decision="Selected", advisory_heading="Cisco IOS XR RCE") for i in range(5)]
        rows += [base_record("r%d" % i, review_decision="Rejected", advisory_heading="Unrelated newsletter") for i in range(5)]
        model = RelevanceModel().fit(rows)
        wb = openpyxl.Workbook()
        model.update_tracker_sheet(wb)
        self.assertIn(TRACKER_SHEET, wb.sheetnames)
        ws = wb[TRACKER_SHEET]
        metrics = {ws.cell(row=r, column=1).value: ws.cell(row=r, column=2).value for r in range(2, ws.max_row + 1)}
        self.assertIn("Active", metrics["Model status"])
        self.assertEqual(metrics["Selected labels"], "5")
        self.assertEqual(metrics["Rejected labels"], "5")


if __name__ == "__main__":
    unittest.main()
