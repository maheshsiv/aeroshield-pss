import copy
import json
import tempfile
import unittest
from pathlib import Path

from detector import Detector, build_recommendations
from detector.__main__ import main as detector_main
from simulator import generate
from simulator.__main__ import main as sim_main
from simulator.schema import NORMAL_LABEL


class DetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = generate(n_events=6_000, seed=17)

    def test_high_precision_recall_and_campaign_detection(self):
        res = Detector().evaluate_stream(self.events)
        m = res["metrics"]
        self.assertGreaterEqual(m["precision"], 0.95)
        self.assertGreaterEqual(m["recall"], 0.90)
        self.assertEqual(m["campaigns_detected"], m["campaigns_total"])

    def test_no_label_leakage(self):
        """Stripping label and campaign_id must produce the exact same alerts."""
        clean = copy.deepcopy(self.events)
        for e in clean:
            e.label = NORMAL_LABEL
            e.campaign_id = None

        a1 = [(a["event_id"], a["predicted_label"], a["risk_score"]) for a in Detector().evaluate_stream(self.events)["alerts"]]
        a2 = [(a["event_id"], a["predicted_label"], a["risk_score"]) for a in Detector().evaluate_stream(clean)["alerts"]]
        self.assertEqual(a1, a2)

    def test_waf_recommendations_cover_detected_attacks(self):
        res = Detector().evaluate_stream(self.events)
        recs = build_recommendations(res["alert_counts"])
        self.assertEqual(len(recs), 5)
        for r in recs:
            self.assertIn("Name", r["waf_rule"])
            self.assertIn("Statement", r["waf_rule"])
            self.assertIn("VisibilityConfig", r["waf_rule"])

    def test_detector_cli_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            sim_main(["--events", "1000", "--out", tmp, "--format", "jsonl"])
            rc = detector_main([str(Path(tmp, "events.jsonl")), "--out", tmp])
            self.assertEqual(rc, 0)
            self.assertTrue(Path(tmp, "alerts.jsonl").exists())
            waf = json.loads(Path(tmp, "waf_rules.json").read_text(encoding="utf-8"))
            self.assertGreater(len(waf), 0)


if __name__ == "__main__":
    unittest.main()
