import json
import tempfile
import unittest
from collections import defaultdict
from pathlib import Path

from simulator import ALL_LABELS, ATTACK_LABELS, FIELD_ORDER, generate
from simulator.__main__ import main
from simulator.schema import ACTIONS, VALID_FARE_CLASSES


class SimulatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = generate(n_events=10_000, seed=7)

    def test_minimum_size_and_labels(self):
        self.assertGreaterEqual(len(self.events), 10_000)
        labels = {e.label for e in self.events}
        self.assertEqual(labels, set(ALL_LABELS))

    def test_schema_and_ordering(self):
        prev = None
        for e in self.events:
            d = e.to_dict()
            self.assertEqual(tuple(d), FIELD_ORDER)
            self.assertIn(e.action, ACTIONS[e.module])
            if prev:
                self.assertLessEqual(prev, e.timestamp)
            prev = e.timestamp
        self.assertEqual(len({e.event_id for e in self.events}), len(self.events))

    def test_deterministic_for_seed(self):
        a = [e.to_dict() for e in generate(n_events=2_000, seed=99)]
        b = [e.to_dict() for e in generate(n_events=2_000, seed=99)]
        c = [e.to_dict() for e in generate(n_events=2_000, seed=100)]
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_attack_events_have_campaigns(self):
        for e in self.events:
            self.assertEqual(e.label in ATTACK_LABELS, e.campaign_id is not None)

    def test_seat_exhaustion_never_tickets(self):
        bot_pnrs = {e.pnr_ref for e in self.events if e.label == "attack:seat_inventory_exhaustion"}
        tickets = {e.pnr_ref for e in self.events if e.action == "issue_ticket"}
        self.assertFalse(bot_pnrs & tickets)

    def test_tampering_events_are_malformed(self):
        for e in self.events:
            if e.label != "attack:pnr_payload_tampering":
                continue
            legs = e.route.count("-") if e.route else 0
            pnr_ok = len(e.pnr_ref or "") == 6 and (e.pnr_ref or "").isalnum() and e.pnr_ref.isupper()
            self.assertTrue(
                e.fare_class not in VALID_FARE_CLASSES
                or not 1 <= e.pax_count <= 9
                or e.segment_count != legs
                or not pnr_ok
                or e.route.split("-")[0] == e.route.split("-")[-1]
                or "" in e.route.split("-")
                or "XXX" in e.route
                , e)

    def test_normal_traffic_has_valid_payloads(self):
        for e in self.events:
            if e.label == "normal" and e.fare_class is not None:
                self.assertIn(e.fare_class, VALID_FARE_CLASSES)

    def test_replayed_tokens_span_multiple_ips(self):
        ips = defaultdict(set)
        for e in self.events:
            if e.token_id:
                ips[e.token_id].add(e.ip_hash)
        replayed = {e.token_id for e in self.events if e.label == "attack:checkin_replay"}
        self.assertTrue(replayed)
        for tok in replayed:
            self.assertGreater(len(ips[tok]), 1)

    def test_refund_fraud_loops(self):
        per_pnr = defaultdict(int)
        for e in self.events:
            if e.label == "attack:ticket_refund_fraud":
                per_pnr[e.pnr_ref] += 1
        self.assertGreater(max(per_pnr.values()), 4)

    def test_cli_writes_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(main(["--events", "500", "--out", tmp]), 0)
            lines = Path(tmp, "events.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(lines), 500)
            json.loads(lines[0])
            csv_rows = Path(tmp, "events.csv").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(csv_rows), len(lines) + 1)
            summary = json.loads(Path(tmp, "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["total_events"], len(lines))


if __name__ == "__main__":
    unittest.main()
