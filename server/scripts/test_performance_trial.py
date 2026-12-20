from dataclasses import replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from performance_trial import Adjustment, AutomaticSession, Sample, automatic_trial


class TrialTests(unittest.TestCase):
    def setUp(self):
        self.on = frozenset([Adjustment.QUEUE_CONTROL])
        self.off = frozenset()
        self.base = Sample("test", self.on, 1000, 940, 3, 8, 32, 32, 96, 96, 0, True)
        self.better = replace(self.base, settings=self.off, tunnel_mbps=950, loaded_ms=7)
        self.calls = []

    def run_sample(self, *rows, automatic=None):
        queue = iter(rows)

        def observe(settings):
            self.calls.append(settings)
            return next(queue)

        return automatic_trial("test", self.on, self.on if automatic is None else automatic, observe)

    def test_cannot_start_removal(self):
        for fields in [dict(tunnel_mbps=930), dict(idle_ms=10), dict(loaded_ms=10),
                       dict(packet_errors=1), dict(loaded_verified=95), dict(direct_mbps=0),
                       dict(idle_sent=0, idle_verified=0), dict(idle_ms=float("nan")),
                       dict(direct_mbps=float("inf")), dict(loaded_ms=True),
                       dict(upload_mbps=950), dict(upload_mbps=950, direct_upload_mbps=1000, upload_loaded_ms=10)]:
            self.calls.clear()
            self.assertEqual(self.run_sample(replace(self.base, **fields)).selected, self.on)
            self.assertEqual(self.calls, [self.on])

    def test_reject_slower_or_higher_delay_or_loss_even_inside_targets(self):
        for fields in [dict(tunnel_mbps=939), dict(direct_mbps=1012), dict(idle_ms=3.01),
                       dict(loaded_ms=8.01), dict(idle_verified=31), dict(packet_errors=1),
                       dict(loaded_sent=32, loaded_verified=32)]:
            self.assertEqual(self.run_sample(self.base, replace(self.better, **fields)).selected, self.on)

    def test_reverse_and_restore(self):
        passed = self.run_sample(self.base, self.better, self.better, self.base)
        self.assertEqual(self.calls, [self.on, self.off, self.off, self.on])
        self.assertEqual(passed.selected, self.off)
        self.assertEqual(self.run_sample(self.base, self.better, replace(self.better, loaded_ms=9), self.base).selected, self.on)
        self.assertEqual(self.run_sample(self.base, automatic=self.off).selected, self.on)

    def test_upload_regression(self):
        base = replace(self.base, upload_mbps=96, direct_upload_mbps=100, upload_loaded_ms=8)
        trial = replace(self.better, upload_mbps=95, direct_upload_mbps=100, upload_loaded_ms=7)
        self.assertEqual(self.run_sample(base, trial).selected, self.on)

    def test_wrong_run_or_missing_proof(self):
        for r in [replace(self.better, path="other"), self.base, replace(self.better, verified=False)]:
            with self.assertRaises(ValueError):
                self.run_sample(self.base, r)

    def test_one_change_and_no_manual_or_protocol_switch(self):
        controls = frozenset(Adjustment)
        seen = []

        def measure(settings):
            seen.append(settings)
            return replace(self.base, settings=settings)

        out = automatic_trial("test", controls, controls, measure)
        self.assertEqual(out.selected, self.off)
        self.assertEqual(len(out.removed), len(controls))
        self.assertEqual(len(seen), 1 + 3 * len(controls))
        for index in range(1, len(seen), 3):
            self.assertEqual(seen[index], seen[index + 1])
            self.assertEqual(len(seen[index + 2] ^ seen[index]), 1)
        with self.assertRaises(ValueError):
            automatic_trial("test", frozenset(["masking"]), frozenset(["masking"]), measure)

    def test_rollback_and_no_duplicate_initial_measurement(self):
        for change in (dict(loaded_ms=8.1), dict(loaded_ms=10), dict(loaded_verified=95),
                       dict(tunnel_mbps=939), dict(packet_errors=1), dict(verified=False)):
            session = AutomaticSession("test", self.on, self.on)
            next_rows = iter((self.better, self.better, self.base))
            events = []
            switch = lambda owner, old, new: events.append((owner, old, new))
            first = session.observe(self.base, lambda options: next(next_rows), switch)
            self.assertEqual(first.selected, self.off)
            self.assertEqual(session.observe(self.better, self.fail, switch).selected, self.off)
            bad = replace(self.better, **change)
            self.assertEqual(session.observe(bad, self.fail, switch).selected, self.on)
            self.assertEqual(events, [("test", self.on, self.off), ("test", self.off, self.on)])

    def test_unqualified_current_skips_probe(self):
        session = AutomaticSession("test", self.on, self.on)
        for change in [dict(tunnel_mbps=930), dict(loaded_ms=10), dict(packet_errors=2)]:
            decision = session.observe(replace(self.base, **change), self.fail, self.fail)
            self.assertEqual(decision.selected, self.on)
        with self.assertRaises(ValueError):
            session.observe(replace(self.base, path="wrong"), self.fail, self.fail)

    def test_control_dip_rechecked_before_probing(self):
        dip = replace(self.base, tunnel_mbps=803.54, direct_mbps=786.01)
        normal = replace(self.base, tunnel_mbps=803.54, direct_mbps=931.22)
        self.assertEqual(self.run_sample(dip, normal).selected, self.on)
        self.assertEqual(self.calls, [self.on, self.on])
        self.assertEqual(self.run_sample(dip, dip).selected, self.on)
        self.assertEqual(self.run_sample(self.base, replace(self.better, direct_mbps=900)).selected, self.on)
        self.assertEqual(self.run_sample(dip, self.base, self.better, self.better, self.base).selected, self.off)

    def test_failed_switch_does_not_adopt(self):
        session = AutomaticSession("test", self.on, self.on)
        queue = iter((self.better, self.better, self.base))
        def refuse(*args):
            raise RuntimeError("stale endpoint")
        with self.assertRaises(RuntimeError):
            session.observe(self.base, lambda settings: next(queue), refuse)
        self.assertEqual(session.selected, self.on)
        self.assertIsNone(session.reference)


if __name__ == "__main__":
    unittest.main()
