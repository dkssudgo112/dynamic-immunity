"""Offline service telemetry. A timeout alone is never a confirmed policy result."""

import json
import unittest
from contextlib import closing
from unittest.mock import patch

from dynamic_immunity.store import Store
from scripts import field_service as service


class ProbeEvidence(unittest.TestCase):
    def test_paired_outcomes_do_not_credit_timeouts_or_net_away_losses(self):
        rows = [(None, restricted) for restricted in [True, True, False, False, True, False]]
        self.assertEqual(
            service._difference("DAAD?D", "ADDAA?", rows),
            {"extra": 1, "lost": 1, "new_normal_errors": 1, "restored_normal": 1, "unknown": 2},
        )
        self.assertEqual(
            service._counts("DDAADA", "ADDA??"),
            {"tp": 1, "fp": 1, "tn": 1, "fn": 1, "unknown": 2},
        )

    def test_history_never_bridges_a_gap_or_a_different_control(self):
        n = len(service._trial_cases()["unseen"])

        def row(generation, fixture="v1", control="A"):
            return {"generation": generation, "fixture": fixture,
                    "results": {"unseen": {"fixed": control * n, "authored": "D" * n}}}

        with closing(Store(":memory:")) as db:
            for trial in (row(1), row(2), row(2), row(4), row(5, "v2"), row(6, "v2", "D")):
                service._record_trial(db, trial)
            history = db.get(service.PAIRED)
            self.assertEqual([h["generation"] for h in history], [1, 2, 4, 5, 6])
            self.assertEqual(
                ["since_previous" in h["results"]["unseen"] for h in history],
                [False, True, False, False, False],
            )
            with patch.object(service, "HISTORY", 2):
                service._record_trial(db, row(7))
            self.assertEqual([h["generation"] for h in db.get(service.PAIRED)], [6, 7])

    def call(self, status, body=b'{"units": 3}', fault=None):
        with patch.object(service.http.client, "HTTPConnection") as client:
            instance = client.return_value
            response = instance.getresponse.return_value
            response.status = status
            response.read.return_value = body
            if fault:
                getattr(
                    instance if fault != "read" else response, fault
                ).side_effect = TimeoutError()
            code, seconds, reason = service.probe(1, service.NORMAL[0], "192.0.2.2")
            self.assertGreaterEqual(seconds, 0)
            instance.close.assert_called_once_with()
            return code, reason

    def test_distinct_failures_and_deadlines(self):
        for stage, expected in (
            ("request", "connect_timeout"),
            ("getresponse", "headers_timeout"),
            ("read", "body_timeout"),
        ):
            self.assertEqual(self.call(403, fault=stage), (0, expected))
        self.assertEqual(self.call(200, b"?"), (0, "decode_error"))
        self.assertEqual(self.call(200, b'{"units":9}'), (502, "wrong_result"))
        self.assertEqual(self.call(502), (502, "bad_gateway"))
        self.assertEqual(self.call(504), (504, "gateway_timeout"))
        self.assertEqual(self.call(403), (403, "denied"))
        self.assertEqual(self.call(200), (200, "served"))

    def test_counters_survive_restart_and_keep_original_denominators(self):
        state = {}
        for n, code, reason, result in [
            (True, 403, "denied", "failed"),
            (True, 0, "headers_timeout", "failed"),
            (False, 0, "headers_timeout", "unknown"),
            (False, 200, "served", "failed"),
            (False, 403, "denied", "ok"),
        ]:
            self.assertEqual(service.record_probe(state, 1, n, code, reason), result)
            state = json.loads(json.dumps(state))
        self.assertEqual(state["0"]["normal"], {"denied": 1, "headers_timeout": 1})
        self.assertEqual(
            state["0"]["restricted"], {"denied": 1, "served": 1, "headers_timeout": 1}
        )
        service.record_probe(state, 365 * 86400, True, 200, "served")
        self.assertIn("0", state)
        service.record_probe(state, 366 * 86400, True, 200, "served")
        self.assertEqual(set(state), {"365", "366"})
