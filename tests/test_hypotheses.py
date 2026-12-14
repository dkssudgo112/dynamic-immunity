"""A real SQLite home, an accelerated calendar and synthetic examples only."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import cli, config, dreaming, memory
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import evolution, hyper, hypotheses as h, lifecycle
from dynamic_immunity.immune.program import Invalid
from test_engine import Clock
from test_hyper import Author, ledger


def forecast(**updates):
    return dict({"claim": "Necessary conditions improve overlap recall.",
                 "mechanism": "One-feature contrasts distinguish shared constraints.",
                 "metric": "extra_hits", "minimum": 1, "scope": "overlap"}, **updates)


class Studies(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.start = 100 * h.DAY
        self.clock = Clock(self.start)
        config.init_home(self.home, {"defender": {"providers": []}})
        self.e = Engine(self.home, clock=self.clock)
        self.addCleanup(lambda: self.e.store.close())
        self.good = hyper.bootstrap()["champion"]
        self.code = self.good["learn"]

    def reopen(self, day):
        self.e.store.close()
        self.clock.now = self.start + day * h.DAY
        self.e = Engine(self.home, clock=self.clock)

    def register(self, **updates):
        params = dict(prediction=forecast(), baseline=hyper.SEED_LEARN, candidate=self.code,
                      generation=2, basis={}, parent="parent", researcher="researcher")
        return h.register(self.e, **dict(params, **updates))

    def item(self, key):
        return h.report(self.e, key)["hypotheses"][0]

    def test_registered_before_first_candidate_grade_and_no_prose_in_next_prompt(self):
        self.e.store.put("hyper", {})
        self.e.config["learning"]["contracts"] = [ledger()]
        memory.record(self.e, "research", "site-name", "regression", selection=[1, 0, 0, 3, 2, 0, 2],
                      note="private information")
        original = hyper.grade
        checked = []

        def grade(code, tasks):
            if code == self.code:
                checked.append(self.e.store._all("SELECT verdict FROM hypotheses")[0]["verdict"])
            return original(code, tasks)

        writer = Author(dict(self.good, hypothesis=forecast()))
        with patch.object(hyper, "grade", side_effect=grade):
            result = hyper.train(self.e, writer)
        self.assertEqual(checked[0], "pending")
        key = result["children"][0]["hypothesis"]
        self.assertEqual(self.item(key)["days"], [0])
        self.assertTrue(result["learner_promoted"])
        self.assertEqual(writer.calls[0]["feedback"]["experience"]["misses"]["context"], 2)
        future = Author()
        hyper.train(self.e, future)
        self.assertEqual(future.calls[0]["feedback"]["experience"]["prior_predictions"][0]["verdict"], "promising")
        for phrase in ("ledger", "private information", "site-name", key, forecast()["claim"], forecast()["mechanism"]):
            self.assertNotIn(phrase, json.dumps(future.calls))
        self.assertNotIn(forecast()["claim"], json.dumps(memory.report(self.e.store)))

    def test_calendar_survives_restart_program_churn_and_a_year(self):
        key = self.register()
        for day in h.WINDOWS:
            self.reopen(day)
            self.e.store.put("hyper", {})  # lose the short archive
            self.assertEqual(len(h.run(self.e)["updated"]), 1)
            self.assertEqual(h.run(self.e)["updated"], [])
            self.assertEqual(self.item(key)["verdict"], "supported" if day >= 30 else "promising")
        item = self.item(key)
        self.assertEqual(item["days"], list(h.WINDOWS))
        self.assertEqual(len({c["panel"] for c in item["checks"]}), len(h.WINDOWS))
        self.assertEqual(item["proposal"]["candidate"], self.code)
        self.assertIsNone(item["due"])
        self.assertEqual(item["activated"], 0)
        self.assertEqual(self.e.store.get("hyper"), {})
        self.reopen(370)
        memory.prune(self.e)
        self.assertEqual(self.item(key)["days"], list(h.WINDOWS))
        self.reopen(731)
        memory.prune(self.e)
        self.assertFalse(h.report(self.e)["hypotheses"])
        self.assertFalse(self.e.store._all("SELECT 1 FROM hypothesis_checks"))

    def test_no_backfill_and_no_provider_on_timer(self):
        key = self.register()
        self.reopen(5)
        with patch.object(evolution, "run", return_value={}):
            report = Defender(self.e)._handle("evolve", {})
        self.assertFalse(report["hypotheses"]["updated"][0]["measured"])
        self.assertEqual(self.item(key)["missed"], [0, 1])
        self.reopen(7)
        h.run(self.e)
        self.reopen(4)
        self.assertEqual(h.run(self.e)["updated"], [])
        self.reopen(367)
        h.run(self.e)
        self.assertEqual(self.item(key)["days"], [7])
        self.assertEqual(self.item(key)["verdict"], "inconclusive")
        self.assertIsNone(self.e.store.get("research_budget"))

    def test_live_route_cannot_skip_preregistration(self):
        self.e.store.put("hyper", {})
        with patch.object(Defender, "_research_provider", return_value=[Author(self.good)]):
            result = Defender(self.e).invent()
        self.assertFalse(result["learner_promoted"])
        self.assertTrue(result["children"][0]["forecast_missing"])
        self.assertFalse(h.report(self.e)["hypotheses"])

    def test_evidence_links_are_local_and_a_malformed_history_is_skipped(self):
        prior = self.register()
        h.run(self.e)
        self.e.store._run("INSERT INTO memory_journal VALUES(NULL,1,'research','bad','valid','{')")
        writer = Author(dict(hyper.SEED, hypothesis=forecast()))
        record = hyper.train(self.e, writer)
        followup = self.item(record["children"][0]["hypothesis"])
        self.assertEqual(followup["proposal"]["basis"]["references"], [prior])
        self.assertNotIn(prior, json.dumps(writer.calls))

    def test_late_failure_is_sticky_and_dreams_use_each_fresh_measurement(self):
        key = self.register()
        for day in (0, 1, 7, 30):
            self.reopen(day)
            h.run(self.e)
        self.assertEqual(self.item(key)["verdict"], "supported")
        self.reopen(90)
        evidence = h.measure(self.item(key)["proposal"], 90, [])
        with patch.object(h, "measure", return_value=dict(evidence, passed=False, lost=1)):
            h.run(self.e)
        self.assertEqual(self.item(key)["verdict"], "refuted")
        votes = dreaming.light(self.e.store, int(self.clock() / h.DAY) + 1)[1]
        self.assertTrue(votes["transfer"][190]["learner"])
        self.reopen(180)
        h.run(self.e)
        self.assertEqual(self.item(key)["verdict"], "refuted")
        self.assertTrue(self.item(key)["checks"][-1]["passed"])
        votes = dreaming.light(self.e.store, int(self.clock() / h.DAY) + 1)[1]
        self.assertFalse(votes["transfer"][280]["learner"])

    def test_month_one_cannot_stand_in_for_the_end_of_the_year(self):
        key = self.register()
        for day in (0, 1, 7, 30):
            self.reopen(day)
            h.run(self.e)
        self.assertEqual(self.item(key)["verdict"], "supported")
        self.reopen(367)
        h.run(self.e)
        self.assertEqual(self.item(key)["verdict"], "inconclusive")
        self.assertEqual(self.item(key)["missed"], [90, 180, 365])

    def test_operator_withdrawal_cancels_replay_even_if_revocation_cache_rolls_over(self):
        key = self.register()
        h.run(self.e)
        learner = self.item(key)["learner"]
        with self.e.store.atomic():
            h.field(self.e, learner, "active")
        lifecycle._withdraw_search(self.e, {"rule": {"_author_code": learner}, "id": "test"})
        self.e.store.put("hyper_revoked", [])
        self.reopen(30)
        self.assertFalse(h.run(self.e)["updated"])
        item = self.item(key)
        self.assertEqual((item["verdict"], item["activated"], item["days"]), ("withdrawn", 1, [0]))
        self.assertIsNone(item["due"])
        self.assertIsNone(hyper.current(self.e))

    def test_oldest_overdue_and_stable_pagination(self):
        keys = [self.register(candidate=self.code + "\n    n=" + str(i)) for i in range(3)]
        self.reopen(3)
        self.assertEqual(Defender(self.e).status()["hypotheses"]["overdue_days"], 3)
        page = h.report(self.e, limit=2)
        older = h.report(self.e, before=page["next_before"])
        self.assertEqual([i["id"] for i in page["hypotheses"] + older["hypotheses"]], keys[::-1])

    def test_corruption_is_not_positive_memory(self):
        key = self.register()
        h.run(self.e)
        self.e.store._run("DELETE FROM hypothesis_checks")
        self.assertEqual(self.item(key)["verdict"], "invalid")
        self.reopen(1)
        with patch.object(h, "measure", side_effect=AssertionError):
            self.assertEqual(h.run(self.e)["updated"][0]["state"], "invalid")
        self.assertFalse(h.experience(self.e)["prior_predictions"])

    def test_changed_text_is_never_executed_or_shared(self):
        key = self.register()
        body = self.item(key)["proposal"]
        body["candidate"] = "untrusted source"
        self.e.store._run("UPDATE hypotheses SET proposal=?", (json.dumps(body),))
        with patch.object(h, "measure", side_effect=AssertionError):
            h.run(self.e)
        self.assertEqual(self.item(key)["verdict"], "invalid")
        self.assertFalse(h.experience(self.e)["prior_predictions"])

    def test_malformed_bets_and_duplicate_code_never_count(self):
        for bad in (forecast(minimum=True), forecast(extra="field"), forecast(minimum=-1),
                    forecast(metric="arbitrary"), forecast(scope="unknown"), forecast(claim="x" * 321),
                    forecast(mechanism="control\ncharacters inside this string")):
            with self.subTest(bad=bad), self.assertRaises(Invalid):
                self.register(prediction=bad)
        with self.assertRaises(Invalid):
            self.register(candidate=hyper.SEED_LEARN)
        self.register()
        with self.assertRaises(Invalid):
            self.register(candidate=self.code + "\n# rephrased", prediction=forecast(minimum=2))
        with patch.object(h, "CAPACITY", 1), self.assertRaises(Invalid):
            self.register(candidate=self.code + "\n    pass")
        self.assertEqual(h.report(self.e)["due"], 1)
        self.e.config["learning"]["authored"] = False
        self.assertIn("skipped", h.run(self.e))

    def test_two_workers_publish_one_observation(self):
        key = self.register()
        peer = Engine(self.home, clock=self.clock)
        self.addCleanup(peer.store.close)
        measure = h.measure

        def competing(*args):
            with patch.object(h, "measure", measure):
                h.run(peer)
            return measure(*args)

        with patch.object(h, "measure", side_effect=competing):
            self.assertFalse(h.run(self.e)["updated"])
        self.assertEqual(self.item(key)["days"], [0])
        self.assertEqual(len(memory.report(self.e.store, kind="hypothesis")["entries"]), 2)

    def test_operator_contract_regression_overrides_speed(self):
        candidate = self.code.replace("    clauses=[]", "    if len(denied)>12:\n        return []\n    clauses=[]")
        baseline = self.code.replace("    clauses=[]", "    for i in range(190):\n        n=i*i+i\n    clauses=[]")
        key = self.register(baseline=baseline, candidate=candidate,
                            prediction=forecast(scope="all", metric="steps_saved_pct", minimum=10))
        self.e.config["learning"]["contracts"] = [ledger()]
        h.run(self.e)
        item = self.item(key)
        self.assertGreaterEqual(item["checks"][0]["steps_saved_pct"], 10)
        self.assertEqual(item["checks"][0]["forgotten"], 1)
        self.assertEqual(item["verdict"], "refuted")

    def test_inspection_needs_no_engine_and_performs_no_write(self):
        key = self.register()
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch.object(cli, "_engine", side_effect=AssertionError):
            self.assertEqual(cli.main(["--home", str(self.home), "hypotheses", "--show", key]), 0)
        self.assertEqual(json.loads(output.getvalue())["hypotheses"][0]["days"], [])
        self.assertEqual(h.report(self.e)["due"], 1)
