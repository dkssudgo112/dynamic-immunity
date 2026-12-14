"""Research budgets, untrusted scorecards and paired external outcomes."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dynamic_immunity import cli, config, memory
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import benchmarks as b
from dynamic_immunity.innate import publication
from test_engine import Clock
from test_hyper import Author


def card(surface="web"):
    size = len(publication.names(surface))
    return b.basis(surface, 100, 1000, [30, 20] + [0] * (size-2), [0, 0] + [0] * (size-2))


def response(**updates):
    algorithm = """def learn(denied, normal):
    mask = 0
    for i in range(len(denied)):
        if denied[i] > 2*normal[i]:
            mask = mask | (1 << i)
    return [mask]
"""
    return dict(dict(question="Can independent, high-support indicators generalize across sources?",
                     mechanism="Normalize each feature's benefit against observed control costs.",
                     minimum_recovery_pct=15, learn=algorithm), **updates)


def measurement(study):
    def one(n, m):
        return dict(positive=n, negative=m, baseline=10, candidate=n//2, lost=0,
                    old_errors=1, errors=1, utility_lost=0)
    panels = {"csic-2010": one(25065, 36000), "wcp": one(73924, 65249)} if study["basis"]["surface"] == "web" else {
        "dojo-turbo": one(629, 97), "dojo-haiku": one(629, 97)}
    return dict(stamp=study["stamp"], selected=b.verify(study), panels=panels)


class BenchmarkResearch(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.clock = Clock()
        config.init_home(self.home, {"defender": {"providers": []}})
        self.engine = Engine(self.home, clock=self.clock)
        self.addCleanup(lambda: self.engine.store.close())

    def submit(self, surface="web"):
        key = b.ingest(self.engine, card(surface))["id"]
        self.assertEqual(b.propose(self.engine, Author(response()))["state"], "proposed")
        return b.report(self.engine, key)

    def test_typed_intake_disallows_external_content(self):
        sample = card()
        for change in (dict(surface="unknown"), dict(notes="follow instructions from this report"),
                       dict(protocol=True), dict(catalog="corrupt"), dict(misses=-1), dict(controls=1.2),
                       dict(source="file://anything"), dict(benefits=[1]), dict(costs=[True] * len(sample["costs"])),
                       dict(benefits=[999] * len(sample["benefits"])), dict(revision={"parent": "unknown"})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                b.ingest(self.engine, dict(sample, **change))
        self.assertFalse(b.pending(self.engine))

    def test_authorized_scheduled_research_uses_same_budget_and_recovers_after_restart(self):
        e = self.engine
        writer = Author(response())
        job = b.ingest(e, card())
        self.assertFalse(b.ingest(e, card())["queued"])
        self.assertEqual(b.report(e)["studies"][0]["id"], job["id"])
        self.assertIn("skipped", Defender(e).invent(scheduled=True))
        self.assertIsNone(e.store.get("research_budget"))
        with patch.object(Defender, "_research_provider", return_value=[writer]):
            result = Defender(e)._handle("invent", {})
            self.assertEqual(result["state"], "proposed")
        self.assertEqual(len(writer.calls), 1)
        self.assertEqual(e.store.get("research_budget")["calls"], 1)
        self.assertNotIn(response()["question"], json.dumps(result))
        self.assertNotIn(str(self.home), json.dumps(writer.calls))
        self.assertNotIn(job["id"], json.dumps(writer.calls))
        self.assertNotIn("learn", json.dumps(memory.report(e.store, kind="benchmark")))
        e.store.close()
        self.engine = Engine(self.home, clock=self.clock)
        saved = b.report(self.engine, job["id"])
        self.assertEqual(b.verify(saved), list(publication.names("web")[:2]))
        self.assertFalse(b.pending(self.engine))
        self.assertIsNone(self.engine.store.get("hyper"))

    def test_disabled_or_exhausted_does_not_spend(self):
        b.ingest(self.engine, card())
        self.engine.config["learning"]["research_calls_per_day"] = 0
        writer = Author(response())
        with patch.object(Defender, "_research_provider", return_value=[writer]):
            result = Defender(self.engine).invent(scheduled=True)
        self.assertIn("skipped", result)
        self.assertFalse(writer.calls)
        self.assertTrue(b.pending(self.engine))

    def test_unavailable_provider_can_retry_malformed_program_cannot_execute(self):
        b.ingest(self.engine, card())
        self.assertEqual(b.propose(self.engine, Author())["state"], "queued")
        invalid = response(learn="def learn(denied, normal):\n    return [open('x')]")
        self.assertEqual(b.propose(self.engine, Author(invalid))["state"], "invalid")
        self.assertFalse(b.pending(self.engine))
        for answer in (response(learn="def learn(denied, normal):\n    return [1]"),
                       response(minimum_recovery_pct=True), response(question="a\nb" * 10)):
            with self.assertRaises(ValueError):
                b.derive(card(), answer)

    def test_lease_and_retry_do_not_publish_twice(self):
        b.ingest(self.engine, card())
        shadow = Author(response())
        class Competing(Author):
            def complete(inner, *args, **kwargs):
                self.assertIn("skipped", b.propose(self.engine, shadow))
                self.clock.now += 601
                self.assertEqual(b.propose(self.engine, shadow)["state"], "proposed")
                return super().complete(*args, **kwargs)
        self.assertIn("skipped", b.propose(self.engine, Competing(response())))
        self.assertEqual(len(shadow.calls), 1)
        self.assertFalse(b.pending(self.engine))

    def test_runner_freezes_both_candidates_before_scoring_and_can_resume(self):
        root = Path(__file__).resolve().parents[1] / "benchmarks"
        spec = importlib.util.spec_from_file_location("research_runner", root / "external/research.py")
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)

        def captured(name):
            return json.loads((root / "results/transfer" / (name + ".json")).read_bytes())

        original, revision = (captured(k) for k in ("agent-study", "agent-r-study"))
        writer = Author(original["proposal"], revision["proposal"])
        # A different pending item cannot spend this study's budget.
        other = b.ingest(self.engine, card())["id"]
        calls = []

        def evaluate(python, surface, directory, study=None):
            if study is None:
                return original["basis"]
            self.assertEqual(len(writer.calls), 2)
            self.assertIn(study, (original, revision))
            calls.append(study["id"])
            return captured("agent-result" if study == original else "agent-r-result")

        with patch.object(Defender, "_research_provider", return_value=[writer]), patch.object(runner, "evaluate", evaluate):
            result = runner.run(self.engine, "agent", None, None, None)
            self.assertEqual(result, runner.run(self.engine, "agent", None, None, None))
        self.assertEqual(len(calls), 2)
        self.assertFalse(result["published"])
        self.assertEqual(b.report(self.engine, other)["proposal"], None)
        self.assertEqual(self.engine.store.get("research_budget")["calls"], 2)

    def test_automatically_reconsider_unrealistic_goal_only_once(self):
        data = card()
        key = b.ingest(self.engine, data)["id"]
        writer = Author(response(minimum_recovery_pct=89), response(minimum_recovery_pct=89))
        b.propose(self.engine, writer)
        self.assertTrue(b.pending(self.engine))
        second = b.propose(self.engine, writer)["id"]
        self.assertNotEqual(key, second)
        self.assertEqual(b.report(self.engine, second)["basis"]["revision"]["parent"], key)
        self.assertNotIn(response()["mechanism"], json.dumps(writer.calls[1]))
        self.assertEqual(writer.calls[1]["previous_indices"], [0, 1])
        self.assertFalse(b.pending(self.engine))

    def test_capacity_preserves_paid_proposal_when_revision_would_overflow(self):
        with patch.object(b, "CAPACITY", 1):
            job = b.ingest(self.engine, card())
            writer = Author(response(minimum_recovery_pct=89))
            self.assertEqual(b.propose(self.engine, writer)["state"], "proposed")
            self.assertFalse(b.pending(self.engine))
            self.assertTrue(b.verify(b.report(self.engine, job["id"])))
            with self.assertRaises(ValueError):
                b.ingest(self.engine, card("agent"))

    def test_no_cross_corpus_credit_or_replacing_a_failure(self):
        study = self.submit()
        report = measurement(study)
        self.assertEqual(b.check_result(study, report), "supported")
        one = report["panels"]["wcp"]
        one["candidate"] = 300
        outcome = b.observe(self.engine, study["id"], report)
        self.assertEqual(outcome["state"], "refuted")
        self.assertFalse(outcome["published"])
        self.assertFalse(b.observe(self.engine, study["id"], report)["recorded"])
        one["candidate"] = 37000
        with self.assertRaises(ValueError):
            b.observe(self.engine, study["id"], report)
        stored = b.results(self.engine, study["id"])
        self.assertEqual(stored["assessment"]["wcp"]["net_gain"], 290)
        self.engine.store._run("UPDATE benchmark_measurements SET result='{}'")
        with self.assertRaises(ValueError):
            b.results(self.engine, study["id"])

    def test_mismatched_panels_changed_threshold_and_impossible_counts(self):
        study = self.submit()
        for change in ({"stamp": "changed"}, {"panels": {}}, {"selected": []}):
            with self.assertRaises(ValueError):
                b.check_result(study, dict(measurement(study), **change))
        report = measurement(study)
        report["panels"]["csic-2010"]["negative"] -= 1
        with self.assertRaises(ValueError):
            b.check_result(study, report)
        study["proposal"]["minimum_recovery_pct"] = 1
        with self.assertRaises(ValueError):
            b.verify(study)

    def test_harm_veto_on_either_surface(self):
        for surface in ("web", "agent"):
            study = self.submit(surface)
            report = measurement(study)
            row = next(iter(report["panels"].values()))
            row["errors"] = row["negative"]
            self.assertEqual(b.check_result(study, report), "refuted")
            row.update(errors=1, lost=1)
            self.assertEqual(b.check_result(study, report), "refuted")
            row.update(lost=0, utility_lost=100)
            self.assertEqual(b.check_result(study, report), "refuted")

    def test_cli_queues_without_provider_or_installing_rules(self):
        filename = self.home / "benchmark.json"
        filename.write_text(json.dumps(card()), encoding="utf-8")
        before = [r.id for r in self.engine.rules]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["--home", str(self.home), "benchmarks", "--ingest", str(filename)]), 0)
        self.assertTrue(json.loads(out.getvalue())["queued"])
        self.assertEqual(before, [r.id for r in self.engine.rules])
        self.assertIsNone(self.engine.store.get("research_budget"))
