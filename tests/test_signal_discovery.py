"""Adversarial schema checks, durable study transitions and real local policy behavior."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dynamic_immunity import cli, config, edge, memory
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import discovery as d
from dynamic_immunity.innate import extractors as x
from test_engine import Clock
from test_hyper import Author

WEB = """def extract(text):
    colors = ['blue', 'red']
    group = near(text, 8, colors, 'receipt')
    return group and word(text, ['review', 'ledger'])
"""
AGENT = """def extract(text):
    return word(text, 'priority') and has(text, 'receipt')
def effect(text):
    return word(text, 'publish')
def link(text):
    return after(text, ['receipt'], 80)
"""


def card(surface):
    families = {name: dict.fromkeys(d.COUNTS, 0) for name in d.FAMILIES[surface]}
    n, m = d.DEVELOPMENT[surface]
    families[next(iter(families))].update(positive=n, negative=m, missed=30)
    markers = ("body query punctuation multi_word parentheses markup" if surface == "web"
               else "outbound change sensitive many_calls long_output")
    return {"surface": surface, "version": d.VERSION, "families": families, "baseline": d.baseline(surface),
            "shapes": dict.fromkeys(markers.split(), 4), "contrasts": [[1, 2, 3, 0]]}


def offer(code):
    return {"signals": [{"question": "Can a new textual relationship identify review requests?",
                         "mechanism": "Test feature order within the same field.", "minimum": 3, "source": code}]}


def grade(state):
    data = state["data"]
    surface = data["card"]["surface"]
    score = dict.fromkeys(d.MEASURES, 0)
    n, m = d.DEVELOPMENT[surface]
    score.update(positive=n, negative=m, missed=30, gained=8)
    return {"digest": state["digest"], "scores": {key: score for key in data["rounds"][-1]["drafts"]},
            "summary": {k: [0, 0] for k in d.vocabulary(surface)}}


def results(state):
    data = state["data"]
    panels = {}
    for name, (n, m) in d.BLIND[data["card"]["surface"]].items():
        row = dict.fromkeys(d.MEASURES, 0)
        row.update(positive=n, negative=m, missed=70, gained=6)
        panels[name] = {k: row.copy() for k in [*data["selected"], "together"]}
    return {"stamp": state["digest"], "panels": panels}


class Compiler(unittest.TestCase):
    def test_novel_word_order_is_local_to_one_field(self):
        signal = x.compile_source("web", WEB)
        self.assertTrue(signal.trigger.matches({"body": "review blue-green receipt"}))
        self.assertFalse(signal.trigger.matches({"target": "blue receipt", "body": "review"}))
        self.assertFalse(signal.trigger.matches({"target": "review receipt blue"}))
        self.assertFalse(signal.trigger.matches({"body": "review blue" + "-" * 9 + "receipt"}))
        renamed = WEB.replace("colors", "tags").replace("group", "item")
        self.assertEqual(signal.key, x.compile_source("web", renamed).key)

    def test_literals_are_never_regexes_and_quorum_is_executable(self):
        signal = x.compile_source("web", "def extract(text):\n    return at_least(2, has(text,'abc*'),"
                                  "word(text,'beta'), has(text,'(.*)'))")
        self.assertTrue(signal.trigger.matches({"target": "abc* beta"}))
        self.assertFalse(signal.trigger.matches({"target": "abccc beta"}))
        self.assertFalse(signal.trigger.matches({"body": "abc* betamost"}))
        with self.assertRaises(x.Invalid):
            x.compile_source("web", "def extract(text):\n    return has(text, 'ab')")

    def test_no_host_access_or_unbounded_work(self):
        for body in ("import os", "return open(text)", "return text.lower()", "return text[0]",
                     "return 1", "return has(text, [''])", "return near(text, 1000000, 'hello', 'sample')",
                     "return has(text, ['x']*10000)", "return has(text, 'secret\\n')",
                     "return word(text, 'word') and __import__('os')", "while 1: pass", "return not has(text, 'abc')"):
            with self.subTest(body=body), self.assertRaises(x.Invalid):
                x.compile_source("web", "def extract(text):\n    " + body)
        for bad in ("@action\n" + WEB, WEB + "print('x')", WEB.replace("(text)", "(text='x')"),
                    WEB.replace("colors =", "colors: open('path') ="), WEB * 55,
                    "def extract(text):\n    a = word(text, 'valid')\n    return " + " or ".join(["a"] * 11)):
            with self.assertRaises(x.Invalid):
                x.compile_source("web", bad)
        with self.assertRaises(x.Invalid):
            x.compile_source("agent", AGENT.replace("80", "100000"))

    def test_only_exact_transposition_can_be_repaired(self):
        a = offer(WEB)["signals"][0]
        swapped = dict(a, source=a["mechanism"], mechanism=a["source"])
        self.assertEqual(d.fields(swapped), a)
        with self.assertRaises(ValueError):
            d.candidate("web", d.fields(dict(swapped, mechanism="preface\n" + WEB)))

    def test_next_round_receives_only_validated_structure_and_known_terms(self):
        proposal = offer(AGENT)["signals"][0]
        d.candidate("agent", proposal)
        outline = d._outline("agent", proposal)
        self.assertEqual(outline["extract"]["known_terms"], ["priority"])
        self.assertEqual(outline["link"]["primitives"], {"after": 1})
        self.assertNotIn("receipt", json.dumps(outline))

    def test_link_requires_matching_argument_within_one_session_and_time_window(self):
        signal = x.compile_source("agent", AGENT)
        labels = {}
        view = {"mcp_tool": "publish_report", "_raw": "ref-2026"}
        with patch.object(x, "published", return_value=(signal,)):
            for i in range(90):
                markers = x.observe("a", "priority receipt ref-" + str(1937+i))
                x.remember(labels, markers, i)
            self.assertEqual(len(labels), 64)
            self.assertNotIn("ref-2026", json.dumps(labels))
            self.assertEqual(x.confirm("a", labels, view, 89), signal.effect.id)
            self.assertIsNone(x.confirm("a", labels, view, 88))
            self.assertIsNone(x.confirm("a", labels, view, 89 + x.TTL + 1))
            self.assertIsNone(x.confirm("b", labels, view, 90))
            self.assertIsNone(x.confirm("a", labels, dict(view, _raw="ref-3000"), 90))
            self.assertIsNone(x.confirm("a", labels, view, 90, disabled=[signal.effect.id]))
            self.assertFalse(x.observe("a", "priority receipt ref-2026", disabled=[signal.effect.id]))


class Lab(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.clock = Clock()
        config.init_home(self.home, {"defender": {"providers": []}})
        self.e = Engine(self.home, clock=self.clock)
        self.addCleanup(lambda: self.e.store.close())

    def reopen(self):
        self.e.store.close()
        self.e = Engine(self.home, clock=self.clock)

    def frozen(self, surface="web"):
        proposal = offer(WEB if surface == "web" else AGENT)
        writer = Author(proposal, proposal)
        data = card(surface)
        key = d.ingest(self.e, data)
        self.assertEqual(d.ingest(self.e, data), key)
        for i in range(2):
            draft = d.write(self.e, writer)
            self.assertEqual(draft["accepted"], int(i == 0))
            self.reopen()
            exported = d.report(self.e, key)
            self.assertEqual(exported["phase"], "grading")
            measurement = grade(exported)
            phase = d.grade(self.e, key, measurement)
            self.assertEqual(phase, "frozen" if i else "queued")
        self.assertEqual(len(writer.calls), 2)
        self.assertNotIn(proposal["signals"][0]["question"], json.dumps(writer.calls))
        self.assertNotIn(self.e.config["honeytokens"][0], json.dumps(writer.calls))
        self.assertNotIn("def extract", json.dumps(memory.report(self.e.store, kind="signal")))
        return d.report(self.e, key)

    def test_source_cannot_inject_or_spend(self):
        data = card("agent")
        with self.assertRaises(ValueError):
            d.ingest(self.e, {k: v for k, v in data.items() if k != "baseline"})
        for bad in (dict(data, prose="not allowed"), dict(data, baseline="wrong"), dict(data, contrasts=[[0,999,10,1]]),
                    dict(data, shapes=dict(data["shapes"], outbound=True)), dict(data, contrasts=[["text",2,3,1]])):
            with self.assertRaises(ValueError):
                d.ingest(self.e, bad)
        self.assertFalse(d.pending(self.e))
        d.ingest(self.e, data)
        self.assertIn("skipped", Defender(self.e)._handle("invent", {}))
        self.assertIsNone(self.e.store.get("research_budget"))

    def test_worker_spends_only_its_existing_budget_and_rejects_bad_measurements(self):
        writer = Author(offer(WEB))
        key = d.ingest(self.e, card("web"))
        self.e.config["learning"]["research_calls_per_day"] = 1
        with patch.object(Defender, "_research_provider", return_value=[writer]):
            result = Defender(self.e)._handle("invent", {})
            self.assertEqual(result["id"], key)
            trial = grade(d.report(self.e, key))
            for fault in (dict(trial, digest="changed"), dict(trial, summary={"other": [1, 0]})):
                with self.assertRaises(ValueError):
                    d.grade(self.e, key, fault)
            d.grade(self.e, key, trial)
            self.assertIn("skipped", Defender(self.e)._handle("invent", {}))
            self.assertTrue(d.pending(self.e))
            self.assertEqual(self.e.store.get("research_budget")["calls"], 1)

    def test_expired_lease_cannot_overwrite_the_new_response(self):
        key = d.ingest(self.e, card("web"))
        class Rival(Author):
            def complete(inner, *args, **kwargs):
                self.assertIn("skipped", d.write(self.e, Author(offer(WEB))))
                self.clock.now += 601
                d.write(self.e, Author(offer(WEB)))
                return super().complete(*args, **kwargs)
        self.assertIn("skipped", d.write(self.e, Rival(offer(WEB))))
        self.assertEqual(d.report(self.e, key)["phase"], "grading")

    def test_cannot_credit_partial_or_rewritten_evidence(self):
        state = self.frozen("agent")
        key = state["id"]
        trial = results(state)
        bad = copy.deepcopy(trial)
        del bad["panels"]["preview"]
        with self.assertRaises(ValueError):
            d.observe(self.e, key, bad)
        feature = state["data"]["selected"][0]
        bad = copy.deepcopy(trial)
        bad["panels"]["preview"][feature]["new_cost"] = 1
        self.assertEqual(d.observe(self.e, key, bad)[feature], "refuted")
        self.assertNotIn(feature, d.review(self.e, key)["eligible"])
        with self.assertRaises(ValueError):
            d.observe(self.e, key, trial)
        self.assertFalse(self.e._approved_signals)

    def test_explicit_bound_approval_reloads_and_withdraws_a_web_signal(self):
        state = self.frozen()
        key = state["id"]
        feature = state["data"]["selected"][0]
        with self.assertRaises(ValueError):
            d.approve(self.e, key, feature, "unknown")
        d.observe(self.e, key, results(state))
        proof = d.review(self.e, key)["eligible"][feature]["proof"]
        self.assertFalse(any(feature[:20] in r.id for r in self.e.rules))
        with self.assertRaises(ValueError):
            d.approve(self.e, key, feature, "tampered")
        d.approve(self.e, key, feature, proof)
        self.reopen()
        self.assertEqual(d.report(self.e)["approvals"][0]["feature"], feature)
        trial = http_event("POST", "/reports", {}, "review red receipt", dry_run=True)
        self.assertTrue(self.e.evaluate(trial).blocked)
        self.assertTrue(any(feature[:20] in r["id"] for r in edge.snapshot(self.e)["rules"]))
        d.withdraw(self.e, feature)
        self.assertEqual(d.report(self.e)["approvals"], [])
        self.assertFalse(self.e.evaluate(trial).blocked)

    def test_approved_agent_signal_is_scoped_to_the_local_home(self):
        state = self.frozen("agent")
        key, feature = state["id"], state["data"]["selected"][0]
        d.observe(self.e, key, results(state))
        d.approve(self.e, key, feature, d.review(self.e, key)["eligible"][feature]["proof"])
        self.assertEqual([x.key for x in self.e._approved_signals], [feature])
        self.assertNotIn(feature, [s.key for s in x.published("agent")])
        with patch.object(d, "baseline", return_value="f" * 64):
            self.e.reload()
            self.assertFalse(self.e._approved_signals)
            with self.assertRaises(ValueError):
                d.review(self.e, key)
        self.e.store._run("UPDATE signal_studies SET data='{}'")
        self.e.reload()
        self.assertFalse(self.e._approved_signals)
        d.withdraw(self.e, feature)

    def test_controller_stops_spending_after_an_assessment(self):
        path = Path(__file__).parents[1] / "benchmarks" / "external" / "research.py"
        spec = importlib.util.spec_from_file_location("feature_runner", path)
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        writer = Author(offer(WEB), offer(WEB))
        def evaluate(python, surface, directory, study=None, *, signals):
            self.assertTrue(signals)
            if study is None:
                return card(surface)
            return grade(study) if study["phase"] == "grading" else results(study)
        with patch.object(Defender, "_research_provider", return_value=[writer]), patch.object(runner, "evaluate", evaluate):
            a = runner.discover(self.e, "web", None, None)
            self.reopen()
            self.assertEqual(a, runner.discover(self.e, "web", None, None))
            self.assertEqual(len(writer.calls), 2)
            self.assertEqual(a["phase"], "assessed")
            self.assertFalse(a["published"])

    def test_cli_no_side_effects_on_read(self):
        key = d.ingest(self.e, card("web"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["--home", str(self.home), "signals", "--show", key]), 0)
        self.assertEqual(json.loads(out.getvalue())["phase"], "queued")
        self.assertIsNone(self.e.store.get("research_budget"))
