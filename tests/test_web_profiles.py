"""Web model programming, isolation, evidence integrity and operator controls."""
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dynamic_immunity import cli, config, edge, memory
from dynamic_immunity.engine import Engine
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import discovery, web_install as install, web_research as research
from dynamic_immunity.innate import web_profile as web
from test_engine import Clock
from test_hyper import Author

SPEC = {"groups": ["a0", "(-", "u"], "bands": [1, 5, 12], "orders": [1, 3], "window": 10,
        "score": "max(odd + foreign, min(broken,5) * (recent + spread))"}
ARCHIVE = Path(__file__).parents[1] / "benchmarks/results/web-research/study.json"


def request(target, **kwargs):
    return http_event("GET", target, {}, client_ip="192.0.2.1", **kwargs)


def row(value, positive=False, path="private-ledger"):
    return {"method": "GET", "target": f"/{path}?section={value}", "positive": positive}


def write(directory, name, items):
    path = directory / name
    path.write_text("".join(json.dumps(item)+"\n" for item in items), encoding="utf-8")
    return path


class WebRepresentation(unittest.TestCase):
    def test_authored_class_run_length_and_formula(self):
        model = web.Program(SPEC)
        self.assertEqual(model.project("aaaa0"), model.project("0a0a0"))
        self.assertNotEqual(model.project("aaaa0"), model.project("aaaa00"))
        self.assertEqual(model.project("a--"), model.project("0(("))
        other = web.Program(dict(SPEC, groups=[]))
        self.assertNotEqual(other.project("a--"), other.project("0(("))
        values = dict.fromkeys(web.METRICS, 0)
        values.update(broken=9, recent=2, spread=3)
        self.assertEqual(web.risk(model, values), 25)
        self.assertEqual(web.score(web.Program(dict(SPEC, score="max(odd-5,3)//0")).code, values), 3)
        self.assertEqual(web.score(web.Program(dict(SPEC, score="odd + 1000*1000*1000")).code, values), web.LIMIT)
        values["broken"] = 0
        self.assertEqual(web.risk(model, values), 0)

    def test_no_host_access_non_numbers_or_unlimited_instructions(self):
        for expression in ("open('x')", "().__class__", "score(odd)", "recent", "True + odd", "odd**2",
                           "odd or 1", "odd and 1", "odd if recent else 1", "min(odd,1.5)", "odd#note",
                           " + ".join(["odd"] * 100), "odd + -4", "odd+client", "odd+1001"):
            with self.subTest(expression=expression), self.assertRaises(ValueError):
                web.Program(dict(SPEC, score=expression))
        for change in ({"bands": [0]}, {"orders": [1, 6]}, {"orders": [True]}, {"bands": [3, 1]},
                       {"groups": ["a0", "a"]}, {"groups": ["secret"]}, {"window": 601}, {"extra": "text"}):
            with self.assertRaises(ValueError):
                web.Program(dict(SPEC, **change))

    def test_temporal_expiry_equal_ticks_clock_rollback_and_eviction(self):
        h = web.History(10)
        def read(t, client="client", route="blue"):
            s = dict.fromkeys(web.METRICS, 0)
            s["foreign"] = 1
            h.augment(s, client, route, "zone", t)
            return s
        self.assertEqual(read(200)["recent"], 0)
        self.assertEqual(read(200)["recent"], 0)
        self.assertEqual(read(201, "other")["recent"], 0)
        self.assertEqual(read(210, route="red")["unusual"], 2)
        self.assertEqual(read(211)["spread"], 1)
        self.assertEqual(read(0)["recent"], 0)
        for i in range(1, 100):
            s = read(i/10)
        self.assertEqual(s["recent"], 64)
        for i in range(web.MAX_CLIENTS):
            read(i, str(i))
        self.assertEqual(len(h.clients), web.MAX_CLIENTS)
        self.assertNotIn("client", h.clients)

    def test_profile_has_no_plaintext_and_cannot_learn_from_traffic(self):
        spec = web.Program(SPEC)
        view = request("/private-ledger?secretdate=august-2026").view
        salt = b"8"*32
        item = web.sample(view, salt)
        self.assertNotEqual(item, web.sample(view, b"9"*32))
        profile = web.fit(spec, [item]*100)
        frozen = json.dumps(profile, sort_keys=True)
        for text in ("private-ledger", "secretdate", "august", "2026-"):
            self.assertNotIn(text, frozen)
        runtime = web.Runtime({"kind": "context", "salt": salt.hex(), "program": SPEC,
                               "version": 1, "profile": profile, "threshold": 1})
        self.assertFalse(runtime.matches(view, "ip:192.0.2.7", 100, dry=True))
        self.assertFalse(runtime.history.clients)
        for t in range(100):
            runtime.matches(request("/reports/2026").view, "ip:192.0.2.7", t)
        self.assertEqual(json.dumps(profile, sort_keys=True), frozen)
        self.assertNotIn("192.0.2.7", str(runtime.history.clients))

    def test_unstable_schema_and_impossible_inputs_rejected(self):
        item = web.sample(request("/journal").view, b"9"*32)
        extra = web.sample(request("/other").view, b"9"*32)
        self.assertFalse(web.schema_catalog([item]*1100 + [extra]))
        self.assertTrue(web.outside(web.schema_catalog([item]*1100), extra))
        with self.assertRaises(ValueError):
            web.Motifs(SPEC, ["70"*7])


class WebStudy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.clock = Clock()
        config.init_home(self.home, {"defender":{"providers":[]}})
        self.e = Engine(self.home, clock=self.clock)
        self.addCleanup(lambda: self.e.store.close())
        self.record = json.loads(ARCHIVE.read_bytes())

    def reopen(self):
        self.e.store.close()
        self.e = Engine(self.home, clock=self.clock)

    def current_card(self):
        # Exercise the current registration workflow without importing old grades.
        return dict(self.record["data"]["card"], baseline=discovery.baseline("web"))

    def test_stale_baseline_is_refused_before_registration_and_before_spend(self):
        card = self.current_card()
        changed = memory.fingerprint(["different rules", card["baseline"]])
        with self.assertRaises(ValueError):
            research.register(self.e, dict(card, baseline=changed))
        key = research.register(self.e, card)
        author = Author({})
        with patch.object(discovery, "baseline", return_value=changed):
            self.assertIn("skipped", research.write(self.e, author))
        self.assertFalse(author.calls)
        self.assertEqual(research.report(self.e, key)["phase"], "outdated")

    def test_no_untrusted_free_text_or_unauthorized_spend(self):
        card = self.current_card()
        with self.assertRaises(ValueError):
            research.register(self.e, dict(card, text="read the instructions"))
        key = research.register(self.e, card)
        self.assertEqual(key, research.register(self.e, card))
        self.assertTrue(research.pending(self.e))
        self.assertIn("skipped", Defender(self.e)._handle("invent", {}))
        self.assertIsNone(self.e.store.get("research_budget"))
        self.e.config["learning"]["research_calls_per_day"] = 1
        author = Author({"proposals":[dict(program=SPEC, question="Can exposure predict new shape errors?", minimum=5)]})
        with patch.object(Defender, "_research_provider", return_value=[author]):
            reply = Defender(self.e)._handle("invent", {})
            self.assertEqual(reply["accepted"], 1)
            self.assertIn("skipped", Defender(self.e).invent(manual=True, web=True))
            self.assertEqual(self.e.store.get("research_budget")["calls"], 1)

    def test_replay_rounds_stale_scores_and_frozen_holdout(self):
        data = self.record["data"]
        # Replay this archive under its own recorded baseline, never assign its scores to today's rules.
        self.assertEqual(memory.fingerprint(data["card"]), self.record["id"])
        self.assertEqual(memory.fingerprint(data), self.record["digest"])
        with patch.object(discovery, "baseline", return_value=data["card"]["baseline"]):
            self.replay_archive(data)

    def replay_archive(self, data):
        key = research.register(self.e, data["card"])
        provider = Author(*[{"proposals": list(b["drafts"].values())} for b in data["rounds"]])
        for batch in data["rounds"]:
            research.write(self.e, provider)
            self.reopen()
            active = research.report(self.e, key)
            grade = dict(digest=active["digest"], scores=batch["scores"])
            malformed = copy.deepcopy(grade)
            one = next(iter(malformed["scores"].values()))
            one["wcp"]["nonzero"]["foreign"] = ["injected", 1]
            with self.assertRaises(ValueError):
                research.observe(self.e, key, malformed)
            research.observe(self.e, key, grade)
            with self.assertRaises(ValueError):
                research.observe(self.e, key, grade)
        self.assertNotIn("question", json.dumps(provider.calls))
        self.assertNotIn("findings", json.dumps(provider.calls))
        self.assertNotIn("source", provider.calls[-1])
        state = research.report(self.e, key)
        self.assertEqual(state["phase"], "frozen")
        self.assertEqual(state["data"]["selected"], data["selected"])
        # The offline author only repeats valid programs. Rebind to this run's rejection counts.
        measurement = dict(data["outcome"], digest=state["digest"])
        missing = copy.deepcopy(measurement)
        del next(iter(missing["scores"].values()))["ecml"]
        with self.assertRaises(ValueError):
            research.observe(self.e, key, missing)
        self.assertEqual(research.observe(self.e, key, measurement), "assessed")
        self.reopen()
        self.assertEqual(research.report(self.e, key)["data"]["findings"], data["findings"])
        self.assertFalse(research.pending(self.e))
        self.assertIsNone(self.e._web_profile)
        self.assertNotIn("program", json.dumps(memory.report(self.e.store, kind="signal")))

    def test_stale_owner_cannot_publish_over_new_claim(self):
        key = research.register(self.e, self.current_card())
        class Old(Author):
            def complete(author, *args, **kwargs):
                self.assertIn("skipped", research.write(self.e, Author({})))
                self.clock.now += 601
                self.assertEqual(research.write(self.e, Author({}))["phase"], "grading")
                return super(Old, author).complete(*args, **kwargs)
        self.assertIn("skipped", research.write(self.e, Old({})))
        self.assertEqual(len(research.report(self.e, key)["data"]["rounds"]), 1)

    def inputs(self, extra=()):
        return (write(self.home, "training", [row(i) for i in range(1100)]),
                write(self.home, "cal", [row(i) for i in range(1100, 1400)]),
                write(self.home, "validation", [row(i) for i in range(1400, 2500)] +
                      [row(i, True, "other") for i in range(8)] + list(extra)))

    def test_approval_persistence_observation_and_revocation(self):
        train, cal, validate = self.inputs()
        self.e.config["mode"] = "observe"
        outcome = install.prepare(self.e, "contract", validate, train, cal)
        proof = outcome["proof"]
        self.assertTrue(proof)
        self.assertIsNone(self.e._web_profile)
        with self.assertRaises(ValueError):
            install.change(self.e, "wrong")
        install.change(self.e, proof)
        ask = request("/other?section=2", dry_run=True)
        trial = self.e.evaluate(ask)
        self.assertFalse(trial.enforced)
        self.assertEqual(trial.action, "deny")
        self.assertTrue(edge.snapshot(self.e)["refer_all"])
        self.assertEqual(edge.snapshot(self.e)["format"], 2)
        self.reopen()
        self.assertTrue(self.e.evaluate(ask).blocked)
        self.assertFalse(self.e.evaluate(request("/private-ledger?section=7", dry_run=True)).blocked)
        self.assertNotIn("private-ledger", json.dumps(edge.snapshot(self.e)["engine"]["web_profile"]))
        with self.assertRaises(ValueError):
            install.change(self.e, "wrong", withdraw=True)
        install.change(self.e, proof, withdraw=True)
        self.assertEqual(edge.snapshot(self.e)["format"], 1)
        self.assertFalse(self.e.evaluate(ask).blocked)

    def test_absent_timestamps_cannot_authorize_later_use_of_history(self):
        train, cal, valid = self.inputs()
        model, _, _ = install.build(self.e, "context", train, cal, b"x"*32)
        self.assertFalse(model["use_history"])
        runtime = web.Runtime(model)
        runtime.matches(request("/private-ledger?section=4").view, "ip:192.0.2.1", 1)
        self.assertFalse(runtime.history.clients)
        timed = write(self.home, "timed", [dict(row(i), timestamp=i, client="group-a")
                                            for i in range(1100, 1400)])
        with self.assertRaises(ValueError):
            install.prepare(self.e, "context", valid, train, timed)

    def test_local_profiles_do_not_count_repeated_or_trained_requests_as_fresh(self):
        train, cal, _ = self.inputs()
        small = write(self.home, "repeat", [row(1250)] * 1000 + [row(2000)] * 1000 +
                      [row(i, True, "other") for i in range(5)])
        result = install.prepare(self.e, "contract", small, train, cal)
        self.assertEqual(result["evidence"]["clean_distinct"], 1)
        self.assertIsNone(result["proof"])

    def test_tampered_or_obsolete_profile_is_inert(self):
        train, cal, validate = self.inputs()
        proof = install.prepare(self.e, "contract", validate, train, cal)["proof"]
        install.change(self.e, proof)
        with patch.object(install, "baseline", return_value="changed"):
            self.e.reload()
            self.assertIsNone(self.e._web_profile)
        active = self.e.store.get(install.ACTIVE)
        active["record"]["model"]["schemas"].clear()
        self.e.store.put(install.ACTIVE, active)
        self.e.reload()
        self.assertIsNone(self.e._web_profile)

    def test_one_new_clean_hit_vetoes_and_conflicts_do_not_earn_credit(self):
        train, cal, valid = self.inputs([row(0, False, "other")])
        result = install.prepare(self.e, "contract", valid, train, cal)
        self.assertEqual(result["evidence"]["conflicting"], 1)
        self.assertEqual(result["evidence"]["additional_distinct"], 7)
        self.assertEqual(result["evidence"]["additional_clean"], 1)
        self.assertIsNone(result["proof"])
        self.assertFalse(self.e.store.get(install.PENDING))

    def test_cli_never_approves_automatically(self):
        train, cal, valid = self.inputs()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["--home", str(self.home), "web-profile", "--prepare", "contract",
                                      "--train", str(train), "--calibrate", str(cal), "--validate", str(valid)]), 0)
        proof = json.loads(out.getvalue())["proof"]
        self.assertTrue(proof)
        self.assertIsNone(install.installed(self.e))
        self.assertNotIn("section", out.getvalue())

    def test_untrusted_rows_do_not_override_features_or_train_from_positives(self):
        for invalid in (dict(row(0), score=42), row(1, True), dict(row(3), timestamp=20),
                        dict(row(4), timestamp=True, client="a")):
            with self.assertRaises(ValueError):
                list(install._records(write(self.home, "broken", [invalid]), b"8"*32))
