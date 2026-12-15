"""Reproduce the teacher, model panel, local replica, and independent research gates."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import cli, config, outcomes
from dynamic_immunity.defender import authors
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Refused, Roster
from dynamic_immunity.immune import arena, arena_league as league, arena_red, arena_twin, hyper
from test_engine import get, make_engine, tearDownModule
from test_hyper import Author, ledger
from test_model_attacker import FakeProvider, GOOD_REPLY


def design(**kwargs):
    return dict({"cause": "overlap", "clauses": [[0, 1, 2], [0, 1, 3, 4], [0, 1, 5]],
                 "context": 1, "together": 2, "order": 0}, **kwargs)


class League(unittest.TestCase):
    def setUp(self):
        self.source = hyper.bootstrap()["champion"]["learn"]

    def test_training_is_reproducible_and_the_oracle_is_outside_selection(self):
        first, result = league.play(1, 8, self.source)
        self.assertEqual((first, result), league.play(1, 8, self.source))
        summary = result["summary"]
        self.assertGreater(summary["reproduced"], 0)
        self.assertGreater(summary["after"]["hits"], summary["before"]["hits"])
        self.assertEqual(summary["after"]["harm"], 0)
        self.assertTrue(any(t["parent"] for t in result["trials"]))
        self.assertTrue(any(t["result"] == "regression" for t in result["trials"]))
        panel = league._panel
        with patch.object(league, "_panel", side_effect=lambda s, p: [] if p == "exam" else panel(s, p)):
            # Changing *every* exam question cannot change a single trial or saved state.
            again, alternate = league.play(1, 8, self.source)
        self.assertEqual(first, again)
        self.assertEqual(result["trials"], alternate["trials"])
        self.assertNotIn(summary["exam"], json.dumps(first))

    def test_exact_hit_retention_and_control_safety(self):
        clean = {"harm": 0, "invalid": 0}
        old = {("a", 1)}, clean
        self.assertEqual(league._verdict(old, ({("b", 1), ("c", 1)}, clean)), "regression")
        self.assertEqual(league._verdict(old, (old[0], dict(clean, harm=1))), "unsafe")
        self.assertEqual(league._verdict(old, (old[0], dict(clean, invalid=1))), "unsafe")
        missing = dict(clean, positive=3, hits=2)
        self.assertEqual(league._red_verdict(missing, dict(missing, hits=3)), "inconclusive")
        self.assertEqual(league._red_verdict(missing, missing), "reproduced")
        self.assertEqual(league._red_verdict(missing, dict(missing, invalid=1)), "inconclusive")

    def test_archive_replayed_but_weights_bound_to_learner(self):
        state, _ = league.play(1, 8, self.source)
        earlier = json.dumps(state)
        next_state, result = league.play(2, 3, self.source, state)
        self.assertEqual(earlier, json.dumps(state))
        self.assertEqual(len(next_state["goals"]), league.CAPACITY)
        self.assertEqual(result["summary"]["replayed"], 8)
        self.assertEqual(result["trials"][0]["before"], state["weights"])
        _, changed = league.play(2, 1, hyper.SEED_LEARN, state)
        self.assertEqual(changed["trials"][0]["before"], league.NATURAL)
        state["goals"][0]["shape"]["context"] = 1000
        state["stamp"] = league._stamp(state)
        self.assertIsNone(league.feedback(state, self.source))
        self.assertFalse(league.play(2, 1, self.source, state)[1]["summary"]["resumed"])
        for n in (0, True, 17):
            with self.assertRaises(ValueError):
                league.play(1, n, self.source)

    def test_only_evidence_order_changes(self):
        task = league._problem(league._layout(4, 3, 2, 2, 3, 0), 10, "train")
        _, case, exam = task
        shuffled = league._ordered(task, [1, -2, 1, 0])
        self.assertEqual(case.deny[-1], shuffled[1].deny[-1])
        self.assertCountEqual(case.deny, shuffled[1].deny)
        self.assertEqual(case.allow, shuffled[1].allow)
        self.assertEqual(exam, shuffled[2])
        self.assertLessEqual(len(case.allow), 40)

    def test_actual_learner_is_retested_without_curriculum_help(self):
        state, _ = league.play(1, 8, self.source)
        broken = league.retention(state, self.source, hyper.SEED_LEARN, 7)
        self.assertGreater(broken["lost"], 0)
        self.assertEqual(broken["tasks"], 16)
        e, _ = make_engine()
        e.store.put(league.KEY, state)
        e.config["learning"]["contracts"] = [ledger()]
        agent = hyper.bootstrap()["champion"]
        provider = Author(agent, agent)
        with patch.object(league, "retention", return_value=broken):
            result = hyper.train(e, provider)
        self.assertTrue(all(c["result"] == "regression" for c in result["children"]))
        self.assertFalse(result["learner_promoted"])
        self.assertFalse(e.store.get("hyper")["archive"])
        self.assertIn("arena", provider.calls[0]["feedback"])
        for value in ("/ledger", broken["panel"], state["stamp"], e.config["honeytokens"][0]):
            self.assertNotIn(value, json.dumps(provider.calls))


class RedTeam(unittest.TestCase):
    def worker(self, *providers):
        e, _ = make_engine()
        e.config["defender"]["roles"] = {"research": [p.name for p in providers]}
        e.config["learning"]["research_calls_per_day"] = 2
        e.config["learning"]["contracts"] = [ledger()]
        return Defender(e, Roster(e.config, providers=list(providers), store=e.store))

    def test_parallel_pinned_models_with_one_prompt_and_no_site_data(self):
        barrier = threading.Barrier(2, timeout=5)

        class Reviewer(Author):
            def complete(self, *args, **kwargs):
                barrier.wait()
                return super().complete(*args, **kwargs)

        first, second = Reviewer(design()), Reviewer(design(clauses=[[5, 3, 1], [7, 8, 1, 3], [1, 3, 2]]))
        second.name = "anthropic"
        worker = self.worker(first, second)
        out = worker.league(0, 4, 2, remember=True)
        a, b = out["red_team"]
        self.assertEqual([a["profile"], b["profile"]], ["openai", "anthropic"])
        self.assertEqual(a["result"], "reproduced")
        self.assertEqual(b["result"], "duplicate")
        self.assertEqual(a["goal"], b["goal"])
        self.assertEqual(out["summary"]["model_exercises"], 1)
        self.assertEqual(first.calls[0]["development"], second.calls[0]["development"])
        self.assertNotEqual(first.calls[0]["perspective"], second.calls[0]["perspective"])
        for secret in ("/ledger", worker.engine.config["honeytokens"][0], out["summary"]["exam"], "platform"):
            self.assertNotIn(secret, json.dumps([first.calls, second.calls]))
        self.assertEqual(worker.engine.store.get("research_budget")["calls"], 2)
        self.assertIn("skipped", worker.league(1, 3, 2, remember=False))
        self.assertEqual(len(first.calls), 1)
        self.assertIn("models_skipped", worker.league(1, 3, 2, remember=False, scheduled=True)["summary"])

    def test_no_arbitrary_fields_in_prompts_or_results_and_no_fallback_after_refusal(self):
        class Refusing(Author):
            def complete(self, *args, **kwargs):
                raise Refused("untrusted text")

        first, second = Refusing(), Author(design(target="untrusted text"))
        second.name = "anthropic"
        worker = self.worker(first, second)
        out = worker.league(1, 2, 2, remember=False)
        self.assertEqual([r["result"] for r in out["red_team"]], ["invalid", "refused"])
        self.assertEqual(len(second.calls), 1)
        self.assertNotIn("untrusted text", json.dumps(out))
        self.assertIsNone(worker.engine.store.get(league.KEY))
        self.assertEqual(out["summary"]["model_exercises"], 0)
        with self.assertRaises(Refused):
            authors.Route([first, second], lambda: None).complete("test", "{}")
        self.assertEqual(len(second.calls), 1)
        for bad in ({"context": True}, {"clauses": [[1, 2], [1, 2, 3]]}, {"order": -1}, {"together": 100},
                    {"clauses": [[0, 1], [1, 16]]}, {"clauses": [[0, 0], [0, 2]]}):
            data = design(**bad)
            data.pop("cause")
            self.assertFalse(arena_red.valid(data))

    def test_unavailable_or_duplicate_models_do_not_silently_consume_the_budget(self):
        first, second = Author(design()), Author(design())
        second.name = "anthropic"
        worker = self.worker(first, second)
        with patch.object(worker.roster.gateway, "identity", return_value=("same", "same")):
            self.assertIn("skipped", worker.league(1, 3, 2, remember=False))
        worker.engine.config["learning"]["enabled"] = False
        self.assertIn("skipped", worker.league(1, 3, 2, remember=False))
        self.assertFalse(first.calls or second.calls)


class Replica(unittest.TestCase):
    def test_loopback_application_database_and_proxy_replica(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(root / "scripts" / "field_service.py"), tmp,
                            "--replica", "--cycles", "1"], timeout=45, check=True,
                           env={**os.environ, "PYTHONPATH": str(root / "src")})
            summary = json.loads((Path(tmp) / "health.json").read_text(encoding="utf-8"))
            self.assertFalse(summary["running"])
            self.assertEqual(summary["replica"], {"checked": 7, "different": 0, "inconclusive": 0,
                                                    "extra": 3, "lost": 0, "new_normal_errors": 0})
            trial, = summary["paired_trials"]
            self.assertEqual(trial["generation"], summary["strategy"]["generation"])
            self.assertEqual(trial["learner"], summary["strategy"]["learner"])
            self.assertEqual(set(trial["results"]), {"known", "unseen"})
            self.assertEqual(trial["relation_proposals"], 1)
            self.assertEqual(trial["results"]["unseen"]["counts"]["authored"]["tp"], 0)
            self.assertEqual(trial["results"]["unseen"]["relation_effect"]["extra"], 5)
            for group, n in (("known", 15), ("unseen", 10)):
                outcomes = trial["results"][group]
                self.assertEqual(outcomes["relation_effect"]["lost"], 0)
                self.assertEqual(outcomes["relation_effect"]["new_normal_errors"], 0)
                for arm in ("fixed", "strategy", "authored", "relations"):
                    self.assertEqual(sum(outcomes["counts"][arm].values()), n)
                    self.assertEqual(outcomes["counts"][arm]["unknown"], 0)
                self.assertNotIn("since_previous", outcomes)
            # Only the seven service probes should reach the persistent observer.
            self.assertEqual(sum(x["allowed"] + x["blocked"] + x["misses"] + x["errors"]
                                 for x in summary["per_workflow"].values()), 7)

    def test_relation_matches_are_unconfirmed_and_never_publish(self):
        e, clock = make_engine(mode="enforce")
        e.config["learning"]["contracts"] = [ledger()]
        item = "/ledger?team=november&view=november"
        event, decision = get(e, item)
        self.assertEqual(decision.action, "allow")
        # Ordinary allows need not be logged. Seed one unlabelled audit entry.
        e.store.add_event(id=event.id, ts=clock.now, surface="server", kind=event.kind,
                          principal="fixture", action="allow", danger=0, rules=[], stage="normal",
                          payload=json.dumps({"view": event.view}), flagged=False, drill=False)
        prior = (e.store.get("rules_version"), len(e.rules), e.store.antibodies())
        report = league.practice(e, 3, 1, remember=False)
        observed = report["target"]["shadow"]["relations"]
        self.assertEqual(observed["status"], "comparison_only")
        self.assertEqual(observed["proposals"], 1)
        self.assertEqual(observed["unconfirmed"], 1)
        self.assertNotIn("november", json.dumps(report))
        self.assertEqual((e.store.get("rules_version"), len(e.rules), e.store.antibodies()), prior)
        self.assertEqual(get(e, item)[1].action, "allow")
        e.store.add_keep("server", "GET " + item, "operator")
        other = league.practice(e, 3, 1, remember=False)
        self.assertEqual(other["target"]["shadow"]["relations"]["proposals"], 0)
        self.assertEqual(get(e, item)[1].action, "allow")

    def test_replay_is_local_and_not_evidence_of_enforcement(self):
        e, clock = make_engine(mode="observe")
        e.config["learning"]["contracts"] = [ledger()]
        get(e, "/private-data")
        outcomes.record(e, "loopback", "restricted", "exercise", "failed")
        e.store.put("defender_worker", {"ts": clock.now - 400})
        e.store.put("asset_exposure", {"ts": clock.now - 1e8})
        before = (len(e.store.events()), e.store.antibodies(), e.store.get("rules_version"))
        result = league.practice(e, 2, 2, remember=False)
        target = result["target"]
        self.assertTrue(target["matched"])
        self.assertEqual(target["groups"]["contract_server"]["missed"], 15)
        self.assertEqual(target["shadow"]["extra"], 15)
        self.assertFalse(target["system"]["site_outcomes"])
        self.assertEqual(target["system"]["mode"], "observe")
        self.assertEqual(target["system"]["worker"], "stale")
        self.assertEqual(target["system"]["assets"]["status"], "expired")
        for text in ("/private-data", "/ledger", e.config["honeytokens"][0]):
            self.assertNotIn(text, json.dumps(result))
        self.assertEqual(before, (len(e.store.events()), e.store.antibodies(), e.store.get("rules_version")))
        self.assertIsNone(e.store.get(league.KEY))
        self.assertFalse(e.store.get("control_candidate"))

    def test_policy_drift_and_disagreement_prevent_checkpoint(self):
        e, _ = make_engine()
        e.store.put("rules_version", 777)
        self.assertIn("skipped", league.practice(e, 1, 2))
        self.assertIsNone(e.store.get(league.KEY))
        e.reload()
        with patch.object(arena_twin, "_decision", side_effect=lambda d: d.event_id + str(id(d))):
            blocked = league.practice(e, 2, 1)
        self.assertIn("skipped", blocked)
        self.assertGreater(blocked["target"]["different"], 0)
        self.assertIsNone(e.store.get(league.KEY))

    def test_new_false_positive_in_a_local_rehearsal_prevents_publication(self):
        e, _ = make_engine()
        e.config["learning"]["contracts"] = [ledger()]
        e.store.add_keep("server", "GET /ledger?team=north&view=north&page=55", "operator")
        report = league.practice(e, 1, 2)
        self.assertEqual(report["target"]["shadow"]["result"], "regression")
        self.assertGreater(report["target"]["shadow"]["new_normal_errors"], 0)
        self.assertIn("skipped", report)
        self.assertIsNone(e.store.get(league.KEY))
        self.assertFalse(e.store.antibodies())

    def test_competing_checkpoint_cannot_be_overwritten(self):
        e, _ = make_engine()
        inspect = arena_twin.inspect

        def race(*args):
            e.store.put(league.KEY, {"newer": True})
            return inspect(*args)

        with patch.object(arena_twin, "inspect", side_effect=race):
            result = league.practice(e, 1, 1)
        self.assertIn("skipped", result)
        self.assertEqual(e.store.get(league.KEY), {"newer": True})
        self.assertIsNone(e.store.get(league.KEY + "_last"))

    def test_timer_uses_the_real_learner_and_no_extra_api_by_default(self):
        e, _ = make_engine()
        author = Author(design())
        e.config["defender"]["roles"] = {"research": ["openai"]}
        worker = Defender(e, Roster(e.config, providers=[author]))
        result = worker.spar()
        self.assertFalse(author.calls)
        self.assertEqual(result["league"]["learner"], hyper.current(e)[0])
        self.assertTrue(result["league"]["target"]["matched"])
        self.assertFalse(e.store.events())
        self.assertFalse(e.store.antibodies())

    def test_simulated_model_misses_have_separate_concrete_replay(self):
        answer = arena.spar(attacker="model", attacker_provider=FakeProvider([GOOD_REPLY]), generations=1,
                            notice=0, seed=1)
        audit = answer["defence_replay"]
        self.assertGreater(audit["cases"], 0)
        self.assertEqual(audit["still_open"], audit["cases"])
        self.assertIsNone(answer["open_at_end"])
        panel = arena._DefenceReplay()
        for i in range(65):
            panel.remember("GET", "/fiction/" + str(i), {}, "")
        with patch.object(arena, "_send", return_value=False):
            self.assertEqual(panel.check(None, None)["newly_closed"], 64)
        with patch.object(arena, "_send", return_value=True):
            row = panel.check(None, None)
        self.assertEqual(row["reopened"], 64)
        self.assertEqual(row["omitted"], 1)
        self.assertNotIn("fiction", json.dumps(row))

    def test_restart_and_read_only_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "installation"

            def execute(*options):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = cli.main(["--home", str(home), "arena", "--surface", "league", "--json",
                                     "--generations", "2", *options])
                self.assertEqual(code, 0, output.getvalue())
                return json.loads(output.getvalue())

            execute()
            self.assertFalse(home.exists())
            config.init_home(home)
            saved = execute("--remember")
            self.assertEqual(execute("--league-last"), saved)
            next_run = execute("--remember")
            self.assertEqual(next_run["summary"]["replayed"], 2)
            self.assertEqual(next_run["summary"]["step"], 4)
            execute()
            self.assertEqual(execute("--league-last"), next_run)

    def test_legacy_read_only_replica_does_not_create_history_or_activate_a_learner(self):
        import sqlite3
        from dynamic_immunity.store import Store

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "legacy"
            config.init_home(home)
            database = home / "immunity.db"
            store = Store(database)
            for table in ("memory_sources", "defense_outcomes", "hypotheses", "case_opinions", "case_protected"):
                store._run("DROP TABLE " + table)
            store.close()

            def invoke(options, expected):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    status = cli.main(["--home", str(home), *options])
                self.assertEqual(status, expected, out.getvalue())
                return json.loads(out.getvalue())

            league_args = ["arena", "--surface", "league", "--json"]
            with patch.object(hyper, "current", side_effect=AssertionError("unverified learner")):
                report = invoke(league_args + ["--replica-only"], 0)
                self.assertTrue(report["target"]["matched"])
                self.assertIsNone(report["target"]["system"]["sources"])
                self.assertIsNone(report["target"]["system"]["site_outcomes"])
                self.assertIn("history", invoke(league_args, 1)["skipped"])
                error = invoke(league_args + ["--replica-only","--red-models","2"], 2)["error"]
                self.assertIn("read-only", error)
            records = Path(tmp) / "requests.jsonl"
            records.write_text(json.dumps(dict(method="GET",target="/calendar",waf_blocked=False))+"\n", encoding="utf-8")
            result = invoke(["waf","compare",str(records),"--recorded"], 0)
            self.assertEqual(result["pairs"]["unknown"]["total"], 1)
            check = sqlite3.connect(database.resolve().as_uri()+"?mode=ro", uri=True)
            try:
                self.assertFalse(check.execute("SELECT 1 FROM sqlite_master WHERE name IN "
                                               "('case_opinions','case_protected','memory_sources',"
                                               "'hypotheses','defense_outcomes')").fetchall())
            finally:
                check.close()
