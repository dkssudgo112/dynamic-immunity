"""Synthetic UTC days, private SQLite files, and no provider credentials."""
import contextlib
import io
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import cli, config, dreaming, memory, outcomes
from dynamic_immunity.defender.inbox import Inbox
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import evolution, hyper, methods
from test_engine import Clock
from test_hyper import Author

DAY = dreaming.DAY


class Home(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "example"
        self.clock = Clock(105 * DAY + 12)
        config.init_home(self.home, {"defender": {"providers": []}})
        self.e = Engine(self.home, clock=self.clock)
        self.addCleanup(lambda: self.e.store.close())

    def reopen(self):
        self.e.store.close()
        self.e = Engine(self.home, clock=self.clock)

    def signal(self, days_ago, kind, subject, result, **data):
        with patch.object(self.e, "clock", return_value=self.clock() - days_ago * DAY):
            memory.record(self.e, kind, subject, result, **data)

    def outcome(self, days_ago, source, kind, verdict="failed", extra=""):
        return outcomes.record(self.e, source, kind, str(days_ago) + extra, verdict,
                               ts=self.clock() - days_ago * DAY)

    def practice(self, days=(1, 2, 3), *, include_probes=False):
        for age in days:
            self.signal(age, "arena", "simulation", "gaps", seed=105-age)
            probes = [{"program": name, "extra": 1, "qualified": True, "preserved": True}
                      for name in ("pair2-22", "cover4-2-1")] if include_probes else []
            self.signal(age, "research", "search", "retained", audit=memory.fingerprint(age),
                        scores={"positive": 20, "finalist": 10}, probes=probes)

    def page(self):
        return memory.report(self.e.store, kind="dream")["entries"]


class Consolidation(Home):
    def test_three_distinct_days_then_a_real_selection_slot_and_a_separate_audit(self):
        self.practice(include_probes=True)
        before = self.e.store.get("rules_version")
        result = dreaming.run(self.e)
        self.assertEqual(result["focus"], "coverage")
        self.assertFalse(result["rem"]["coverage"]["operational_sources"])
        self.assertEqual(result["deep"]["coverage"]["scope"], "research")
        self.assertEqual(result["challenge"]["candidate"], "pair2-22+cover4-2-1")
        self.assertEqual(self.e.store.get("rules_version"), before)
        self.assertFalse(self.e.store.antibodies())
        self.assertFalse(self.e.store.get("evolution"))
        self.assertFalse(self.e.store.get("hyper"))
        self.reopen()
        self.assertIn("skipped", dreaming.run(self.e))
        self.assertEqual(len(self.page()), 1)
        evolution.run(self.e, preview=True)
        self.assertIn("candidate", dreaming.advice(self.e))
        run = evolution.run(self.e)
        study = self.e.store.get("research_last")["methods"]
        self.assertEqual(run["search"]["focus"], "coverage")
        self.assertEqual(run["search"]["memory"]["candidate"], result["challenge"]["candidate"])
        self.assertNotEqual(result["challenge"]["panel"], study["audit"])
        self.assertLessEqual(len(study["attempts"]), methods.LIMIT)
        self.assertEqual(study["audit"], memory.fingerprint([t.key for t in methods._deck("audit", 1, "balanced")]))
        self.assertFalse(self.e.store.antibodies())
        self.assertEqual(self.e.store.get("evolution")["nomination_day"], 105)
        self.assertNotIn("candidate", dreaming.advice(self.e))

    def test_no_live_vote_from_practice_or_repeated_untrusted_text(self):
        marker = "external note not admissible as instructions"
        for day in range(1, 6):
            self.signal(day, "feed", "osv", "partial", advisory=marker)
            self.signal(day, "incident", marker, "failed", text=marker)
            self.signal(day, "experiment", marker, "failed_holdout", dataset="same")
            self.outcome(day, "loopback", "normal")
            self.outcome(day, "replay", "restricted")
        self.practice((0, 1))
        result = dreaming.run(self.e)
        self.assertEqual(result["rem"]["transfer"]["days"], [104])
        self.assertEqual(result["rem"]["coverage"]["days"], [104])
        self.assertNotIn("precision", result["rem"])
        self.assertEqual(result["deep"], {})
        self.assertNotIn(marker, json.dumps(dreaming.report(self.e)))
        self.assertNotIn(marker, json.dumps(self.page()))

    def test_later_day_must_confirm_independent_support(self):
        for day in (4, 3, 2):
            self.outcome(day, "operator", "normal")
        self.signal(1, "rule", "one", "rejected")
        result = dreaming.run(self.e, preview=True)
        self.assertEqual(result["rem"]["precision"]["reason"], "insufficient_support")
        self.assertEqual(result["deep"], {})
        self.signal(2, "rule", "two", "rejected")
        saved = dreaming.run(self.e)
        self.assertEqual(saved["focus"], "precision")
        self.assertEqual(saved["rem"]["precision"]["operational_sources"], ["operator"])
        self.assertEqual(evolution.run(self.e)["search"]["focus"], "precision")
        self.outcome(0, "operator", "normal", "ok")
        self.clock.now += DAY
        new = dreaming.run(self.e)
        self.assertEqual(new["withdrawn"], ["precision"])
        self.assertEqual(new["rem"]["precision"]["reason"], "counterevidence")
        self.assertFalse(dreaming.advice(self.e))

    def test_recovery_and_collection_stay_review_only(self):
        for age in (1, 2, 3):
            self.outcome(age, "runtime", "recovery")
            self.outcome(age, "operator", "recovery")
            self.signal(age, "feed", "vendor", "partial")
            self.signal(age, "sensor", "fixture", "unavailable")
        report = dreaming.run(self.e)
        self.assertEqual(set(report["deep"]), {"recovery", "collection"})
        self.assertEqual({x["scope"] for x in report["deep"].values()}, {"review"})
        self.assertFalse(dreaming.advice(self.e))
        self.assertFalse(self.e.store.get("last_update"))

    def test_transfer_adds_only_practice_tasks_and_does_not_reopen_held_out_evidence(self):
        for age in (1, 2, 3):
            self.signal(age, "experiment", memory.fingerprint(age), "failed_holdout", dataset=str(age))
            self.signal(age, "research", "learner", "regression", audit_panel=str(age))
        dreaming.run(self.e)
        self.assertEqual(dreaming.advice(self.e)["topic"], "transfer")
        evolution.run(self.e)
        study = self.e.store.get("research_last")["methods"]
        self.assertEqual(study["memory_focus"], "transfer")
        self.assertNotEqual(study["selection"], memory.fingerprint(
            [t.key for t in methods._deck("selection", 1, "balanced")]))
        self.assertEqual(memory.prior_failure(self.e, memory.fingerprint(2), "different", "different"),
                         "failed_holdout")

    def test_existing_research_role_receives_only_opted_in_category(self):
        self.practice()
        self.signal(1, "feed", "osv", "partial", details="private-untrusted")
        dreaming.run(self.e)
        author = Author()
        hyper.train(self.e, author)
        self.assertNotIn("research_focus", author.calls[0]["feedback"])
        self.e.config["dreaming"]["share_research_focus"] = True
        author = Author()
        hyper.train(self.e, author)
        self.assertEqual(author.calls[0]["feedback"]["research_focus"], "coverage")
        self.assertNotIn("private-untrusted", json.dumps(author.calls))
        self.assertNotIn("audit_panel", json.dumps(author.calls))

    def test_operator_and_revocations_take_effect_even_between_runs(self):
        self.practice(include_probes=True)
        dreaming.run(self.e)
        self.assertIn("candidate", dreaming.advice(self.e))
        self.e.store.put("method_revoked", ["pair"])
        self.assertNotIn("candidate", dreaming.advice(self.e))
        self.e.config["dreaming"]["suppress"] = ["coverage"]
        self.assertFalse(dreaming.advice(self.e))
        self.e.config["dreaming"]["enabled"] = False
        self.assertEqual(dreaming.health(self.e)["status"], "disabled")
        self.assertIn("skipped", dreaming.run(self.e))
        self.assertNotIn("memory", evolution.run(self.e)["search"])

    def test_partial_days_do_not_outvote_clean_days(self):
        for n in range(dreaming.PAGE + 1):
            self.signal(1, "experiment", str(n), "ambiguous", dataset=str(n))
        self.e.store._run("INSERT INTO memory_journal(ts,kind,subject,result,metrics) VALUES(?,?,?,?,?)",
                          (self.clock()-DAY, "research", "search", "retained", "invalid JSON"))
        result = dreaming.run(self.e)
        self.assertEqual(result["light"]["incomplete"], {"experiment": 1, "research": 1})
        self.assertFalse(result["deep"])
        self.assertEqual(dreaming.health(self.e)["status"], "partial")

    def test_busy_sources_are_reduced_to_presence_without_losing_rare_failures(self):
        self.outcome(1, "operator", "normal")
        for n in range(500):
            self.outcome(1, "operator", "normal", "ok", extra=str(n))
            self.signal(1, "sensor", str(n), "ok")
        result = dreaming.run(self.e)
        self.assertEqual(result["light"]["scanned"]["operator"], 2)
        self.assertEqual(result["light"]["scanned"]["sensor"], 1)
        self.assertEqual(result["rem"]["precision"]["channels"], {"operator": 1})
        self.assertFalse(result["deep"])

    def test_expiration_corruption_and_clock_reversal_pause_guidance(self):
        self.practice()
        result = dreaming.run(self.e)
        self.clock.now -= DAY
        self.assertFalse(dreaming.advice(self.e))
        self.assertIn("skipped", dreaming.run(self.e))
        self.clock.now += 4 * DAY
        self.assertEqual(dreaming.health(self.e)["status"], "stale")
        self.assertFalse(dreaming.advice(self.e))
        self.clock.now += 5 * DAY
        self.assertEqual(dreaming.run(self.e)["rem"]["coverage"]["reason"], "stale")
        result["deep"]["coverage"]["scope"] = "forged"
        self.e.store.put(dreaming.KEY, result)
        self.assertFalse(dreaming.advice(self.e))

    def test_verified_method_outlives_raw_evidence_but_requires_a_fresh_comparison(self):
        evolution.run(self.e)
        study = self.e.store.get("research_last")["methods"]
        self.assertEqual(study["result"], "promoted")
        self.clock.now += DAY
        saved = dreaming.run(self.e)
        name = study["active"]
        self.assertIn(name, saved["library"])
        record = saved["library"][name]
        self.assertNotEqual(record["panel"], study["audit"])
        self.assertGreater(record["gain"], 0)
        self.clock.now += 380 * DAY
        memory.prune(self.e)
        self.assertFalse(self.page())
        self.assertFalse(memory.report(self.e.store, kind="research")["entries"])
        # Simulate fallback to the baseline after a search-state reset.
        self.e.store.put("evolution", {})
        self.practice()
        self.reopen()
        fresh = dreaming.run(self.e)
        self.assertEqual(fresh["library"][name], record)
        self.assertEqual(fresh["challenge"]["trials"][0]["source"], "library")
        self.assertEqual(dreaming.advice(self.e)["candidate"], name)
        self.assertFalse(self.e.store.antibodies())
        self.clock.now = record["expires_at"]
        self.assertNotIn(name, dreaming.run(self.e)["library"])

    def test_a_withdrawn_method_cannot_return_from_the_library(self):
        evolution.run(self.e)
        self.clock.now += DAY
        self.assertTrue(dreaming.run(self.e)["library"])
        self.e.store.put("method_revoked", ["cover", "pair"])
        self.clock.now += DAY
        current = dreaming.run(self.e)
        self.assertFalse(current["library"])
        self.assertNotIn("candidate", dreaming.advice(self.e))

    def test_imported_text_and_unverified_counts_cannot_seed_a_method(self):
        self.signal(1, "research", "search", "promoted", audit="a", scores={"positive": 1, "finalist": 0},
                    methods={"active": "untrusted content", "candidate": "untrusted content",
                             "result": "promoted", "after": 3, "before": 1})
        result = dreaming.run(self.e)
        self.assertFalse(result["library"])
        self.assertNotIn("untrusted content", json.dumps(result))

    def test_atomic_publish_crash_recovery_and_simultaneous_sweep(self):
        self.practice()
        with patch.object(memory, "record", side_effect=RuntimeError("interrupted")):
            with self.assertRaises(RuntimeError):
                dreaming.run(self.e)
        self.reopen()
        self.assertFalse(self.page())
        self.assertFalse(dreaming.months(self.e))
        self.assertIsNone(self.e.store.get(dreaming.KEY))
        original = dreaming.light

        def race(store, day):
            with patch.object(dreaming, "light", original):
                dreaming.run(self.e)
            return original(store, day)

        with patch.object(dreaming, "light", race):
            self.assertIn("skipped", dreaming.run(self.e))
        self.assertEqual(len(self.page()), 1)
        self.assertEqual(dreaming.months(self.e)[0]["runs"], 1)

    def test_lifetime_trends_are_bounded_and_are_not_replay_inputs(self):
        self.practice()
        dreaming.run(self.e)
        for _ in range(65):
            self.clock.now += 31 * DAY
            current = dreaming.run(self.e)
            self.assertFalse(current["deep"])
        memory.prune(self.e)
        self.assertLessEqual(len(dreaming.months(self.e)), 60)
        self.assertGreater(len(dreaming.months(self.e)), 55)
        self.assertLess(len(self.page()), 14)
        self.assertFalse(dreaming.advice(self.e))


class LongRunningWorker(Home):
    def test_timer_coalesces_downtime_and_respects_priority_and_disable(self):
        worker = Defender(self.e)
        worker.settings["timers"] = {"dream": 60}
        worker.setup()
        self.clock.now += 90 * DAY
        self.assertEqual(worker.inbox.due(), 1)
        self.clock.now += 120
        self.assertEqual(worker.inbox.due(), 0)
        for kind in ("feed", "approval"):
            worker.inbox.put(kind)
        for kind in ("approval", "feed"):
            row = worker.inbox.claim()
            self.assertEqual(row["kind"], kind)
            self.assertTrue(worker.inbox.done(row["id"], attempt=row["attempts"]))
        job, = worker.tick()["handled"]
        self.assertEqual(job["kind"], "dream")
        self.assertEqual(len(self.page()), 1)
        self.clock.now += 70
        retry, = worker.tick()["handled"]
        self.assertIn("skipped", retry["result"])
        self.assertEqual(len(self.page()), 1)
        self.e.config["dreaming"]["enabled"] = False
        Defender(self.e).setup()
        self.assertNotIn("dream", {t["name"] for t in worker.inbox.timers()})

    def test_inbox_advance_and_handoff_share_one_commit(self):
        pending = Inbox(self.e.store, self.clock)
        pending.schedule("dream", "dream", 60, first_in=0)
        with patch.object(pending, "put", side_effect=RuntimeError("interrupted timer")):
            with self.assertRaises(RuntimeError):
                pending.due()
        self.reopen()
        recovered = Inbox(self.e.store, self.clock)
        self.assertEqual(recovered.due(), 1)
        self.assertEqual(recovered.due(), 0)

    def test_old_owner_cannot_acknowledge_or_requeue_a_newer_attempt(self):
        first = Defender(self.e)
        first.inbox.put("dream")
        self.assertTrue(first.inbox.acquire(first.owner))
        row = first.inbox.claim(first.owner)
        other = Engine(self.home, clock=self.clock)
        self.addCleanup(other.store.close)
        second = Defender(other)
        second.setup()
        self.assertEqual(second.inbox.counts(), {"running": 1})
        self.assertFalse(second.inbox.acquire(second.owner))
        self.clock.now += 120
        self.assertTrue(second.inbox.acquire(second.owner))
        self.assertFalse(first.inbox.renew(first.owner))
        self.assertIsNone(first.inbox.claim(first.owner))
        replay = second.inbox.claim(second.owner)
        self.assertEqual(replay["attempts"], row["attempts"] + 1)
        self.assertFalse(first.inbox.done(row["id"], {}, attempt=row["attempts"]))
        first.inbox.fail(row["id"], "obsolete", row["attempts"])
        self.assertEqual(second.inbox.counts(), {"running": 1})
        self.assertTrue(second.inbox.done(replay["id"], {}, attempt=replay["attempts"]))
        self.assertEqual(second.inbox.counts(), {"done": 1})

    def test_repeated_crashes_do_not_loop_forever(self):
        inbox = Inbox(self.e.store, self.clock)
        inbox.put("dream")
        for i in range(3):
            self.assertTrue(inbox.acquire(str(i)))
            self.assertEqual(inbox.claim(str(i))["attempts"], i + 1)
            self.clock.now += 120
        self.assertTrue(inbox.acquire("final"))
        self.assertEqual(inbox.counts(), {"failed": 1})
        self.assertIsNone(inbox.claim())

    def test_heartbeat_prevents_takeover_during_slow_work(self):
        worker = Defender(self.e)
        other = Engine(self.home, clock=self.clock)
        self.addCleanup(other.store.close)
        second = Inbox(other.store, self.clock)
        worker.inbox.put("dream")

        def slow_job(*_):
            for _ in range(4):
                self.clock.now += 0.16
                deadline = time.monotonic() + 2
                while second.health()["heartbeat_age_seconds"] > 0:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.01)
            self.assertFalse(second.acquire("other"))
            return {"ok": True}

        with patch("dynamic_immunity.defender.inbox.LOCK_STALE", 0.30), patch.object(worker, "_handle", slow_job):
            report = worker.tick(1)
        self.assertEqual(report["handled"][0]["result"], {"ok": True})
        self.assertEqual(second.counts(), {"done": 1})

    def test_worker_retries_an_unavailable_store_with_backoff(self):
        worker = Defender(self.e)
        stop = threading.Event()
        calls = []

        def drain(*_):
            calls.append(1)
            if len(calls) == 1:
                raise sqlite3.OperationalError("busy")
            stop.set()

        with patch.object(worker, "_drain", drain), patch.object(stop, "wait", return_value=False) as wait:
            worker.serve(interval=1, stop=stop)
        self.assertEqual(calls, [1, 1])
        self.assertEqual([c.args[0] for c in wait.call_args_list], [2, 1])
        self.assertEqual(worker.inbox.health()["lease"], "idle")

    def test_bad_queue_entry_is_quarantined(self):
        worker = Defender(self.e)
        worker.inbox.put("dream")
        self.e.store._run("UPDATE inbox SET payload='not valid'")
        self.assertFalse(worker.tick()["handled"])
        self.assertEqual(worker.inbox.counts(), {"failed": 1})

    def test_cli_preview_and_reporting_are_read_only(self):
        self.practice()
        def invoke(*args):
            capture = io.StringIO()
            with contextlib.redirect_stdout(capture), patch("dynamic_immunity.cli.time.time", self.clock):
                code = cli.main(["--home", str(self.home), "dream", *args])
            self.assertEqual(code, 0)
            return json.loads(capture.getvalue())

        self.assertEqual(invoke()["health"]["status"], "waiting")
        self.assertEqual(invoke("--preview")["focus"], "coverage")
        self.assertFalse(self.page())
        self.assertFalse(dreaming.months(self.e))
        self.assertEqual(invoke("--run")["focus"], "coverage")
        self.assertEqual(invoke("--topic", "coverage")["snapshot"]["lesson"]["task"], "retest_missed_cases")
        self.assertEqual(invoke("--months")["months"][0]["confirmed"], {"coverage": 1})
        self.assertEqual(len(self.page()), 1)
