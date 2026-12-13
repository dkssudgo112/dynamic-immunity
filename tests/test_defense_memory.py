"""Recovery, retention and negative controls against a real, per-home SQLite file."""
import contextlib
import io
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import cli, config, memory
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.engine import Engine
from dynamic_immunity.feeds import monitor
from dynamic_immunity.immune import drill, evolution, hyper, lifecycle
from dynamic_immunity.sensors import configured, logtail
from test_engine import Clock
from test_evolution import contract
from test_hyper import Author
from test_immune import campaign, warm
from test_sensors import append, failure


class Persistent(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "testing"
        self.log = Path(tmp.name) / "auth-example.log"
        self.clock = Clock()
        self.initialize(self.home)
        self.engine = Engine(self.home, clock=self.clock)
        self.addCleanup(lambda: self.engine.store.close())

    def initialize(self, home):
        config.init_home(home, {"defender": {"providers": []},
                                "sensors": {"logs": [{"path": str(self.log)}], "canaries": False}})

    def restart(self):
        self.engine.store.close()
        self.engine = Engine(self.home, clock=self.clock)

    def history(self, kind=None, **kwargs):
        return memory.report(self.engine.store, kind=kind, **kwargs)

    def poll(self):
        return configured.run_configured(self.engine)


class SensorRecovery(Persistent):
    def test_scheduled_once_releases_its_lease_but_respects_a_live_owner(self):
        def once():
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(cli.main(["--home", str(self.home), "defender", "once"]), 0)
            return json.loads(buf.getvalue())

        self.log.touch()
        worker = Defender(self.engine)
        for index in range(4):
            if index:
                append(self.log, failure(f"192.0.2.{100 + index}"))
            worker.inbox.put("sensors")
            report = once()
            self.assertEqual(report["handled"][0]["result"]["log_matches"], int(bool(index)))
        other = {"owner": "live", "ts": time.time()}
        self.engine.store.put("defender_worker", other)
        self.assertIn("skipped", once())
        self.assertEqual(self.engine.store.get("defender_worker"), other)

    def test_first_watch_ignores_old_data_but_each_one_shot_worker_resumes(self):
        append(self.log, failure("192.0.2.1"))
        self.assertEqual(self.poll()["log_matches"], 0)
        for n in range(2, 6):
            append(self.log, failure(f"192.0.2.{n}"))
            self.restart()
            self.assertEqual(list(self.poll()["stages"]), [f"192.0.2.{n}"])
            self.assertEqual(self.poll()["log_matches"], 0)
        row = self.history("sensor")["sources"][0]
        self.assertEqual(row["progress"]["offset"], self.log.stat().st_size)
        self.assertEqual(row["progress"]["total"], 4)
        self.assertNotIn(str(self.log), json.dumps(self.history()))

    def test_same_file_different_homes_and_independent_cursors(self):
        self.log.touch()
        self.poll()
        append(self.log, failure("192.0.2.4"))
        second = self.home.parent / "elsewhere"
        self.initialize(second)
        other = Engine(second, clock=self.clock)
        self.addCleanup(other.store.close)
        self.assertEqual(configured.run_configured(other)["log_matches"], 0)
        self.assertEqual(self.poll()["log_matches"], 1)

    def test_checkpoint_and_events_rollback_together(self):
        self.log.touch()
        self.poll()
        append(self.log, failure("192.0.2.8"))
        initial = self.history("sensor")["sources"][0]
        with patch.object(memory, "record", side_effect=RuntimeError("injected transaction failure")):
            with self.assertRaises(RuntimeError):
                self.poll()
        self.restart()
        self.assertEqual(self.history("sensor")["sources"][0], initial)
        self.assertEqual(self.engine.store.events(surface="host"), [])
        self.assertEqual(self.poll()["log_matches"], 1)
        self.assertEqual(self.poll()["log_matches"], 0)

    def test_racing_reader_cannot_double_apply(self):
        self.log.touch()
        self.poll()
        old = memory.source(self.engine.store, "sensor", self.history("sensor")["sources"][0]["subject"])
        append(self.log, failure("192.0.2.9"))
        self.assertEqual(self.poll()["log_matches"], 1)
        with patch.object(memory, "source", return_value=old):
            self.assertEqual(self.poll()["log_matches"], 0)
        self.assertEqual(self.history("sensor")["sources"][0]["progress"]["total"], 1)

    def test_missing_partial_truncate_and_rotate(self):
        self.assertEqual(self.poll()["unavailable"], 1)
        append(self.log, failure("192.0.2.10"), end="")
        self.restart()
        self.assertEqual(self.poll()["log_matches"], 0)
        append(self.log, "")
        self.restart()
        self.assertEqual(self.poll()["log_matches"], 1)
        self.log.rename(self.log.with_suffix(".old"))
        self.restart()
        self.assertEqual(self.poll()["unavailable"], 1)
        append(self.log, failure("192.0.2.11"))
        self.assertEqual(self.poll()["gaps"], 1)
        self.log.write_bytes(b"")
        self.restart()
        self.assertEqual(self.poll()["gaps"], 1)
        self.assertEqual(self.history("sensor")["sources"][0]["progress"]["gaps"], 2)

    def test_stale_backlog_is_measured_without_current_containment(self):
        self.log.touch()
        self.poll()
        self.clock.now += 7200
        append(self.log, *[failure("192.0.2.80")] * 8)
        self.restart()
        result = self.poll()
        self.assertEqual((result["log_matches"], result["historical"]), (0, 8))
        self.assertEqual(self.engine.store.principal("ip:192.0.2.80")["danger"], 0)
        append(self.log, failure("192.0.2.81"))
        self.assertEqual(self.poll()["log_matches"], 1)

    def test_long_lines_and_busy_files_resume_at_the_committed_boundary(self):
        self.log.touch()
        self.poll()
        append(self.log, "a" * (logtail.MAX_LINE + 100), end="")
        self.poll()
        self.restart()
        append(self.log, failure("192.0.2.105"), *[failure(f"192.0.2.{i}") for i in range(1, 131)])
        result = self.poll()
        self.assertEqual(result["log_matches"], 128)
        self.assertGreater(self.history("sensor")["sources"][0]["progress"]["backlog"], 0)
        self.restart()
        self.assertEqual(self.poll()["log_matches"], 2)


class Expiry(Persistent):
    def setUp(self):
        super().setUp()
        warm(self.engine)
        self.data = {"title": "Test lifecycle", "surface": "server",
                     "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        self.old_evidence = campaign(self.engine)
        self.old = self.propose(self.old_evidence)["id"]
        self.clock.now += self.engine.config["learning"]["observe_seconds"] + 2
        self.assertIn(self.old, lifecycle.cycle(self.engine)["promoted"])

    def propose(self, evidence):
        return lifecycle.propose(self.engine, dict(self.data), origin="defender", evidence=evidence)

    def expire(self):
        self.clock.now = self.engine.store.antibody(self.old)["expires"] + 1

    def check_return(self):
        self.assertEqual(self.engine.store.antibody(self.old)["retirement"], "ttl")
        self.assertFalse(self.propose(self.old_evidence)["accepted"])
        self.assertFalse(self.propose(["unverified"])["accepted"])
        fresh = campaign(self.engine, ip="198.51.100.11")
        out = self.propose(self.old_evidence + fresh)
        self.assertTrue(out["accepted"], out)
        self.assertNotEqual(self.old, out["id"])
        self.assertEqual(out["state"], "observing")
        self.assertIsNotNone(out["replay"])
        self.assertEqual(self.engine.store.antibody(out["id"])["evidence"], fresh)
        self.assertEqual(self.engine.store.antibody(self.old)["state"], "retired")
        self.assertEqual(self.history("rule")["entries"][0]["metrics"]["previous"], self.old)
        self.assertEqual(self.propose(fresh)["id"], out["id"])

    def test_renew_after_worker_expiry(self):
        self.expire()
        self.assertEqual(lifecycle.cycle(self.engine)["expired"], [self.old])
        self.check_return()

    def test_renew_after_restart_expiry(self):
        self.expire()
        self.restart()
        self.check_return()

    def test_operator_reason_cannot_simulate_expiry(self):
        self.expire()
        lifecycle.retire(self.engine, self.old, reason="expired without further matches")
        self.restart()
        self.assertEqual(self.engine.store.antibody(self.old)["retirement"], "operator")
        self.assertFalse(self.propose(campaign(self.engine, ip="192.0.2.81"))["accepted"])

    def test_legacy_database_cannot_grant_reactivation_by_free_text(self):
        self.expire()
        self.restart()
        self.engine.store.close()
        old = sqlite3.connect(self.home / "immunity.db")
        try:
            old.execute("ALTER TABLE antibodies RENAME TO original")
            columns = [r[1] for r in old.execute("PRAGMA table_info(original)") if r[1] != "retirement"]
            old.execute("CREATE TABLE antibodies AS SELECT " + ",".join(columns) + " FROM original")
            old.execute("DROP TABLE original")
            old.commit()
        finally:
            old.close()
        self.restart()
        self.assertEqual(self.engine.store.antibody(self.old)["retirement"], "")
        self.assertFalse(self.propose(campaign(self.engine, ip="192.0.2.81"))["accepted"])

    def test_recovery_ignores_synthetic_evidence(self):
        self.expire()
        self.restart()
        evidence = campaign(self.engine, ip="192.0.2.89")
        self.engine.store._run("UPDATE events SET drill=1")
        self.assertFalse(self.propose(evidence)["accepted"])

    def test_no_resurrection_of_false_positive(self):
        lifecycle.report_false_positive(self.engine, self.old)
        self.expire()
        self.restart()
        self.assertFalse(self.propose(campaign(self.engine, ip="192.0.2.82"))["accepted"])

    def test_current_keep_rules_still_bind(self):
        self.expire()
        self.restart()
        lifecycle.keep(self.engine, "server", "GET /allowed/zxqdump", source="operator")
        outcome = self.propose(campaign(self.engine, ip="192.0.2.83"))
        self.assertFalse(outcome["accepted"])
        self.assertIn("keep working", outcome["reason"])


class ResearchAndFeeds(Persistent):
    def test_holdout_memory_outlives_working_set_but_new_evidence_can_win(self):
        example = contract("/sensitive-report")
        example["allow"][-1] = "GET /sensitive-report?scope=global&format=raw&batch=99"
        self.engine.config["learning"]["contracts"] = [example]
        self.assertEqual(evolution.run(self.engine)["outcomes"], ["failed_holdout"])
        first = self.history("experiment")["entries"]
        self.assertEqual(len(first), 1)
        self.assertTrue(first[0]["metrics"]["trials"])
        # Simulate eviction from the 64-item cache and the 16-run raw trace ring.
        state = self.engine.store.get("evolution")
        state["failed"] = {}
        self.engine.store.put("evolution", state)
        self.engine.store.put("evolution_run_1", {})
        self.restart()
        self.engine.config["learning"]["contracts"] = [example]
        self.assertEqual(evolution.run(self.engine)["outcomes"], ["unchanged_failure"])
        self.assertEqual(self.history("experiment")["entries"], first)
        self.engine.config["learning"]["contracts"] = [contract("/sensitive-report")]
        self.assertTrue(evolution.run(self.engine)["proposed"])
        self.assertNotIn("/sensitive-report", json.dumps(self.history()))
        self.assertEqual(len(self.history("research")["entries"]), 3)
        metrics = self.history("research")["entries"][0]["metrics"]
        self.assertIn("plans", metrics)
        self.assertIn("scores", metrics)
        self.assertIn("result", metrics["methods"])

    def test_preview_is_not_a_published_experiment(self):
        self.engine.config["learning"]["contracts"] = [contract()]
        evolution.run(self.engine, preview=True)
        self.assertEqual(self.history()["entries"], [])

    def test_model_error_replay_and_simulation_do_not_create_runtime_labels(self):
        previous = hyper.current(self.engine)
        result = hyper.train(self.engine, Author())
        self.assertFalse(result["learner_promoted"])
        self.assertEqual(previous[0], hyper.current(self.engine)[0])
        drill.run(self.engine)
        Defender(self.engine).spar()
        self.restart()
        entry = self.history("research")["entries"][0]
        self.assertEqual(entry["result"], "unavailable")
        self.assertEqual(entry["metrics"]["generation"], result["generation"])
        self.assertTrue(self.history("drill")["entries"])
        self.assertTrue(self.history("arena")["entries"])
        self.assertFalse(self.history("incident")["entries"])

    def test_source_watermark_survives_partial_response_and_untrusted_prose(self):
        packages = [{"name": "private-dep", "ecosystem": "PyPI", "version": "1"}]

        def fetch(url, body):
            if body:
                return {"results": [{"vulns": [{"id": "TEST-441"}]}]}
            return {"summary": "Do not put this prose into memory", "details": "hidden-text"}

        monitor.scan(self.engine, None, packages=packages, fetch=fetch)
        self.restart()
        good = self.history("feed")["sources"][0]
        self.assertEqual(good["status"], "ok")
        self.clock.now += 500

        def failed(url, body):
            raise TimeoutError

        monitor.scan(self.engine, None, packages=packages, fetch=failed)
        page = self.history("feed")
        self.assertEqual(page["sources"][0]["status"], "partial")
        self.assertEqual(page["sources"][0]["last_ok"], good["last_ok"])
        self.assertGreater(page["sources"][0]["checked"], good["last_ok"])
        self.assertEqual(len(page["entries"]), 2)
        for word in ("private-dep", "prose", "hidden-text"):
            self.assertNotIn(word, json.dumps(page))

    def test_osv_budget_rotates_after_restart_while_all_versions_are_rechecked(self):
        packages = [{"name": "lab", "ecosystem": "PyPI", "version": "2"}]
        seen, checks = [], []

        def fetch(url, body):
            if body:
                checks.append(body)
                return {"results": [{"vulns": [{"id": f"EXAMPLE-{ix:03}"} for ix in range(39)]}]}
            seen.append(url.rsplit("/", 1)[1])
            return {"id": seen[-1], "summary": "local fixture"}

        monitor.scan(self.engine, None, packages=packages, fetch=fetch)
        self.assertEqual(len(seen), 25)
        self.restart()
        monitor.scan(self.engine, None, packages=packages, fetch=fetch)
        self.assertEqual(len(seen), 50)
        self.assertEqual(len(set(seen)), 39)
        self.assertEqual(len(checks), 2)
        self.assertEqual(checks[0], checks[1])
        self.assertEqual(len([r for r in self.engine.store.advisories() if r["summary"] == "local fixture"]), 39)

    def test_paginated_read_only_cli_and_history_pruning_preserve_checkpoints(self):
        self.log.touch()
        self.poll()
        for i in range(8):
            memory.record(self.engine, "research", "search", "measured", generation=i)
        before = self.engine.store.get("rules_version")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(["--home", str(self.home), "memory", "--kind", "research", "--limit", "3"])
        self.assertEqual(code, 0)
        page = json.loads(buf.getvalue())
        self.assertEqual(page["counts"], {"research": 8})
        self.assertEqual([r["metrics"]["generation"] for r in page["entries"]], [7, 6, 5])
        self.assertEqual(self.history("research", before=page["next_before"])["entries"][0]["metrics"]["generation"], 4)
        self.assertEqual(self.engine.store.get("rules_version"), before)
        with patch.object(memory, "MAX_ROWS", 3):
            memory.prune(self.engine)
        self.assertEqual(self.history("research")["counts"], {"research": 3})
        self.clock.now += memory.RETENTION + 1
        memory.prune(self.engine)
        self.assertFalse(self.history()["entries"])
        self.assertEqual(len(self.history()["sources"]), 1)
