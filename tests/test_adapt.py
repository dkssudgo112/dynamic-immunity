"""Exercise the actual approval store in disposable homes. Never send real messages."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from dynamic_immunity import config
from dynamic_immunity.control import gaps
from dynamic_immunity.control.model import digest
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import ProviderError
from dynamic_immunity.demo import adapt as demo
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import adapt, gap_rules
from dynamic_immunity.outbox import Outbox

RULE = dict(when="database.bulk", after=["iam.risk", "host.process"], within=160)


class Home:
    def setup_home(self, mode="source", **options):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve() / "home"
        demo.create(self.home, mode)
        if options:
            config.init_home(self.home, {"defense_reviews": {"reports": options}})
        self.root = self.home / "ledgers"
        self.engine = Engine.open(self.home)
        self.addCleanup(self.engine.store.close)
        self.box = Outbox(self.home, self.engine.config, self.engine.store, clock=self.engine.clock)
        self.worker = Defender(self.engine, outbox=self.box)
        self.author = Mock()
        self.author.name = "test-route"
        self.author.complete.side_effect = [json.dumps(RULE), json.dumps(dict(RULE, within=480))]
        self.worker.gap_author = Mock(return_value=self.author)

    def learn(self):
        return adapt.learn(self.worker, "reports")

    def status(self):
        return adapt.status(self.engine, self.box, "reports")

    def scan(self):
        return adapt.scan(self.engine, self.box, "reports")

    def decide(self, row, decision="approved"):
        self.assertTrue(self.box.decide(row["approval"], decision, "test-admin"))
        return self.worker.execute_approval(self.box.get(row["approval"]))

    def rewrite(self, batch, filename, edit):
        path = self.root / batch / (filename + ".jsonl")
        rows = [json.loads(line) for line in path.read_bytes().splitlines()]
        edit(rows)
        path.write_bytes(b"".join(json.dumps(r).encode() + b"\n" for r in rows))


class Rounds(Home, unittest.TestCase):
    def test_two_rounds_and_durable_alarms(self):
        self.setup_home(author="ai")
        first = self.learn()
        self.assertEqual(first["state"], "awaiting_approval")
        self.assertEqual(self.learn()["approval"], first["approval"])
        self.assertEqual(self.scan()["state"], "inactive")
        self.author.complete.assert_called_once()
        self.assertTrue(self.decide(first)["done"])
        with patch.object(self.box, "notify") as notify:
            scan = self.scan()
            self.assertEqual((scan["alerts"], scan["already_detected"], scan["incomplete"]), (3, 2, 1))
            self.assertEqual(self.scan()["alerts"], 0)
            notify.assert_called_once()
        second = self.learn()
        self.assertEqual(second["changes"]["independent"], dict(gained=2, lost=0, fewer_false=0))
        self.assertEqual(second["result"]["combined_hits"], 7)
        self.assertEqual(second["result"]["combined_false_positives"], 0)
        self.assertEqual(second["result"]["local_rule"]["within"], 3600)
        self.assertEqual(self.status()["rule"], RULE)
        self.assertEqual(self.scan()["alerts"], 0)
        self.assertTrue(self.decide(second)["done"])
        self.assertEqual(self.scan()["alerts"], 2)
        self.assertEqual(len({row["id"] for row in self.status()["alerts"]}), 5)
        self.assertEqual(self.learn()["state"], "waiting_for_feedback")
        self.assertEqual(self.author.complete.call_count, 2)
        self.assertEqual(self.status()["rounds"][0]["state"], "superseded")
        self.assertFalse(self.status()["enforcement"])
        self.assertFalse(self.worker.execute_approval(self.box.get(first["approval"]))["done"])
        self.assertEqual(self.status()["rule"]["within"], 480)

    def test_author_sees_only_mapped_counts_and_prior_feedback(self):
        self.setup_home(author="ai")
        report = self.home / "claudecode-results.json"
        original = json.loads(report.read_bytes())
        original["findings"][0]["description"] = "private untrusted content"
        report.write_text(json.dumps(original))
        from dynamic_immunity.feeds import code_review
        pin = code_review.pin(None, self.home / "project", {"reports.py": "database.bulk"}, report)
        self.engine.config["defense_reviews"]["reports"]["source"] = pin
        config.init_home(self.home, dict(defense_reviews=dict(reports=dict(source=pin))))
        self.decide(self.learn())
        self.learn()
        for i, call in enumerate(self.author.complete.call_args_list):
            self.assertEqual(call.kwargs["role"], "research")
            prompt = call.args[1]
            info = json.loads(prompt)["context"]
            self.assertEqual(info["counts"], {"database.bulk": {"high": 1}})
            self.assertEqual(info["provider"], "claude")
            self.assertEqual("approved" in info, bool(i))
            if i:
                self.assertEqual(info["approved"]["rule"], RULE)
                self.assertEqual(info["approved"]["feedback"]["added_hits"], 9)
            for v in ("reports", "audit", "endpoint", "private", "untrusted", "description", "file_ref",
                      "review_completed", str(self.home), "check-2"):
                self.assertNotIn(v, prompt)
            for period in ("train", "check", "feedback-2", "check-2", "incoming"):
                batch = gaps.load(self.root / period, self.engine.clock())
                self.assertNotIn(batch.manifest["scope"], prompt)
                self.assertFalse(any(e.id in prompt or e.actor in prompt or str(e.at) in prompt for e in batch.events))

    def test_no_source_access_and_no_implicit_ai(self):
        self.setup_home("runtime")
        with patch.object(adapt.code_review, "inspect", side_effect=AssertionError):
            self.decide(self.learn())
            self.assertEqual(self.scan()["alerts"], 3)
        self.worker.gap_author.assert_not_called()
        self.assertEqual(adapt.run(self.worker)["results"], [])
        self.assertNotIn("defense-review", self.worker.settings["timers"])

    def test_timer_is_explicit_metered_and_idempotent(self):
        self.setup_home("runtime", author="ai", automatic=True)
        self.assertEqual(self.worker.settings["timers"]["defense-review"], 300)
        for _ in range(2):
            result, = self.worker._handle("defense-review", {})["results"]
            self.assertEqual(result["learning"], "awaiting_approval")
            self.assertEqual(result["scan"]["alerts"], 0)
        self.worker.gap_author.assert_called_once_with(scheduled=True)
        self.assertEqual(json.loads(self.author.complete.call_args.args[1])["context"],
                         dict(mode="runtime", provider="none", counts={}))
        self.assertEqual(len(self.box.pending()), 1)
        self.decide(self.status()["last"])
        result, = adapt.run(self.worker)["results"]
        self.assertEqual(result["scan"]["alerts"], 3)
        self.assertEqual(result["learning"], "awaiting_approval")

    def test_provider_failure_no_automatic_retry_or_fallback(self):
        self.setup_home(author="ai", automatic=True)
        self.author.complete.side_effect = [ProviderError("never copy this"), json.dumps(RULE)]
        self.assertNotIn("never copy", str(adapt.run(self.worker)))
        self.assertEqual(adapt.run(self.worker)["results"][0]["learning"], "attempt_already_made")
        self.author.complete.assert_called_once()
        self.assertFalse(self.box.pending())
        self.assertEqual(self.learn()["state"], "awaiting_approval")

    def test_scope_restricted_on_both_input_and_model_output(self):
        self.setup_home("runtime", author="ai", targets=["backup.delete"])
        self.assertEqual(self.learn()["state"], "insufficient_clean_evidence")
        self.author.complete.assert_not_called()
        self.assertFalse(self.box.pending())
        self.setup_home(author="ai")
        self.author.complete.side_effect = [json.dumps(dict(RULE, when="host.file"))]
        with self.assertRaises(ValueError):
            self.learn()
        self.assertFalse(self.box.pending())

    def test_holdout_false_positive_no_approval_no_second_try(self):
        self.setup_home(author="ai")
        self.rewrite("check", "reviews", lambda rows: rows[2].update(verdict="normal"))
        result = self.learn()
        self.assertEqual(result["state"], "rejected")
        self.assertIn("new_false_positives", result["reasons"])
        self.assertFalse(self.box.pending())
        self.assertEqual(self.learn()["number"], 2)
        self.assertIn("previous", json.loads(self.author.complete.call_args.args[1])["context"])

    def test_improvement_on_both_splits_required(self):
        self.setup_home(author="ai")
        self.decide(self.learn())
        self.author.complete.side_effect = [json.dumps(dict(RULE, within=250))]
        self.assertIn("independent_no_improvement", self.learn()["reasons"])
        self.assertFalse(self.box.pending())
        self.assertEqual(self.status()["rule"], RULE)

    def test_loss_cannot_be_offset_by_more_hits(self):
        self.setup_home()
        batch = gaps.load(self.root / "check-2", self.engine.clock())
        # Different ordered conditions would replace a correct alert with two new ones.
        next(e for e in batch.events if e.actor == digest(["check-2", 0])
             and e.fact == "host.process").fact = "host.file"
        old = gap_rules.Rule("database.bulk", ("iam.risk",), 160)
        new = gap_rules.Rule("database.bulk", ("host.process",), 480)
        self.assertEqual(adapt._delta(batch, old, new)["lost"], 1)
        self.assertEqual(adapt._delta(batch, old, new)["gained"], 2)


class Decisions(Home, unittest.TestCase):
    def setUp(self):
        self.setup_home()

    def test_inbox_cannot_supply_vote_or_replay_after_withdrawal(self):
        row = self.learn()
        fake = dict(self.box.get(row["approval"]), by="fake", decision="approved")
        self.assertFalse(self.worker.execute_approval(fake)["done"])
        self.assertEqual(self.scan()["state"], "inactive")
        self.assertTrue(self.decide(row)["done"])
        request = self.learn()
        adapt.withdraw(self.engine, self.box, "reports")
        self.assertEqual(self.box.get(request["approval"])["decision"], "withdrawn")
        self.assertFalse(self.worker.execute_approval(self.box.get(row["approval"]))["done"])
        self.assertFalse(self.scan()["alerts"])

    def test_denial_and_expiration(self):
        self.assertEqual(self.decide(self.learn(), "denied")["state"], "denied")
        row = self.learn()
        self.box.clock = lambda: self.engine.clock() + 8 * 86400
        result = self.worker.execute_approval(self.box.get(row["approval"]))
        self.assertEqual(result["state"], "expired")
        self.assertFalse(self.scan()["alerts"])

    def test_changed_approval_or_approved_candidate_never_runs(self):
        row = self.learn()
        self.engine.store._run("UPDATE outbox_approvals SET body='changed' WHERE id=?", (row["approval"],))
        self.assertFalse(self.decide(row)["done"])
        self.assertFalse(self.scan()["alerts"])

    def test_changed_holdout_or_source_refuses_activation(self):
        row = self.learn()
        self.rewrite("check", "reviews", lambda rows: rows[2].update(verdict="normal"))
        self.assertEqual(self.decide(row)["state"], "stale")
        self.assertFalse(self.scan()["alerts"])
        with self.assertRaises(ValueError):
            self.learn()
        self.setup_home()
        row = self.learn()
        (self.home / "project" / "reports.py").write_text("other content")
        self.assertEqual(self.decide(row)["state"], "stale")
        self.assertFalse(self.scan()["alerts"])

    def test_post_approval_review_drift_no_runtime_fallback(self):
        self.decide(self.learn())
        (self.home / "claudecode-results.json").write_text("{}")
        with self.assertRaises(ValueError):
            self.scan()
        self.assertEqual(self.status()["state"], "stale")
        self.assertEqual(adapt.withdraw(self.engine, self.box, "reports")["state"], "withdrawn")

    def test_corrected_alert_pauses_and_stops_pending_replacement(self):
        self.decide(self.learn())
        self.scan()
        row = self.learn()
        event = self.status()["alerts"][0]
        meta = gaps.load(self.root / "incoming", self.engine.clock()).manifest
        self.rewrite("incoming", "reviews", lambda rows: rows.append(
            dict(scope=meta["scope"], id=event["id"], reviewed_at=event["at"] + 300, verdict="normal")))
        with patch.object(self.box, "notify") as notify:
            self.assertEqual(self.scan()["state"], "paused")
            self.assertEqual(self.scan()["alerts"], 0)
            notify.assert_called_once()
        self.assertEqual(self.decide(row)["state"], "stale")
        self.assertEqual(self.status()["state"], "paused")

    def test_later_batch_scope_and_reused_ids(self):
        self.decide(self.learn())
        self.rewrite("incoming", "events", lambda rows: rows[0].update(at=1600000000))
        with self.assertRaises(ValueError):
            self.scan()
        self.rewrite("feedback-2", "events", lambda rows: rows[0].update(scope=digest("wrong")))
        with self.assertRaises(ValueError):
            self.learn()
