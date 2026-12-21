"""Long-lived independent checks without a provider, production accounts or wall-clock waits."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from dynamic_immunity import config
from dynamic_immunity.control import gaps, long_cases
from dynamic_immunity.control.model import digest
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.demo import adapt as demo
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import adapt, gap_rules as rules
from dynamic_immunity.outbox import Outbox

DAY = long_cases.DAY
RULE = dict(when="database.bulk", after=["iam.risk", "host.process"], within=73 * DAY)
NOW = 1900000000


def data(sequence):
    stack = gaps.manifest(digest("org"), ["audit"])
    events = [gaps.Event(digest([i, t]), t + 1, digest(who), fact, {"audit": "clear"})
              for i, (t, who, fact) in enumerate(sequence)]
    return gaps._batch(stack, events)


class Timing(unittest.TestCase):
    def test_period_end_inclusive_and_short_mode_is_unchanged(self):
        for days in long_cases.PERIODS:
            rule = rules.Rule.read(dict(RULE, within=days*DAY), days=days)
            for span, count in ((14*DAY, 0), (14*DAY+1, 1), (days*DAY, 1), (days*DAY+1, 0)):
                batch = data([(1, "a", "iam.risk"), (5, "a", "host.process"), (1+span, "a", "database.bulk")])
                self.assertEqual(len(list(rules.matches(rule, batch))), count)
        with self.assertRaises(ValueError):
            rules.Rule.read(RULE)
        for value in (None, True, -1, 2, 14, 31, 366):
            with self.assertRaises(ValueError):
                rules.Rule.read(RULE, days=value)

    def test_same_second_wrong_actor_presence_and_repeated_precursors(self):
        rule = rules.Rule.read(RULE, days=90)
        batch = data([(1, "a", "iam.risk"), (3, "a", "host.process"), (29*DAY, "a", "iam.risk"),
                      (30*DAY, "a", "database.bulk")])
        [(target, prior)] = rules.matches(rule, batch)
        self.assertEqual(prior, [e.id for e in batch.events[:2]])
        self.assertEqual(target, batch.events[-1])
        batch.events[0].decisions["audit"] = "unknown"
        self.assertFalse(list(rules.matches(rule, batch)))
        for first, second, who in ((2, 2, "a"), (1, 2, "b"), (4, 2, "a"), (1, 30*DAY, "a")):
            batch = data([(first, who, "iam.risk"), (second, "a", "host.process"), (30*DAY, "a", "database.bulk")])
            batch.events.sort(key=lambda e: e.at)
            self.assertFalse(list(rules.matches(rule, batch)))
        for after in (["iam.risk"], ["iam.risk", "iam.privilege"], ["iam.active", "host.process"],
                      ["database.sensitive", "host.file"]):
            with self.assertRaises(ValueError):
                rules.Rule.read(dict(RULE, after=after), days=180)


class History(unittest.TestCase):
    def start(self, mode="runtime", ai=False):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve() / "activity"
        with patch.object(demo.time, "time", return_value=NOW):
            demo.create(self.home, mode, long_term=True)
        if ai:
            config.init_home(self.home, {"defense_reviews": {"reports": {"author": "ai"}}})
        self.root = self.home / "ledgers"
        self.reopen()

    def reopen(self):
        self.engine = Engine.open(self.home)
        self.addCleanup(self.engine.store.close)
        self.engine.clock = lambda: NOW
        self.box = Outbox(self.home, self.engine.config, self.engine.store, clock=self.engine.clock)
        self.worker = Defender(self.engine, outbox=self.box)

    def approve(self):
        result = adapt.learn(self.worker, "reports")
        self.assertEqual(result["state"], "awaiting_approval")
        self.assertEqual(self.scan()["alerts"], 0)
        self.assertTrue(self.box.decide(result["approval"], "approved", "lab-admin"))
        self.assertTrue(self.worker.execute_approval(self.box.get(result["approval"]))["done"])
        return result

    def scan(self):
        return adapt.scan(self.engine, self.box, "reports")

    def test_two_rounds_before_later_event_with_no_source(self):
        self.start()
        train = gaps.load(self.root / "train", NOW)
        self.assertIsNone(rules.propose(train, targets=["database.bulk"])["candidate"])
        first = self.approve()
        self.assertEqual(first["result"]["assessment"]["added_hits"], 3)
        self.assertEqual(self.scan()["alerts"], 3)
        second = self.approve()
        check = gaps.load(self.root / "check-2", NOW)
        report, hits = rules.measure(rules.Rule.read(second["candidate"]["rule"], days=180), check)
        self.assertFalse(report["reasons"])
        self.assertEqual(len(hits), 5)
        later = {e.actor: e.at for e in check.events if e.fact == "network.egress"}
        self.assertEqual([later[e.actor] - e.at for e in check.events if e.id in hits], [30 * DAY] * 5)
        self.assertEqual(second["changes"]["independent"], dict(gained=2, lost=0, fewer_false=0))
        self.assertEqual(self.scan()["alerts"], 2)
        self.assertEqual(self.scan()["alerts"], 0)
        self.assertFalse(self.scan()["enforcement"])

    def test_cross_snapshot_history_only_retains_approved_prerequisites(self):
        self.start()
        self.approve()
        full = self.root / "complete"
        incoming = self.root / "incoming"
        incoming.rename(full)
        for phase in ("first", "last"):
            incoming.mkdir()
            (incoming / "stack.json").write_bytes((full / "stack.json").read_bytes())
            events = [json.loads(line) for line in (full / "events.jsonl").read_bytes().splitlines()]
            refs = {e["id"] for e in events if (e["fact"] != RULE["when"]) == (phase == "first")}
            for file in ("events.jsonl", "decisions.jsonl", "reviews.jsonl"):
                (incoming / file).write_bytes(b"".join(line for line in (full / file).read_bytes().splitlines(True)
                                                        if json.loads(line)["id"] in refs))
            self.assertEqual(self.scan()["alerts"], 0 if phase == "first" else 3)
            stored = self.engine.store.get("defense-history:reports")
            self.assertEqual({row["fact"] for row in stored["events"]}, set(RULE["after"]))
            if phase == "first":
                incoming.rename(self.root / "previous")
                self.engine.store.close()
                self.reopen()
        adapt.withdraw(self.engine, self.box, "reports")
        self.assertIsNone(self.engine.store.get("defense-history:reports"))

    def test_source_pins_still_apply_and_model_does_not_see_actors(self):
        self.start("source", ai=True)
        author = Mock()
        author.name = "test-model"
        author.complete.return_value = json.dumps(RULE)
        self.worker.gap_author = Mock(return_value=author)
        self.approve()
        system, prompt = author.complete.call_args.args
        self.assertIn("14 days", system)
        self.assertNotIn("reports.py", prompt)
        self.assertNotIn(digest(["train", 1]), prompt)
        self.assertEqual(self.scan()["alerts"], 3)
        (self.home / "project" / "reports.py").write_text("changed")
        with self.assertRaises(ValueError):
            self.scan()

    def test_validation_needs_new_subjects_before_any_model_call(self):
        self.start(ai=True)
        path = self.root / "check" / "events.jsonl"
        path.write_text(path.read_text().replace(digest(["check", 2]), digest(["train", 1])))
        self.worker.gap_author = Mock(side_effect=AssertionError)
        with self.assertRaisesRegex(ValueError, "separate subjects"):
            adapt.learn(self.worker, "reports")
        self.assertFalse(self.box.pending())

    def test_incomplete_holdout_is_not_authorized(self):
        self.start()
        path = self.root / "check" / "reviews.jsonl"
        rows = [json.loads(line) for line in path.read_bytes().splitlines()]
        next(r for r in rows if r["verdict"] == "incident")["verdict"] = "unknown"
        path.write_bytes(b"".join(json.dumps(r).encode()+b"\n" for r in rows))
        refused = adapt.learn(self.worker, "reports")
        self.assertIn("unreviewed_matches", refused["reasons"])
        self.assertFalse(self.box.pending())
