"""Causal order, evidence binding and independent review for supplemental rules."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from dynamic_immunity.control import gaps
from dynamic_immunity.control.model import digest
from dynamic_immunity.demo.gaps import create
from dynamic_immunity.immune import gap_rules as rules

NOW = 1800000000
RULE = dict(when="web.sensitive", after=["iam.risk", "host.process"], within=173)


def writer(output):
    author = Mock()
    author.name = "research-team"
    author.complete.return_value = json.dumps(output)
    return author


class Rules(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "demo"
        create(self.root)
        self.train, self.check, self.drift, self.incoming = (
            gaps.load(self.root / name, NOW) for name in ("train", "check", "drift", "incoming")
        )
        self.candidate = rules.propose(self.train, writer(RULE))["candidate"]

    def test_only_counts_and_known_vocabulary_reach_author(self):
        author = writer(RULE)
        draft = rules.propose(self.train, author)
        self.assertEqual(draft["state"], "needs_independent_review")
        self.assertEqual(draft["candidate"]["rule"], RULE)
        self.assertNotEqual(draft["candidate"]["local_rule"], RULE)
        author.complete.assert_called_once()
        prompt = author.complete.call_args.args[1]
        self.assertEqual(author.complete.call_args.kwargs["role"], "research")
        for e in self.train.events:
            for value in (e.id, e.actor, str(e.at), self.train.manifest["scope"]):
                self.assertNotIn(value, prompt)
        for item in json.loads(prompt)["evidence"]:
            self.assertEqual(set(item), {"when", "after", "within", "subjects", "hits", "controls",
                                         "normal", "unknown", "incomplete", "hit_span"})
        self.assertNotIn('"edr"', prompt)
        author.reset_mock()
        self.assertEqual(rules.propose(self.incoming, author)["state"], "insufficient_clean_evidence")
        author.complete.assert_not_called()

    def test_advisory_adds_exactly_the_missed_rows_and_keeps_existing_alerts(self):
        report = rules.verify(self.train, self.check, self.candidate, references=True)
        self.assertEqual(report["state"], "human_review_required")
        self.assertFalse(report["enforcement"])
        self.assertEqual((report["baseline_hits"], report["combined_hits"]), (2, 5))
        found = report["assessment"]
        self.assertEqual((found["added_hits"], found["already_detected"], found["new_subjects"]), (3, 2, 3))
        self.assertEqual({f["id"] for f in found["findings"]},
                         {f["id"] for f in gaps.audit(self.check, references=True)["misses"]})
        alerts = rules.shadow(self.train, self.check, self.candidate, self.incoming)
        self.assertEqual(alerts["review_count"], 3)
        events = {e.id: e for e in self.incoming.events}
        for alert in alerts["findings"]:
            target = events[alert["id"]]
            a, b = (events[k] for k in alert["prior"])
            self.assertTrue(a.at < b.at < target.at and a.actor == b.actor == target.actor)
            self.assertEqual(target.status, "clear")

    def test_rejection_is_recomputed_and_cannot_be_bypassed_by_shadow(self):
        outcome = rules.verify(self.train, self.drift, self.candidate)
        self.assertEqual(outcome["state"], "rejected")
        self.assertEqual(outcome["assessment"]["reasons"], ["new_false_positives"])
        with self.assertRaises(ValueError):
            rules.shadow(self.train, self.drift, self.candidate, self.incoming)
        with self.assertRaises(ValueError):
            rules.shadow(self.train, self.check, self.candidate, self.drift)
        for change in (dict(author="local"), dict(training=digest(1)), dict(fit={}),
                       dict(rule=dict(RULE, within=60)), dict(extra="yes")):
            with self.assertRaises(ValueError):
                rules.verify(self.train, self.check, dict(self.candidate, **change))

    def test_time_cutoff_ids_and_scope(self):
        with self.assertRaises(ValueError):
            rules.verify(self.train, self.train, self.candidate)
        for change in (dict(at=self.train.end), dict(id=self.train.events[0].id)):
            original = vars(self.check.events[0]).copy()
            vars(self.check.events[0]).update(change)
            with self.assertRaises(ValueError):
                rules.verify(self.train, self.check, self.candidate)
            vars(self.check.events[0]).update(original)
        self.check.manifest["tools"].append("other")
        with self.assertRaises(ValueError):
            rules.verify(self.train, self.check, self.candidate)

    def test_lack_of_control_or_unknown_blocks_acceptance(self):
        row = next(e for e in self.check.events if e.status == "clear" and e.verdict == "incident")
        row.verdict = "unknown"
        def reasons():
            return rules.verify(self.train, self.check, self.candidate)["assessment"]["reasons"]
        self.assertIn("unreviewed_matches", reasons())
        row.decisions["edr"] = "unknown"
        self.assertIn("incomplete_coverage", reasons())
        for e in self.check.events:
            if e.fact == RULE["when"] and e.verdict == "normal":
                e.verdict = "unknown"
        self.assertIn("insufficient_normal_controls", reasons())

    def test_no_credit_without_unseen_subjects(self):
        for person in range(8):
            for event in self.check.events:
                if event.actor == digest(["check", person]):
                    event.actor = digest(["train", person])
        result = rules.verify(self.train, self.check, self.candidate)
        self.assertEqual(result["state"], "rejected")
        self.assertIn("no_new_incident_subject", result["assessment"]["reasons"])
        self.assertIn("no_new_normal_control", result["assessment"]["reasons"])

    def test_no_same_second_tie_break_or_reverse_order(self):
        rule = rules.Rule.read(RULE)
        event = next(e for e in self.train.events if e.fact == rule.when)
        past = {}
        for fact, ago in zip(rule.after, (173, 40)):
            past[fact] = gaps.Event(digest(fact), event.at - ago, event.actor, fact)
        self.assertTrue(rule.matches(event, past))
        for a, b in [(174, 40), (40, 40), (39, 40), (173, 0), (173, -1)]:
            past["iam.risk"].at, past["host.process"].at = event.at - a, event.at - b
            self.assertFalse(rule.matches(event, past))

    def test_proposals_are_typed_and_unsafe_choices_never_fall_back(self):
        for change in (dict(when="iam.active"), dict(when="not-a-signal"), dict(within=True),
                       dict(within=3601), dict(after=[]), dict(after=["host.process"] * 2),
                       dict(after=["database.bulk"]), dict(command="deny")):
            with self.assertRaises(ValueError):
                rules.propose(self.train, writer(dict(RULE, **change)))
        unsafe = rules.propose(self.train, writer(dict(RULE, after=["host.process"])))
        self.assertEqual(unsafe["state"], "rejected")
        self.assertIn("new_false_positives", unsafe["candidate"]["fit"]["reasons"])
        with self.assertRaises(ValueError):
            rules.verify(self.train, self.check, unsafe["candidate"])

    def test_other_domains_use_the_same_engine(self):
        for batch in ("train", "check"):
            file = self.root / batch / "events.jsonl"
            file.write_text(file.read_text().replace("web.sensitive", "database.bulk")
                            .replace("iam.risk", "cloud.access").replace("host.process", "network.egress"))
        train, check = (gaps.load(self.root / k, NOW) for k in ("train", "check"))
        draft = rules.propose(train)["candidate"]
        self.assertEqual(draft["rule"]["when"], "database.bulk")
        self.assertEqual(rules.verify(train, check, draft)["assessment"]["added_hits"], 3)
