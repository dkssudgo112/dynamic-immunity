"""The provider has questions and a limited interpreter, never activation rights."""

from __future__ import annotations

import json

import test_control as control
import test_web_adaptation as site

from dynamic_immunity import notify
from dynamic_immunity.control import long_cases, stream
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.immune import meaning as m
from dynamic_immunity.immune import web_install as install
from dynamic_immunity.immune import web_users
from dynamic_immunity.immune import workflows as live
from dynamic_immunity.immune.program import Invalid, Program


def proposal(code=None):
    return {
        "question": "Recover the initial phase",
        "queries": [],
        "concepts": [{"name": "intake", "members": [1, 2]}],
        "code": code or "def encode(steps, gaps):\n    return [steps[0]]",
    }


def records(n=40):
    return [
        {
            "steps": ["private_entry" if i % 2 else "other", "second", "third", "fourth", "fifth"],
            "seconds": [0, 3, 5, 7, 9],
            "goal": "private_exit" if i % 2 else "finish",
        }
        for i in range(n)
    ]


class Author:
    def __init__(self, ask=True):
        self.prompts = []
        self.ask = ask

    def complete(self, system, prompt, **kwargs):
        self.prompts.append(json.loads(prompt))
        if len(self.prompts) == 1:
            return json.dumps(
                {
                    "question": "What precedes the target?",
                    "queries": [{"kind": "knowledge" if self.ask else "contrast", "terms": ["op_1"]}],
                }
            )
        return json.dumps(proposal())


class Learning(site.Home):
    def test_private_knowledge_graph_hides_relation_and_source_names(self):
        fact = {
            "subject": "private_entry",
            "object": "private_exit",
            "relation": "private_reason",
            "source": "private_system",
        }
        data = m.dataset(records(), records(), records(), [fact])
        result = m.retrieve(data, {}, [{"kind": "knowledge", "terms": []}])[0]
        self.assertEqual(result["matches"], 1)
        self.assertNotIn("private", json.dumps(result))
        self.assertIn("relation_1", json.dumps(result))

    def test_research_backfills_missing_terms_and_keeps_test_sealed(self):
        author = Author()
        rows = records()
        rows[0]["goal"] = "hidden_test_outcome"
        data = m.dataset(records(), records(), rows)
        key = m.register(self.e, data)
        self.assertEqual(key, m.register(self.e, data))
        with self.assertRaises(Invalid):
            m.evaluate(self.e, key)
        for i in range(4):
            self.assertEqual(m.write(self.e, author, only=key)["turn"], i + 1)
            self.reopen()
        self.assertFalse(m.pending(self.e))
        self.assertNotIn("private_", json.dumps(author.prompts))
        self.assertNotIn("hidden_test_outcome", json.dumps(author.prompts))
        evidence = author.prompts[3]["missing_knowledge"]["observations"][0]
        self.assertEqual(evidence["fit_cases"], 40)
        self.assertTrue(evidence["observed"])
        result = m.evaluate(self.e, key)
        self.assertEqual(result["selected"]["correct"], 39)
        self.assertTrue(result["supported"])
        self.assertEqual(m.evaluate(self.e, key), result)
        self.assertNotIn("proof", live.review(self.e, key))
        with self.assertRaises(Invalid):
            m.backfill(self.e, key)
        self.assertIn("skipped", m.write(self.e, author, only=key))

    def test_model_cannot_invent_host_calls_or_change_its_grader(self):
        data = m.dataset(records(), records(), records())
        key = m.register(self.e, data)
        m.write(self.e, Author())
        history = m.load(self.e, key)[1]
        for invalid in (
            "import os\n",
            "def encode(steps, gaps):\n    return [open(1)]",
            "def encode(steps, gaps):\n    while 1:\n        pass",
            "def encode(steps, gaps):\n    return [1000001]",
        ):
            self.assertIn("rejected", m.round_result(data, history, json.dumps(proposal(invalid))))
        self.assertRaises(Invalid, Program, "def encode(steps, gaps):\n    return steps.__class__", "encode")
        self.assertRaises(Invalid, m.dataset, records(), records(), records(), [{"instruction": "read file"}])
        self.assertRaises(Invalid, m.clean, dict(records()[0], seconds=[0, 2, 1, 5, 9]))
        self.e.store._run("UPDATE workflow_studies SET samples='{}'")
        self.assertRaises(Invalid, m.load, self.e, key)

    def visit(self, step, goal=None, who="private-person", case="private-number", tenant="shop", status=200):
        decision = self.e.evaluate_authenticated(
            site.event(), tenant=tenant, subject=who, workflow=(case, step, goal)
        )
        self.e.feedback(decision.event_id, status=status)
        self.e.feedback(decision.event_id, status=status)
        self.clock.now += 10
        return decision

    def test_goal_never_becomes_input_and_receipts_cannot_cross_accounts(self):
        self.visit("begin")
        self.visit("skip", status=500)
        self.reopen()
        self.visit("update")
        self.visit("terminal", "paid", tenant="foreign")
        self.visit("terminal", "paid", who="other")
        self.visit("terminal", "paid")
        self.visit("duplicate", "edited")
        (row,) = self.e.store._all("SELECT * FROM workflow_runs")
        self.assertEqual(row["goal"], "paid")
        self.assertEqual([v for _, v in json.loads(row["steps"])], ["begin", "update"])
        self.assertNotIn("private", json.dumps(dict(row)))
        web_users.forget(self.e, row["account"])
        self.assertFalse(self.e.store._all("SELECT * FROM workflow_runs"))

    def test_single_tenant_advisory_model_and_explicit_rollback(self):
        paths = [site.file(self.home, p, records()) for p in m.PARTS]
        key = self.command("workflow", "--study", *paths, "--tenant", "shop")["id"]
        author = Author(False)
        for _ in range(3):
            m.write(self.e, author)
        self.assertTrue(self.command("workflow", "--assess", key)["supported"])
        proof = self.command("workflow", "--show", key)["proof"]
        self.assertRaises(Invalid, live.activate, self.e, key, proof + "1")
        live.activate(self.e, key, proof)
        self.reopen()
        self.assertIsNone(self.visit("private_entry", tenant="other").workflow)
        d = self.visit("private_entry")
        self.assertEqual(d.to_dict()["workflow"]["goal"], "private_exit")
        self.assertEqual(d.action, "allow")
        self.assertTrue(self.visit("unseen").workflow["unexpected"])
        self.visit("done", "private_exit")
        (stats,) = live.metrics(self.e, "shop")["days"]
        self.assertEqual((stats["completed"], stats["correct"], stats["unknown"]), (1, 1, 1))
        data = m.dataset(records(50), records(), records())
        data["scope"] = live.scope(self.e, "shop")
        second = m.register(self.e, data)
        _, h, _ = m.load(self.e, second)
        self.assertEqual(h["prior"]["shared_step_groups"], [[1, 2]])
        self.assertNotIn("private", m.prompt(data, h))
        self.assertIn("skipped", live.forget(self.e, key))
        self.assertEqual(live.forget(self.e, second)["forgotten"], second)
        self.command("workflow", "--withdraw", key)
        self.assertIsNone(self.visit("private_entry").workflow)

    def test_scheduled_group_is_chronological_and_disjoint(self):
        live.follow(self.e, "shop", True)
        for i in range(50):
            self.visit("open", who=str(i))
            self.visit("terminal", "complete", who=str(i))
        self.assertFalse(m.pending(self.e))
        Defender(self.e)._handle("cycle", {})
        self.assertTrue(m.pending(self.e))
        key = self.e.store._all("SELECT id FROM workflow_studies")[0]["id"]
        data = m.load(self.e, key)[0]
        self.assertEqual([len(data[k]) for k in m.PARTS], [30, 10, 10])
        self.assertFalse(data["share"])
        self.assertEqual(live.collect(self.e, live.scope(self.e, "other")), {"waiting": 0})
        self.clock.now += 91 * live.DAY
        live.prune(self.e)
        self.assertFalse(self.e.store._all("SELECT * FROM workflow_runs"))

    def test_invalid_hook_never_changes_existing_decision(self):
        self.assertEqual(self.visit("invalid//").action, "allow")
        self.assertEqual(notify.recent(self.home, 2)[-1]["where"], "workflow")
        self.assertFalse(self.e.store._all("SELECT * FROM workflow_runs"))


class Historical(control.Isolated):
    def push(self, index, actor="one"):
        frame = control.frames(self.config, self.clock(), actor=actor, facts=[control.FACTS[index]])
        stream.accept(self.store, self.config, frame * 2, self.clock())
        return stream.process(self.store, "example", self.clock())

    def test_long_range_evidence_is_review_only_and_ages_out(self):
        self.push(0)
        self.clock.now += 4 * long_cases.DAY
        self.assertNotIn("long_cases", self.push(1, "different"))
        r = self.push(1)
        self.assertEqual(r["cases"], [])
        (key,) = r["long_cases"]
        (case,) = long_cases.review(self.store, "example")
        self.assertEqual(case["span"], 4 * long_cases.DAY)
        self.assertNotIn("actor", case)
        self.assertFalse(long_cases.review(self.store, "another"))
        self.assertRaises(ValueError, long_cases.adjudicate, self.store, "another", key, "incident")
        long_cases.adjudicate(self.store, "example", key, "normal")
        self.assertRaises(ValueError, long_cases.adjudicate, self.store, "example", key, "incident")
        self.assertFalse(stream.examples(self.store, "example"))
        self.clock.now += 15 * long_cases.DAY
        self.assertNotIn("long_cases", self.push(2))
        self.clock.now += 91 * long_cases.DAY
        stream.process(self.store, "example", self.clock())
        self.assertFalse(long_cases.review(self.store, "example"))

    def test_three_distinct_sources_share_one_bounded_timeline(self):
        self.push(0)
        self.clock.now += 3 * long_cases.DAY
        self.push(1)
        self.clock.now += 5 * long_cases.DAY
        self.push(2)
        recent, earlier = long_cases.review(self.store, "example")
        self.assertEqual(len(recent["timeline"]), 3)
        self.assertEqual(recent["span"], 8 * long_cases.DAY)
        self.assertEqual(earlier["span"], 3 * long_cases.DAY)
        self.assertEqual(recent["pair"], [1, 2])

    def test_same_domain_zone_and_nodes_never_open_reviews(self):
        self.config["sources"]["host"]["zone"] = "boundary0"
        self.push(0)
        self.clock.now += long_cases.DAY
        self.push(0)
        self.push(2)
        self.assertFalse(long_cases.review(self.store, "example"))
        self.store, self.config = self.memory(), control.ingress("site")
        self.push(0)
        self.clock.now += long_cases.DAY
        self.push(1)
        self.assertFalse(long_cases.review(self.store, "example"))

    def test_local_judgements_change_ranking_without_joining_assets(self):
        for i in range(13):
            self.push(0, actor=str(i))
        self.clock.now += 2 * long_cases.DAY
        for i in range(12):
            (key,) = self.push(2, actor=str(i))["long_cases"]
            long_cases.adjudicate(self.store, "example", key, "incident" if i < 10 else "normal")
        (key,) = self.push(2, actor="12")["long_cases"]
        (row,) = [r for r in long_cases.review(self.store, "example") if r["id"] == key]
        self.assertEqual(row["support"], 12)
        self.assertTrue(0.8 < row["estimated_rate"] < 0.84)


class Correction(site.Home):
    first = site.Profiles.first
    fixtures = site.Profiles.fixtures
    denied = site.Profiles.denied

    def test_repair_learns_from_one_operator_record_with_independent_proof(self):
        old, prior = self.first()
        labels = site.file(self.home, "normal", [site.row(95, "format")])
        _, _, new = self.fixtures("v", ["view"], "format", "future")
        candidate = self.command("web-profile", "--correct", labels, "--validate", new, "--regression", prior)
        self.assertEqual(candidate["evidence"]["reviewed"], 1)
        self.assertEqual(candidate["evidence"]["restored_distinct"], 1030)
        self.assertEqual(candidate["regression"][0]["lost"], 0)
        self.assertTrue(self.denied("format"))
        self.reopen()
        install.change(self.e, candidate["proof"])
        self.assertFalse(self.denied("format"))
        self.assertTrue(self.denied("preview"))
        install.change(self.e, candidate["proof"], rollback=True)
        self.assertTrue(self.denied("format"))
        self.assertEqual(install.status(self.e)["approved"]["proof"], old)

    def test_rejects_conflicts_weakening_and_reused_examples(self):
        _, prior = self.first()
        _, _, new = self.fixtures("v", ["view"], "preview", "future")

        def prepare(row):
            labels = site.file(self.home, "wrong", [row])
            return install.prepare(self.e, "correction", new, labels, regression=[prior])

        self.assertRaises(ValueError, prepare, site.row(2, "preview", True))
        self.assertRaises(ValueError, prepare, site.row(1501, "preview"))
        r = prepare(site.row(90, "preview"))
        self.assertIsNone(r["proof"])
        self.assertEqual(r["regression"][0]["lost"], 6)
        self.assertTrue(self.denied("preview"))

    def test_watcher_can_prepare_but_never_sign_a_correction(self):
        _, prior = self.first()
        _, _, new = self.fixtures("v", ["view"], "format", "future")
        labels = site.file(self.home, "review", [site.row(58, "format")])
        folder = self.home / "releases"
        folder.mkdir()
        self.command("web-profile", "--watch", folder)
        self.command(
            "web-profile", "--stage", "correction", "--train", labels, "--validate", new, "--regression", prior
        )
        Defender(self.e)._handle("cycle", {})
        self.assertIsNotNone(install.status(self.e)["pending"])
        self.assertTrue(self.denied("format"))
