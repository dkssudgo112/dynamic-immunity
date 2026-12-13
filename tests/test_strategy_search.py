"""The search policy itself must earn its place without touching real services."""
import json
import unittest
from dataclasses import replace
from unittest.mock import patch

from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.immune import curriculum, evolution, induction, lifecycle, research
from dynamic_immunity.rules import Rule
from test_defender import FakeOutbox
from test_engine import get, make_engine, tearDownModule


def alternatives(route="/orders"):
    deny = [f"GET {route}?region={region}&format={fmt}&mode={mode}&page={n}"
            for region, fmt, mode in (("all", "full", "local"), ("one", "brief", "annual"))
            for n in range(3)]
    deny.append(f"GET {route}?region=one&format=brief&mode=annual&page=11")
    allow = [f"GET {route}?region={region}&format={fmt}&mode={mode}&page={i}"
             for i, (region, fmt, mode) in enumerate((("one", "full", "local"), ("all", "brief", "local"),
                                                       ("one", "brief", "local"), ("one", "brief", "weekly")))]
    return {"allow": allow, "deny": deny}


class Comparison(unittest.TestCase):
    def test_independent_audit_complete_and_lossless(self):
        deck = curriculum.deck("selection", 1)
        base = research.score(research.BASE, deck)
        other = research.score("fields", deck)

        def decide(rows):
            return research.compare(deck, research.BASE, base, "fields", rows)

        self.assertEqual(decide(other), "improved")
        self.assertEqual(decide(other[:-1]), "incomplete")
        self.assertEqual(decide(base), "mismatch")
        self.assertEqual(decide(research.score("fields", curriculum.deck("audit", 1))), "mismatch")
        for change, reason in (({"hits": frozenset()}, "regression"), ({"harm": 1}, "unsafe"),
                               ({"trials": 25}, "unsafe"), ({"errors": 1}, "unsafe")):
            self.assertEqual(decide([replace(other[0], **change)] + other[1:]), reason)
        self.assertEqual(research.compare(deck, "fields", other, "fields", other), "tie")

    def test_no_cherry_picking_after_failed_audit(self):
        actual, count = research.score, 0

        def grade(name, tasks):
            nonlocal count
            rows = actual(name, tasks)
            if tasks[0].key == curriculum.deck("audit", 1)[0].key and name != research.BASE:
                count += 1
                rows[0] = replace(rows[0], harm=1)
            return rows
        with patch.object(research, "score", grade):
            state, log = research.step({}, 1, [])
        self.assertEqual(count, 1)
        self.assertEqual(log["audit"]["result"], "unsafe")
        self.assertEqual(state["active"], research.BASE)

    def test_operators_solve_different_problems_with_shared_controls(self):
        deck = curriculum.deck("holdback", 789)
        for name in research.PLANS:
            scores = research.score(name, deck)
            self.assertTrue(all(not row.harm and not row.errors for row in scores))
            self.assertLessEqual(max(s.trials for s in scores), evolution.MAX_TRIALS)
        full = research.score("+".join(induction.OPERATORS), deck)
        self.assertEqual(len(research.summarize(deck, full)["solved"]), 8)
        self.assertEqual(len({t.key for t in deck + curriculum.deck("holdback", 790)}), 2 * len(deck))

    def test_planner_can_only_schedule_a_bounded_number_of_known_experiments(self):
        state, log = research.step({}, 1, [], lambda ctx: ["unknown", "depth", "depth", {}, *induction.OPERATORS])
        names = [row["plan"] for row in log["attempts"]]
        self.assertEqual(len(names), research.LIMIT)
        self.assertEqual(names, ["depth", "fields", "branches"])
        self.assertTrue(research.valid(state))
        state["active"] = "unreviewed"
        reset, log = research.step(state, 2, [])
        self.assertEqual(log["result"], "rollback")
        self.assertEqual(reset["active"], research.BASE)

    def test_independent_clients_per_alternative_and_bounded_shape(self):
        case = next(t.case for t in curriculum.deck("test", 1) if t.family == "either")
        case.owners = ["one"] * 3 + ["two"] * 4
        self.assertIsNone(evolution.evaluate(case, [], policy=induction.OPERATORS)[0])
        case.owners = ["one", "two"] * 3 + ["one"]
        self.assertIsNotNone(evolution.evaluate(case, [], policy=induction.OPERATORS)[0])
        large = frozenset(("args", str(n)) for n in range(65))
        self.assertIsNone(induction.infer([large] * 2, [frozenset()], induction.OPERATORS))

    def test_sparse_context_requires_supported_pairs_until_direct_contrasts_arrive(self):
        def facts(*labels):
            return frozenset(("args", item) for item in labels)
        required = facts("scope=all")
        rows = [required | facts("format=book", "area=east"),
                required | facts("format=sheet", "area=west"),
                required | facts("format=note", "area=south")]
        normal = [facts("scope=one", "format=book", "area=west")]
        self.assertTrue(induction.context_supported(rows, normal, required, "single"))
        self.assertFalse(induction.context_supported(rows, normal, required, "adaptive"))
        normal += [facts("scope=one") | (r - required) for r in rows[:2]]
        self.assertTrue(induction.context_supported(rows, normal, required, "adaptive"))
        self.assertFalse(induction.context_supported(rows, normal, required, "pairs"))
        normal.append(facts("scope=one", "format=note", "area=north"))
        self.assertFalse(induction.context_supported(rows, normal, required, "adaptive"))

    def test_weak_contrasts_with_a_hidden_category_or_unseen_pair_need_more_evidence(self):
        def facts(*items):
            return frozenset(("args", item) for item in items)
        terms = facts("access=all", "copy=full")
        contexts = [facts("team=one", "plan=a", "slot=1"), facts("team=one", "plan=a", "slot=2"),
                    facts("team=two", "plan=b", "slot=1"), facts("team=two", "plan=b", "slot=2")]
        rows = [terms | c for c in contexts]
        normal = [facts("access=all") | contexts[0], facts("copy=full") | contexts[0]]
        self.assertTrue(induction.context_supported(rows, normal, terms, "adaptive"))
        new = [facts("team=one", "plan=b", "slot=1"), facts("team=one", "plan=b", "slot=2")]
        self.assertFalse(induction.context_supported(rows, normal+new, terms, "adaptive"))
        self.assertTrue(induction.context_supported(rows, normal+new[:1]*2, terms, "adaptive"))
        more = [facts("access=all") | contexts[1], facts("copy=full") | contexts[1]]
        self.assertTrue(induction.context_supported(rows, normal+new+more, terms, "adaptive"))
        constant = [r | facts("region=east") for r in rows]
        single = [r | facts("region=east") for r in normal] + [facts("region=west")]
        self.assertFalse(induction.context_supported(constant, single, terms, "adaptive"))

    def test_a_fresh_audit_can_revoke_a_previously_promoted_plan(self):
        saved, _ = research.step({}, 1, [])
        actual = research.score
        key = curriculum.deck("audit", 2)[0].key

        def regression(name, tasks):
            scores = actual(name, tasks)
            if name == saved["active"] and tasks[0].key == key:
                scores[0] = replace(scores[0], hits=frozenset())
            return scores

        with patch.object(research, "score", regression):
            state, log = research.step(saved, 2, [])
        self.assertEqual(log["reason"], "audit_regression")
        self.assertEqual(state["active"], research.BASE)
        self.assertFalse(state["archive"])


class Activation(unittest.TestCase):
    def setUp(self):
        self.e, self.clock = make_engine()
        self.addCleanup(self.e.store.close)

    def warm(self):
        return [evolution.run(self.e)["search"] for _ in range(4)]

    def test_worker_evolves_when_empty_and_retains_on_tie(self):
        worker = Defender(self.e, Roster(self.e.config, providers=[]))
        worker.settings["timers"] = {"evolve": 30}
        worker.setup()
        for n in range(1, 6):
            self.clock.now += 31
            job, = worker.tick()["handled"]
            summary = job["result"]
            self.assertEqual(summary["search"]["generation"], n)
            log = self.e.store.get("research_last")
            self.assertNotEqual(log["selection"], log["audit"]["deck"])
            if n == 2:
                self.assertTrue(any(len(t["parents"]) == 2 for t in log["attempts"]))
            self.assertEqual(log["result"], "promoted" if n < 5 else "retained")
            self.assertFalse(summary["proposed"])
        self.assertFalse(self.e.store.events() or self.e.store.principals() or self.e.store.corpus())
        self.assertFalse(self.e.store.antibodies())
        self.assertNotIn("/library/", json.dumps(log))
        prior = self.e.store.get("evolution")
        evolution.run(self.e, preview=True)
        self.assertEqual(self.e.store.get("evolution"), prior)
        self.assertEqual(self.e.store.get("research_last"), log)

    def test_unchanged_training_miss_can_be_solved_by_later_strategy(self):
        self.e.config["learning"]["contracts"] = [alternatives()]
        results = [evolution.run(self.e) for _ in range(4)]
        self.assertEqual(results[0]["outcomes"], ["no_winner"])
        rid, = [rid for entry in results for rid in entry["proposed"]]
        data = self.e.store.antibody(rid)["rule"]
        self.assertEqual(data["_operators"], ["branches"])
        self.assertEqual(data["scope"], "untrusted")
        self.assertNotIn("page=", json.dumps(data))
        self.assertIn("any", data["match"]["all"][1])
        self.assertEqual(get(self.e, "/orders?mode=annual")[1].action, "allow")
        self.clock.now += 86401
        self.assertEqual(lifecycle.cycle(self.e)["promoted"], [rid])
        self.assertEqual(get(self.e, "/orders?mode=annual")[1].action, "deny")
        self.assertEqual(get(self.e, "/orders?region=all&format=full")[1].action, "deny")
        self.assertEqual(get(self.e, "/orders?region=one&format=full")[1].action, "allow")
        self.assertEqual(get(self.e, "/elsewhere?mode=annual")[1].action, "allow")

    def test_confounded_subgroups_are_not_a_department_policy(self):
        examples = alternatives()
        for k, group in (("allow", "blue"), ("deny", "red")):
            examples[k] = [sample + "&department=" + group for sample in examples[k]]
        self.e.config["learning"]["contracts"] = [examples]
        case, = evolution.contracts(self.e)
        bad, _ = evolution.evaluate(case, [], abstain=False)
        self.assertTrue(Rule.from_dict(dict(bad, id="demo")).matches(
            {"route": "/orders", "args": ["department=red"]}))
        for plan in ((), induction.OPERATORS):
            data, report = evolution.evaluate(case, [], policy=plan)
            self.assertIsNone(data)
            self.assertEqual(report["result"], "ambiguous")
        self.assertFalse(evolution.run(self.e)["proposed"])

    def test_failed_exam_stays_closed_across_strategy_changes_and_reordering(self):
        item = alternatives()
        item["allow"][-1] = "GET /orders?mode=annual&page=50"
        self.e.config["learning"]["contracts"] = [item]
        self.warm()
        lifecycle.keep(self.e, "server", "GET /orders?mode=quarterly", source="operator")
        item["allow"].reverse()
        self.assertEqual(evolution.run(self.e)["outcomes"], ["unchanged_failure"])
        self.assertFalse(self.e.store.antibodies())

    def test_only_operator_normals_can_reopen_a_training_ambiguity(self):
        item = {"deny": [f"GET /invoice?mode=annual&group=red&page={i}" for i in range(3)],
                "allow": [f"GET /invoice?mode=weekly&group=blue&page={i}" for i in range(3)]}
        self.e.config["learning"]["contracts"] = [item]
        self.assertEqual(evolution.run(self.e)["outcomes"], ["ambiguous"])
        lifecycle.keep(self.e, "server", "GET /invoice?mode=weekly&group=red", source="survey")
        self.assertEqual(evolution.run(self.e)["outcomes"], ["unchanged_failure"])
        lifecycle.keep(self.e, "server", "GET /invoice?mode=monthly&group=red", source="operator")
        rid, = evolution.run(self.e)["proposed"]
        row, = self.e.store.get("evolution_run_3")["cases"]
        self.assertEqual(row["extra_normals"], 1)
        self.assertNotIn("group=", json.dumps(self.e.store.antibody(rid)["rule"]))

    def test_false_positive_withdraws_dependency_but_keeps_unrelated_operators(self):
        self.warm()
        self.e.config["learning"]["contracts"] = [alternatives()]
        rid, = evolution.run(self.e)["proposed"]
        self.assertTrue(lifecycle.report_false_positive(self.e, rid))
        self.e.config["learning"]["contracts"] = [alternatives("/weekly")]
        result = evolution.run(self.e)
        self.assertEqual(result["search"]["result"], "rollback")
        self.assertFalse(result["proposed"])
        for s in self.warm():
            self.assertNotIn("branches", s["active"])
        self.assertIn("fields", s["active"])
        self.assertIn("depth", s["active"])
        self.assertEqual(self.e.store.get("evolution_revoked"), ["branches"])
        self.assertEqual(self.e.store.antibodies(states=("observing", "active")), [])

    def test_no_forged_lineage_or_duplicate_training_evidence(self):
        rule = {"title": "demo", "surface": "server", "_operators": ["branches"],
                "match": {"field": "route", "value": "/fictional"}}
        rid = lifecycle.propose(self.e, rule, origin="survey", evidence=[], preventive=True)["id"]
        lifecycle.report_false_positive(self.e, rid)
        self.assertIsNone(self.e.store.get("evolution_revoked"))
        item = alternatives()
        item["deny"].append("GET /orders?page=0&mode=local&format=full&region=all")
        self.e.config["learning"]["contracts"] = [item]
        with self.assertRaises(ValueError):
            evolution.run(self.e)

    def test_config_can_pin_original_search_without_disabling_the_checks(self):
        self.warm()
        self.e.config["learning"].update(strategy_search=False, contracts=[alternatives()])
        result = evolution.run(self.e)
        self.assertEqual(result["search"]["result"], "disabled")
        self.assertEqual(result["search"]["active"], research.BASE)
        self.assertEqual(result["profiles"], 60)
        self.assertFalse(result["proposed"])
        self.assertIn("skipped", evolution.run(self.e, reactive=True))

    def test_worker_reuses_the_strategy_on_new_incidents_after_a_busy_previous_pattern(self):
        self.warm()
        past = {"title": "Old workflow", "surface": "server", "match": {"all": [
            {"field": "route", "value": "/orders"}, {"field": "args", "op": "has", "value": "edition=old"}]}}
        rid = lifecycle.propose(self.e, past, origin="learned", evidence=[], preventive=True)["id"]
        self.clock.now += 86401
        self.assertEqual(lifecycle.cycle(self.e)["promoted"], [rid])
        for i in (1, 2):
            for _ in range(5):
                get(self.e, "/calendar", ip=f"192.0.2.{i}")
        self.clock.now += 700
        for i, line in enumerate(alternatives()["allow"]):
            event, _ = get(self.e, line[4:], ip=f"192.0.2.{i % 2 + 1}")
            self.e.feedback(event.id, status=200)
            self.clock.now += 1
        for i, line in enumerate(alternatives()["deny"]):
            ip = f"192.0.2.{i % 2 + 10}"
            self.e.escalate("ip:" + ip, stage="watch", reason="confirmed test label")
            get(self.e, line[4:], ip=ip)
            self.clock.now += 1
        for index in range(42):
            ip = "192.0.2.40"
            self.e.escalate("ip:" + ip, stage="watch", reason="previous label")
            get(self.e, f"/orders?edition=old&page={index}", ip=ip)
            self.clock.now += 2
        self.clock.now += 10
        worker = Defender(self.e, Roster(self.e.config, providers=[]))
        jobs = worker.tick(max_items=10)["handled"]
        reaction, = [r["result"] for r in jobs if r["kind"] == "adapt"]
        self.assertEqual(reaction["search"]["result"], "reused")
        self.assertEqual(reaction["search"]["generation"], 4)
        new, = reaction["proposed"]
        saved = self.e.store.antibody(new)
        self.assertEqual(saved["rule"]["_operators"], ["branches"])
        self.assertEqual(len(saved["evidence"]), 7)
        self.assertEqual(self.e.store.antibody(rid)["state"], "active")

    def test_practice_notifies_on_last_round_misses_even_if_the_final_exam_passes(self):
        self.warm()
        outbox = FakeOutbox()
        worker = Defender(self.e, Roster(self.e.config, providers=[]), outbox)
        before = self.e.store.get("evolution")
        result = {"generations": [{"escaped": 2, "worked": 7}], "open_at_end": 0, "archive": 4,
                  "exam": [10, 10], "open_examples": []}
        with patch("dynamic_immunity.immune.arena.spar", return_value=result) as spar:
            summary = worker.spar()
        self.assertEqual(spar.call_args.kwargs["writer"].active, before["research"]["active"])
        self.assertEqual(self.e.store.get("evolution"), before)
        self.assertEqual(summary["got_through_last_day"], [2, 7])
        self.assertIn("missed 2 of 7", outbox.sent[0]["body"])
