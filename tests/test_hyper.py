"""Model authorship, bounded interpretation and independent next-generation comparisons."""
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import ProviderError, Roster
from dynamic_immunity.immune import evolution, hyper, induction, lifecycle
from dynamic_immunity.immune.program import Invalid, Program
from test_engine import make_engine, get, tearDownModule


def ledger():
    categories = ("north", "south", "west", "east", "central")
    return {"deny": [f"GET /ledger?team={t}&view={t}&page={i}" for t in categories for i in range(3)],
            "allow": [f"GET /ledger?{field}={t}" for t in categories for field in ("team", "view")]
                     + ["GET /ledger?team=west&view=north"]}


class Author:
    name = "openai"
    kind = "api"

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def complete(self, system, prompt, **kwargs):
        self.calls.append(json.loads(prompt))
        if not self.answers:
            raise ProviderError("offline")
        return json.dumps(self.answers.pop(0))


class Interpreter(unittest.TestCase):
    def test_no_host_language_escape_even_on_an_unvisited_branch(self):
        for snippet in ("import os", "x = denied.__class__", "x = open(1)", "exec(0)",
                        "return learn(denied, normal)", "x = [1 for i in normal]", "raise Exception()",
                        "x = lambda: 3", "x = globals()", "x = 1.5", "def sub(): pass"):
            with self.subTest(snippet=snippet), self.assertRaises(Invalid):
                Program("def learn(denied, normal):\n    if False:\n        " + snippet + "\n    return []", "learn")

    def test_runtime_caps_and_copy_semantics(self):
        for snippet in ("while 1: pass", "v=2**20000", "v=1<<500", "v=range(193)",
                        "denied[0]=3", "denied.append(1)", "v=1//0", "v=normal[55]", "v=[]\n    v.append(v)"):
            source = "def learn(denied, normal):\n    " + snippet + "\n    return []"
            with self.subTest(snippet=snippet), self.assertRaises(Invalid):
                Program(source, "learn").run([3], [4], fuel=1500)
        with self.assertRaises(Invalid):
            Program('def revise(history):\n    return [7, "test"]', "revise").run([[1]])
        code = "def learn(denied, normal):\n    answer=[]\n    for n in denied:\n        answer.append(n)\n    return answer"
        compiled = Program(code, "learn")
        self.assertEqual(compiled.run([4, 5], [1]).value, [4, 5])
        self.assertEqual(compiled.run([6], [3]).value, [6])

    def test_refuses_values_outside_the_vocabulary_and_singletons(self):
        task, _ = hyper._task("easy", "fresh")
        for proposal in ("[1 << 115]", "[-1]", "[1]", "[1,1]", "[3]"):
            code = "def learn(denied, normal):\n    return " + proposal
            self.assertIsNone(hyper.propose(task, Program(code, "learn"))[0])

    def test_overlapping_support_cannot_stand_in_for_two_exclusive_examples(self):
        case, _ = hyper._task("overlap", "separate")
        code = Program(hyper.bootstrap()["champion"]["learn"], "learn")
        self.assertTrue(hyper.propose(case, code)[0])
        first = next(i for i, row in enumerate(case.deny[:-1]) if len(row["args"]) == 4)
        case.deny.pop(first)
        self.assertIsNone(hyper.propose(case, code)[0])

    def test_near_identical_overlapping_branches_need_extra_evidence(self):
        left = frozenset({("args", "one"), ("args", "two"), ("args", "three")})
        right = (left - {("args", "three")}) | {("args", "four")}
        self.assertFalse(induction.corroborated(left, [left, right], 2))
        self.assertTrue(induction.corroborated(left, [left, right], 3))


class SelfImprovement(unittest.TestCase):
    def setUp(self):
        self.e, self.clock = make_engine()
        self.addCleanup(self.e.store.close)

    def test_reproduce_the_two_actual_children_and_meta_promotion(self):
        result = json.loads((Path(__file__).parents[1] / "benchmarks/results/agent-lineage.json").read_text())
        earlier = {k: "".join(v) for k, v in result["earlier"].items()}
        control = {k: "".join(v) for k, v in result["control_child"].items()}
        # This comparison predates the CLI generation. Replay the original, frozen publication.
        previous = self.cli_lineage()["previous"]
        self.assertEqual(evolution.digest(previous), "cf8191aba4cbff1d1af5f5f6c704523edae0829139bba9f9ae35585a04d91387")
        current = {"champion": {k: "".join(previous[k]) for k in hyper.NAMES},
                   "researcher": "".join(previous["researcher"])}
        parent = {"version": hyper.VERSION, "generation": 2, "champion": earlier, "researcher": hyper.SEED_REVISE,
                  "challenger": current["researcher"], "archive": [], "history": []}
        parent["stamp"] = hyper._seal(parent)
        author = Author(control, current["champion"])
        state, report = hyper.generation(parent, author)
        self.assertNotEqual(author.calls[0]["instruction"], author.calls[1]["instruction"])
        self.assertEqual(author.calls[0]["parent"], author.calls[1]["parent"])
        self.assertTrue(report["learner_promoted"] and report["researcher_promoted"])
        for old, new in zip(result["rounds"][-1]["children"], report["children"]):
            self.assertEqual(old["audit"], new["audit"])
            self.assertEqual(old["selection"], new["selection"])
        self.assertEqual(state["researcher"], current["researcher"])
        self.assertTrue(hyper.valid(state))
        self.assertEqual(len(state["archive"]), 2)
        again = Author(current["champion"], current["champion"])
        hyper.generation(state, again)
        self.assertEqual(again.calls[0]["researcher"], current["researcher"])

    def cli_lineage(self):
        path = Path(__file__).parents[1] / "benchmarks/results/agent-cli-lineage.json"
        return json.loads(path.read_bytes())

    def test_cli_generation_beats_the_previous_release_on_all_fixed_decks(self):
        lineage = self.cli_lineage()
        active = lineage["candidate"]
        self.assertEqual(evolution.digest(active), "46fbc5c1343c826461e501ceadfcee8d379bff527cad68028e47785a2e8ab85a")
        agent = {k: "".join(active[k]) for k in hyper.NAMES}
        old = {k: "".join(lineage["previous"][k]) for k in hyper.NAMES}
        other = {k: "".join(lineage["other_child"][k]) for k in hyper.NAMES}
        previous = {"version": hyper.VERSION, "generation": 0, "champion": old, "archive": [],
                    "researcher": "".join(lineage["previous"]["researcher"]), "challenger": old["revise"],
                    "history": [{"learner_promoted": True}]}
        previous["stamp"] = hyper._seal(previous)
        writer = Author(agent, other)
        writer.name = "codex"
        state, report = hyper.generation(previous, writer)
        self.assertGreater(report["retention"]["enterprise_episodes"], 0)
        self.assertEqual(report["retention"]["rejected"], 0)
        historical = {k: v for k, v in report.items() if k != "retention"}
        historical["children"] = [{k: v for k, v in child.items() if k != "retention"} for child in report["children"]]
        for key, value in historical.items():
            self.assertEqual(lineage["round"][key], value)
        self.assertTrue(report["learner_promoted"])
        self.assertFalse(report["researcher_promoted"])
        self.assertEqual(state["champion"], agent)
        self.assertEqual(state["researcher"], "".join(active["researcher"]))
        replay = lineage["replay"]
        totals = {"before": [0]*8, "after": [0]*8}
        for i in range(replay["decks"]):
            deck = hyper.deck(replay["phase"], i)
            before, after = (hyper.grade(a["learn"], deck) for a in (old, agent))
            self.assertTrue(after.beats(before))
            self.assertEqual(before.hits, after.hits)
            for k, grade in (("before", before), ("after", after)):
                totals[k] = [x + y for x, y in zip(totals[k], grade.row())]
        self.assertEqual(totals, {k: replay[k] for k in totals})

    def test_faster_child_must_keep_prior_contracts_and_only_safe_children_can_become_parents(self):
        frozen = self.cli_lineage()["candidate"]
        old = {k: "".join(frozen[k]) for k in hyper.NAMES}
        parent = dict(hyper.bootstrap(), champion=old)
        parent["history"] = [dict(parent["history"][0], active=hyper.identifier(old))]
        parent["stamp"] = hyper._seal(parent)
        champion = hyper.bootstrap()["champion"]
        shortened = champion["learn"].replace("    clauses=[]", "    if len(denied)>12:\n        return []\n    clauses=[]")
        self.assertNotEqual(shortened, champion["learn"])
        weak = dict(champion, learn=shortened)
        self.e.config["learning"]["contracts"] = [ledger()]
        self.e.store.put("hyper", parent)
        provider = Author(weak, weak)
        report = hyper.train(self.e, provider)
        self.assertEqual(report["retention"]["solved_contracts"], 1)
        self.assertEqual(report["retention"]["rejected"], 2)
        self.assertEqual(report["children"][0]["retention"]["lost_contracts"], 1)
        self.assertEqual(report["children"][0]["audit"][0], report["before"][0])
        self.assertLess(report["children"][0]["audit"][7], .9 * report["before"][7])
        self.assertFalse(report["learner_promoted"] or report["researcher_promoted"])
        self.assertEqual(hyper.installed(self.e)["champion"], old)
        self.assertFalse(hyper.installed(self.e)["archive"])
        provider.answers.extend([champion, champion])
        fresh = hyper.train(self.e, provider)
        self.assertTrue(fresh["learner_promoted"])
        self.assertEqual(fresh["retention"]["decks"], 2)
        self.assertEqual(fresh["retention"]["rejected"], 0)
        self.assertEqual(hyper.installed(self.e)["champion"], champion)
        self.assertNotIn("/ledger", json.dumps([provider.calls, hyper.installed(self.e)]))
        self.assertNotIn("lost_contracts", json.dumps(provider.calls))

    def test_historical_panel_retests_individual_hits_and_bounds_the_work(self):
        history = []
        for number in range(8, 0, -1):
            panel = hyper.deck("audit", number)
            history.append({"generation": number, "learner_promoted": number == 1,
                            "audit_panel": evolution.digest([t[1].anchor for t in panel])})
        winner = hyper.bootstrap()["champion"]["learn"]
        panels, solved = hyper._retention({"history": history}, winner, [])
        self.assertEqual(len(panels), 4)
        self.assertEqual(panels[-1][0][0][1].anchor, hyper.deck("audit", 1)[0][1].anchor)
        lost = hyper._retest("def learn(denied, normal):\n    return []", panels, solved)
        self.assertEqual(lost["lost"], sum(len(grade.hits) for _, grade in panels))
        self.assertGreater(lost["lost"], 0)
        self.assertFalse(any(hyper._retest(winner, panels, solved).values()))

    def test_enterprise_replay_rejects_swapped_decisions_even_if_totals_match(self):
        clean = (True, False, (False, False))
        held = (False, True, (True, False))
        missed = (False, False, (False, False))
        left = [clean, held, missed]
        self.assertEqual(hyper._enterprise_losses(left, left), 0)
        self.assertEqual(hyper._enterprise_losses(left, [clean, missed, held]), 1)
        self.assertEqual(hyper._enterprise_losses(left, [(True, True, (False, True)), held, held]), 1)
        self.assertEqual(hyper._enterprise_losses(left, [clean, (False, True, (False, True)), held]), 1)
        self.assertGreater(hyper._enterprise_losses(left, []), 0)
        candidate = hyper.bootstrap()["champion"]
        with patch.object(hyper, "_enterprise", side_effect=[left, [clean, missed, held], left]):
            result = hyper.train(self.e, Author(candidate, candidate))
        self.assertEqual(result["children"][0]["retention"]["enterprise_losses"], 1)
        self.assertEqual(result["children"][0]["result"], "regression")
        self.assertEqual(result["children"][1]["result"], "valid")

    def test_missing_or_invalid_child_cannot_win_the_meta_comparison(self):
        prior = hyper.bootstrap()
        for author in (Author(), Author({"learn": "not a program"}), Author(prior["champion"])):
            state, report = hyper.generation(prior, author)
            self.assertFalse(report["researcher_promoted"])
            self.assertEqual(state["champion"], prior["champion"])

    def test_a_scheduled_model_writes_code_without_site_data_or_incident_driven_spend(self):
        self.e.config["learning"]["contracts"] = [ledger()]
        self.e.config["learning"]["research_calls_per_day"] = 2
        self.e.config["defender"]["roles"] = {"research": ["openai"]}
        source = hyper.bootstrap()["champion"]
        author = Author(source, source)
        worker = Defender(self.e, Roster(self.e.config, providers=[author]))
        worker.inbox.put("evolve")
        items = worker.tick()["handled"]
        self.assertEqual([job["kind"] for job in items], ["evolve", "invent"])
        self.assertEqual(len(author.calls), 2)
        self.assertEqual(self.e.store.get("research_budget")["calls"], 2)
        self.assertIn("skipped", worker.invent())
        for k in ("adapt", "exposure"):
            worker._handle(k, {})
        self.assertEqual(len(author.calls), 2)
        for word in ("/ledger", "team=", self.e.config["honeytokens"][0], str(self.e.home)):
            self.assertNotIn(word, json.dumps(author.calls))
        self.assertTrue(hyper.current(self.e))
        state = self.e.store.get("hyper")
        state["champion"]["learn"] += "\n"
        self.e.store.put("hyper", state)
        self.assertIsNone(hyper.current(self.e))
        self.clock.now += 86400
        author.answers.extend([source, source])
        result = worker.invent()
        self.assertTrue(result["rollback"])

    def test_no_api_calls_if_disabled_or_not_explicitly_configured(self):
        author = Author()
        worker = Defender(self.e, Roster(self.e.config, providers=[author]))
        self.assertIn("skipped", worker.invent())
        self.e.config["learning"]["authored"] = False
        self.assertIn("skipped", worker.invent(manual=True))
        self.assertFalse(author.calls)

    def test_generated_learner_makes_a_real_rule_after_static_search_exhaustion(self):
        self.e.config["learning"]["contracts"] = [ledger()]
        case, = evolution.contracts(self.e)
        data, _ = evolution.evaluate(case, [], policy=induction.OPERATORS, program="pair2-22+cover4-2-1")
        self.assertIsNone(data)
        first = evolution.run(self.e, preview=True)
        self.assertEqual(first["outcomes"], ["preview_only"])
        self.assertFalse(self.e.store.antibodies())
        rid, = evolution.run(self.e)["proposed"]
        current = self.e.store.antibody(rid)
        self.assertEqual(current["state"], "observing")
        self.assertEqual(current["rule"]["_author_code"], hyper.current(self.e)[0])
        self.assertNotIn("def learn", json.dumps(current))
        self.assertEqual(current["rule"]["scope"], "untrusted")
        self.assertEqual(get(self.e, "/ledger?team=north&view=north")[1].action, "allow")
        self.clock.now += 86401
        self.assertEqual(lifecycle.cycle(self.e)["promoted"], [rid])
        self.assertEqual(get(self.e, "/ledger?team=west&view=west")[1].action, "deny")
        self.assertEqual(get(self.e, "/ledger?team=west&view=north")[1].action, "allow")
        self.assertEqual(get(self.e, "/other?team=west&view=west")[1].action, "allow")
        lifecycle.report_false_positive(self.e, rid)
        self.assertIsNone(hyper.current(self.e))
        self.assertEqual(get(self.e, "/ledger?team=west&view=west")[1].action, "allow")

    def test_never_retries_a_failed_holdout_with_model_code(self):
        c = ledger()
        c["allow"][-1] = "GET /ledger?team=west&view=west&page=555"
        self.e.config["learning"]["contracts"] = [c]
        self.assertEqual(evolution.run(self.e)["outcomes"], ["failed_holdout"])
        with patch.object(hyper, "propose", side_effect=AssertionError("exam leak")):
            self.assertEqual(evolution.run(self.e)["outcomes"], ["unchanged_failure"])
        self.assertFalse(self.e.store.antibodies())
