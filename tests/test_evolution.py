"""Offline defense selection, independently held-out outcomes and safety invariants."""
import json
import unittest
from copy import deepcopy

from test_defender import call, setup
from test_engine import BROWSER, get, make_engine, tearDownModule  # noqa: F401 - unittest cleanup
from test_model_attacker import GOOD_REPLY, FakeProvider

from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.defender.tools import Toolbox
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import arena, evolution, lifecycle


def contract(route="/reports"):
    return {"deny": [f"GET {route}?format=raw&scope=global&batch={i}" for i in range(3)],
            "allow": [f"GET {route}?format=csv&scope=global", f"GET {route}?format=raw&scope=mine",
                      f"GET {route}?format=pdf&scope=team"]}


class Evolution(unittest.TestCase):
    def setUp(self):
        self.e, self.clock = make_engine(learning={"contracts": [contract()]})
        self.addCleanup(self.e.store.close)

    def test_archived_contrasts_fill_only_missing_training_slots(self):
        case, = evolution.contracts(self.e)
        first, second, held = case.allow
        filler = [{"method": "GET", "route": case.anchor, "args": [f"page={i}"]} for i in range(80)]
        case.allow = [first, *filler[:37], held]
        # The one remaining slot must teach the missing condition. Repeated
        # identities (including a reordered exam) cannot provide any support.
        redundant = dict(first, args=[*first["args"], "page=extra"])
        repeated = dict(held, args=list(reversed(held["args"])))
        pool = [redundant, repeated, *filler, case.deny[-1], second, second]
        original = deepcopy(case)
        self.assertEqual(evolution._select_contrasts(case, pool), [second])
        self.assertEqual(case, original)
        case.allow.insert(-1, second)
        self.assertEqual(evolution._select_contrasts(case, pool), [])

    def test_only_approved_same_route_normals_are_retrieved(self):
        case, = evolution.contracts(self.e)
        good = "GET /reports?scope=global&format=compact"
        for path, source in [(good, "operator"), ("/other?view=summary", "operator"),
                             ("/reports?view=auto", "model")]:
            self.assertTrue(lifecycle.keep(self.e, "server", path, source=source)["added"])
        pool = evolution._contrasts(self.e, [case])
        self.assertEqual(list(pool), [case.anchor])
        self.assertEqual(len(pool[case.anchor]), 1)
        self.assertIn("format=compact", pool[case.anchor][0]["args"])

    def test_unselected_operator_example_still_blocks_preview_and_observation(self):
        # With 40 existing examples there is no room to train on an additional
        # normal, but it still vetoes any matching proposal.
        case = self.e.config["learning"]["contracts"][0]
        case["allow"][-1:-1] = [f"GET /reports?format=csv&scope=global&batch={i}" for i in range(37)]
        self.assertEqual(evolution.run(self.e, preview=True)["outcomes"], ["preview_only"])
        self.assertTrue(lifecycle.keep(self.e, "server", "GET /reports?format=raw&scope=global&batch=81",
                                       source="operator")["added"])
        for preview in (True, False):
            result = evolution.run(self.e, preview=preview)
            self.assertEqual(result["outcomes"], ["protected_normal"])
        self.assertFalse(self.e.store.antibodies())

    def test_quiet_installation_learns_a_combination_then_observes(self):
        self.assertEqual(self.e.store.events(), [])
        self.assertFalse(evolution.run(self.e, preview=True)["proposed"])
        self.assertEqual(self.e.store.antibodies(), [])
        self.assertIsNone(self.e.store.get("evolution"))
        first = evolution.run(self.e)
        rid, = first["proposed"]
        data = self.e.store.antibody(rid)
        self.assertEqual(data["state"], "observing")
        self.assertEqual(data["evidence"], [])
        self.assertEqual(data["rule"]["scope"], "untrusted")
        self.assertEqual(self.e.store.events(), [])
        self.assertEqual(self.e.store.principals(), [])
        self.assertEqual(self.e.store.corpus(), [])
        self.assertFalse(evolution.run(self.e)["proposed"])
        self.assertEqual(self.e.store.get("evolution_last")["profiles"], 24)
        self.assertEqual(get(self.e, "/reports?format=raw&scope=global")[1].action, "allow")
        self.clock.now += 86401
        self.assertEqual(lifecycle.cycle(self.e)["promoted"], [rid])
        for path in contract()["allow"]:
            self.assertEqual(get(self.e, path[4:])[1].action, "allow")
        self.assertEqual(get(self.e, "/reports?scope=global&format=raw")[1].action, "deny")
        self.e.config["learning"]["contracts"] = []
        self.assertEqual(lifecycle.cycle(self.e)["expired"], [rid])

    def test_no_synthetic_denial_for_blank_installation_and_bounded_state(self):
        self.e.config["learning"]["contracts"] = []
        for _ in range(18):
            summary = evolution.run(self.e)
        self.assertEqual(summary["profiles"], 72)
        self.assertEqual(self.e.store.antibodies(), [])
        self.assertEqual(self.e.store.events(), [])
        self.assertEqual(len(self.e.store._all("SELECT key FROM kv WHERE key LIKE 'evolution_run_%'")), 16)
        self.e.config["learning"]["enabled"] = False
        self.assertIn("skipped", evolution.run(self.e))

    def test_same_policy_shape_transfers_but_never_the_original_values(self):
        evolution.run(self.e)
        second = contract("/summary")
        for key in second:
            second[key] = [s.replace("global", "allteams") for s in second[key]]
        self.e.config["learning"]["contracts"].append(second)
        another = evolution.run(self.e)
        rid, = another["proposed"]
        record = self.e.store.get("evolution_run_2")["cases"][1]
        self.assertEqual(record["selected"]["family"], "reuse")
        self.assertNotEqual(record["parent"], rid)
        self.assertNotIn("allteams", json.dumps(record))
        self.assertNotIn("global", json.dumps(self.e.store.antibody(rid)["rule"]))
        lifecycle.report_false_positive(self.e, rid)
        self.assertEqual(evolution.run(self.e)["proposed"], [])
        self.assertFalse(any(r["rule"] == rid for r in self.e.store.get("evolution")["recipes"]))

    def test_holdout_failure_remembered_until_examples_change(self):
        self.e.config["learning"]["contracts"][0]["allow"][-1] = "GET /reports?scope=global&format=raw&batch=99"
        self.assertEqual(evolution.run(self.e)["outcomes"], ["failed_holdout"])
        self.assertEqual(evolution.run(self.e)["outcomes"], ["unchanged_failure"])
        self.assertEqual(self.e.store.antibodies(), [])
        self.e.config["learning"]["contracts"][0] = contract()
        self.assertEqual(len(evolution.run(self.e)["proposed"]), 1)

    def test_cold_start_uses_feedback_from_normal_clients(self):
        self.e.config["learning"]["contracts"] = []
        lifecycle.keep(self.e, "server", "GET /reports", source="operator")
        candidate = {"title": "language", "surface": "server", "match": {"all": [
            {"field": "route", "value": "/reports"}, {"field": "headers.accept-language", "op": "startswith",
                                                        "value": "ja-JP"}]}}
        first = lifecycle.propose(self.e, candidate, origin="survey", evidence=[], preventive=True)
        self.assertTrue(first["accepted"])
        self.assertTrue(evolution.run(self.e)["conflicts"])
        self.clock.now += 86401
        self.assertEqual(lifecycle.cycle(self.e)["rejected"], [first["id"]])
        other = deepcopy(candidate)
        other["match"]["all"][1]["value"] = "fr-FR"
        self.assertIn("profile conflict", lifecycle.propose(self.e, other, origin="survey", evidence=[],
                                                           preventive=True)["reason"])

    def test_contract_normals_bind_other_rule_sources_and_private_values_do_not_transfer(self):
        broad = {"title": "broad", "surface": "server", "match": {"field": "route", "value": "/reports"}}
        result = lifecycle.propose(self.e, broad, origin="vaccine", evidence=[], preventive=True)
        self.assertFalse(result["accepted"])
        self.assertIn("operator contract", result["reason"])
        self.assertEqual(evolution._features({"args": ["api_key=example", "password=secret", "id=123"]}, "server"), set())

    def test_normal_activity_alone_builds_a_private_watchlist_without_changing_policy(self):
        self.e.config["learning"]["contracts"] = []
        data = {"title": "sample", "surface": "server",
                "match": {"field": "headers.accept-language", "op": "startswith", "value": "fr-FR"}}
        rid = lifecycle.propose(self.e, data, origin="survey", evidence=[], preventive=True)["id"]
        for i in range(2):
            for _ in range(5):
                get(self.e, "/", ip=f"192.0.2.{i + 1}")
        self.clock.now += 700
        for i in range(2):
            event, _ = get(self.e, "/weekly?report=private", ip=f"192.0.2.{i + 1}")
            self.e.feedback(event.id, status=200)
            summary = evolution.run(self.e)
            self.assertEqual(summary["normal_shapes"], i)
        self.assertEqual(summary["new_shapes"], 1)
        self.assertTrue(summary["recheck"])
        again = evolution.run(self.e)
        self.assertEqual(again["new_shapes"], 0)
        self.assertTrue(set(summary["recheck"]) & set(again["recheck"]))
        self.assertNotIn("private", json.dumps(self.e.store.get("evolution")))
        self.assertNotIn("weekly", json.dumps(again))
        self.assertFalse(self.e.store.keeps())
        self.assertEqual(self.e.store.antibody(rid)["state"], "observing")
        self.assertFalse(evolution.conflict(self.e, next(r for r in self.e.rules if r.id == rid)))

    def test_disjoint_explanations_require_better_evidence_even_with_one_trial(self):
        c = self.e.config["learning"]["contracts"][0]
        c["deny"] = [v + "&cohort=staff" for v in c["deny"]]
        c["allow"] = [v + "&cohort=other" for v in c["allow"]]
        data, report = evolution.evaluate(evolution.contracts(self.e)[0], [], budget=1)
        self.assertIsNone(data)
        self.assertEqual(report["result"], "ambiguous")
        self.assertEqual(evolution.run(self.e)["proposed"], [])
        c["allow"][-1:-1] = [s.replace("cohort=other", "cohort=staff") for s in c["allow"][:2]]
        rid, = evolution.run(self.e)["proposed"]
        self.assertNotIn("cohort", json.dumps(self.e.store.antibody(rid)["rule"]))

    def test_bad_examples_are_refused(self):
        for sample in ("GET /another", "unreadable", contract()["allow"][1]):
            self.e.config["learning"]["contracts"][0]["allow"][0] = sample
            with self.assertRaises(ValueError):
                evolution.run(self.e)
        self.assertEqual(self.e.store.antibodies(), [])

    def test_does_not_submit_when_active_rules_already_cover_every_case(self):
        (self.e.home / "rules" / "current.json").write_text(json.dumps({
            "id": "operator.test", "title": "current", "surface": "server", "action": "deny",
            "match": {"field": "args", "op": "has", "value": "scope=global"}}))
        self.e.reload()
        self.assertEqual(evolution.run(self.e)["outcomes"], ["no_gain"])
        self.assertFalse(self.e.store.antibodies())

    def test_replay_real_evidence_requires_strong_history_and_normal_precedent(self):
        self.e.config["learning"]["contracts"] = []
        for i in range(2):
            for _ in range(5):
                get(self.e, "/", ip=f"192.0.2.{i+1}")
        self.clock.now += 700
        for index, sample in enumerate(contract()["allow"]):
            event, _ = get(self.e, sample[4:], ip=f"192.0.2.{index % 2 + 1}")
            self.e.feedback(event.id, status=200)
        ip = "192.0.2.90"
        for sample in contract()["deny"]:
            event = http_event("GET", sample[4:], BROWSER, b"", ip)
            self.e.store.add_event(id=event.id, ts=self.clock(), surface="server", kind=event.kind,
                                   principal="ip:" + ip, action="deny", danger=0, rules=[], stage="watch",
                                   payload=event.to_json(), flagged=True, drill=False)
        self.assertEqual(evolution.run(self.e)["cases"], 0)
        self.e.escalate("ip:" + ip, stage="quarantine", reason="operator-confirmed event")
        outcome = evolution.run(self.e)
        rid, = outcome["proposed"]
        self.assertEqual(len(self.e.store.antibody(rid)["evidence"]), 3)
        self.assertEqual(self.e.store.antibody(rid)["state"], "observing")
        self.clock.now = self.e.store.antibody(rid)["expires"] + 10
        lifecycle.cycle(self.e)
        self.assertFalse(evolution.run(self.e)["proposed"])  # no new observations yet
        for sample in contract()["deny"]:
            event = http_event("GET", sample[4:], BROWSER, b"", ip)
            self.e.store.add_event(id=event.id, ts=self.clock(), surface="server", kind=event.kind,
                                   principal="ip:" + ip, action="deny", danger=0, rules=[], stage="watch",
                                   payload=event.to_json(), flagged=True, drill=False)
        renewed, = evolution.run(self.e)["proposed"]
        self.assertNotEqual(rid, renewed)
        self.assertEqual(self.e.store.antibody(renewed)["signature"], self.e.store.antibody(rid)["signature"])
        self.assertEqual(self.e.store.antibody(renewed)["state"], "observing")

    def test_scheduled_without_a_model(self):
        worker = Defender(self.e, Roster(self.e.config, providers=[]))
        worker.setup()
        self.assertIn("evolve", [t["name"] for t in worker.inbox.timers()])
        worker.inbox.put("evolve")
        self.assertTrue(worker.tick()["handled"][0]["result"]["proposed"])
        worker.settings["timers"]["evolve"] = 0
        worker.setup()
        self.assertNotIn("evolve", [t["name"] for t in worker.inbox.timers()])

    def test_agent_uses_labels_not_paths_and_runs_no_tool(self):
        self.e.config["learning"]["contracts"] = [{
            "surface": "agent",
            "allow": [{"tool": "Read", "input": {"file_path": f"./docs/file{i}.txt"}} for i in range(3)],
            "deny": [{"tool": "Read", "input": {"file_path": f"./example{i}/.env"}} for i in range(3)],
        }]
        outcome = evolution.run(self.e)
        rid, = outcome["proposed"]
        stored = json.dumps(self.e.store.antibody(rid)["rule"])
        self.assertIn("sensitive_access", stored)
        self.assertNotIn(".env", stored)
        self.assertFalse(self.e.store.events())


class Harness(unittest.TestCase):
    def test_proposal_and_review_have_different_providers(self):
        engine, clock, defender, incident, ids, (a, b) = setup([], [{"agree": False, "why": "hold"}])
        self.addCleanup(engine.store.close)
        examples = ["GET /api/v4/internal/zxqdump?mode=" + m for m in ("status", "summary", "preview")]
        rule = {"title": "sample", "surface": "server", "match": {"field": "args", "op": "has", "value": "mode=full"},
                "_author": "model-b"}
        repeated = Toolbox(engine).call("propose_antibody", {"rule": rule, "evidence": ids,
                                                               "must_allow": [examples[0]] * 3})
        self.assertIn("must_allow", repeated["error"])
        a.replies.extend([call("propose_antibody", rule=rule, evidence=ids, must_allow=examples),
                          call("finish", verdict="attack")])
        defender.investigate(incident)
        saved, = engine.store.antibodies()
        self.assertEqual(saved["rule"]["_author"], a.name)
        clock.now += 86401
        self.assertEqual(defender._handle("cycle", {})["held"], [saved["id"]])
        # One review by the other model. The rewrite that follows an objection is no review.
        self.assertEqual([c["role"] for c in b.calls if c["role"] != "investigate"], ["review"])
        self.assertNotIn("review", [c["role"] for c in a.calls])

    def test_archive_denominator_precedes_the_current_round_and_unknown_is_not_zero(self):
        result = arena.spar(profile="typical", generations=2)
        first, second = result["generations"]
        self.assertEqual(first["archive"], 0)
        self.assertEqual(len(first["new_spellings"]), first["escaped"])
        self.assertEqual(second["archive"], first["escaped"])
        other = arena.spar(profile="typical", generations=1, attacker="model", attacker_provider=FakeProvider([GOOD_REPLY]))
        self.assertIsNone(other["open_at_end"])
        self.assertIsNone(other["generations"][0]["archive_open"])
        self.assertIn("not measured", arena.format_report(other))
