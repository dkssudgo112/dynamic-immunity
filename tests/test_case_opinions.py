"""Analyst judgement is a separate capability from deployment and from model inference."""
from __future__ import annotations

import json
from unittest import TestCase
from unittest.mock import patch

from dynamic_immunity.dashboard.server import Api
from dynamic_immunity.immune import evolution, label_review as labels
from dynamic_immunity.rules import Rule
from test_engine import make_engine
from test_defender import setup, call


class Opinions(TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.addCleanup(self.engine.store.close)

    def example(self, key="case", *, drill=False):
        store = self.engine.store
        store.touch_incident(id=key, principal=key, surface="server", ts=self.clock(), stage="normal",
                             danger=1, rules=[])
        incident = store.incident(key)
        store.add_event(id=key+str(incident["events"]),ts=self.clock(),surface="server",kind="http.request",
                        principal=key,action="allow",danger=0,rules=[],stage="normal",flagged=True,drill=drill,
                        payload=json.dumps({"view":{"route":"/calendar"}}),incident=key)
        labels.capture(self.engine,incident,dict(verdict="attack",confidence=.999),["model"])
        return labels.report(self.engine,key)

    def test_operator_benign_example_vetoes_future_denials_without_a_deployment(self):
        record = self.example()
        self.assertIn(record["state"], ("audit","review"))
        rule = Rule(id="probe",title="test",surface="server",match={"field":"route","op":"eq","value":"/calendar"})
        self.assertFalse(evolution.conflict(self.engine,rule))
        for key,token,label in (("new",record["proof"],"attack"),("case","stale","attack"),
                                ("case",record["proof"],"approved")):
            with self.assertRaises(ValueError):
                labels.decide(self.engine,key,token,label)
        receipt = labels.decide(self.engine,"case",record["proof"],"benign")
        self.assertFalse(receipt["policy_changed"])
        self.assertIn("operator-confirmed",evolution.conflict(self.engine,rule))
        self.assertFalse(self.engine.store.antibodies())
        with self.assertRaises(ValueError):
            labels.decide(self.engine,"case",record["proof"],"attack")
        self.example()
        self.assertIn("operator-confirmed",evolution.conflict(self.engine,rule))
        self.clock.now += labels.HORIZON+1
        self.assertFalse(evolution.conflict(self.engine,rule))
        self.assertFalse(labels.report(self.engine,"case"))

    def test_stale_missing_or_synthetic_cannot_be_confirmed(self):
        self.assertIsNone(self.example("exercise",drill=True))
        record = self.example()
        self.example()
        with self.assertRaises(ValueError):
            labels.decide(self.engine,"case",record["proof"],"benign")
        record = self.example("trim")
        self.engine.store.trim_events(0)
        with self.assertRaises(ValueError):
            labels.decide(self.engine,"trim",record["proof"],"attack")

    def test_only_reviews_of_sampled_principals_calibrate_future_candidates(self):
        def classify(**change):
            row = dict(incident="id",family="model",surface="agent",prediction="attack",confidence=.99,
                       proof="opaque",sampled=1,human="attack")
            votes = [dict(row,actor=str(i)) for i in range(40)]
            target = dict(row,actor="later",sampled=0,human="")
            def state(examples):
                return list(labels.classify(examples+[dict(target,**change)]))[-1]["state"]
            return state,votes
        state, votes = classify()
        self.assertEqual(state(votes),"candidate")
        self.assertEqual(state(votes[:-1]),"review")
        self.assertEqual(state(votes[:39]+[dict(votes[39],human="benign")]),"review")
        self.assertEqual(state([votes[0]]*100),"review")
        self.assertEqual(state([dict(r,sampled=0) for r in votes]),"review")
        for changes in [dict(family="other"),dict(surface="server"),dict(confidence=.8),dict(prediction="benign")]:
            self.assertEqual(classify(**changes)[0](votes),"review")
        self.assertEqual(classify(sampled=1)[0](votes),"audit")

    def test_calibrated_candidates_are_only_diagnostic_and_disjoint(self):
        with patch.object(labels.secrets, "randbelow", return_value=0):
            for i in range(40):
                key = "example" + str(i)
                record = self.example(key)
                labels.decide(self.engine,key,record["proof"],"attack")
        with patch.object(labels.secrets, "randbelow", return_value=1):
            record = self.example("later")
        self.assertEqual(record["state"],"candidate")
        rule = Rule(id="probe",title="review",surface="server",match={"field":"route","op":"eq","value":"/calendar"})
        self.assertEqual(labels.experimental_replay(self.engine,rule,[]), {"cases":1,"matched_attack":1})
        self.assertEqual(labels.experimental_replay(self.engine,rule,["later1"]), {})
        self.assertFalse(self.engine.store.antibodies())
        self.assertFalse(evolution.conflict(self.engine,rule))

    def test_real_defender_handoff_without_automatic_label(self):
        engine, _, defender, incident, _, _ = setup([call("finish",verdict="attack",confidence=.99,summary="review")])
        self.addCleanup(engine.store.close)
        with patch.object(labels.secrets,"randbelow",return_value=0):
            defender.investigate(incident)
        review = Api(engine).incident(incident)["case_review"]
        self.assertEqual(review["state"],"audit")
        self.assertFalse(review["human"])
