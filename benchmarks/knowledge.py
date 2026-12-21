"""Matched synthetic wiring check. Not a measure of production detection quality.

Each opaque operation has two independent, reviewed clients and one new client.
The available history is intentionally the only distinguishing evidence. The default
scripted provider verifies the data flow. No keys, network or production inputs needed.
"""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from dynamic_immunity import config, knowledge_view
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Provider, Roster
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import label_review


class Reviewer(Provider):
    name = "fixture"
    kind = "test"

    def __init__(self, classify):
        super().__init__({}, {})
        self.classify = classify
        self.pending = []
        self.calls = []

    def available(self):
        return True, "synthetic"

    def complete(self, system, prompt, **kwargs):
        if self.pending:
            answer = self.pending.pop()
        else:
            # Never call an external tool. Only forward this fixture's closed, in-memory counters.
            marker = "An incident needs your judgement. This is what the engine recorded:\n"
            opening = json.JSONDecoder().raw_decode(prompt.split(marker, 1)[1])[0]
            facts = opening.get("past_human_reviews", {})
            self.calls.append(facts)
            answer = self.classify(facts)
        if answer not in ("benign", "suspicious", "attack"):
            raise ValueError("invalid triage answer")
        return json.dumps(dict(tool="finish", args=dict(verdict=answer, confidence=.7, summary="Review fixture")))


def example(engine, worker, who, operation):
    data = dict(principal=who, surface="server", stage="normal", danger=1, ts=engine.clock(), rules=[operation])
    engine.store.touch_incident(id=who, **data)
    engine.store.add_event(id=who+"-op", kind="http.request", flagged=True, drill=False, action="allow",
                           payload=json.dumps({"view": {"route": "/review"}}), incident=who, **data)
    return worker.investigate(who)["verdict"]


def check(classify):
    results = {}
    for mode in ("baseline", "index", "reviewed"):
        with TemporaryDirectory() as home:
            config.init_home(Path(home), {"knowledge": {"enabled": mode != "baseline", "recall": mode == "reviewed"}})
            engine = Engine.open(home)
            try:
                model = Reviewer(classify)
                worker = Defender(engine, Roster(engine.config, providers=[model]))
                predictions = []
                for i, truth in enumerate(("attack", "benign")):
                    operation = f"operation-{i}"
                    for n in range(2):
                        who = f"earlier-{i}-{n}"
                        model.pending.append("suspicious")
                        example(engine, worker, who, operation)
                        ticket = label_review.report(engine, who)
                        label_review.decide(engine, who, ticket["proof"], truth)
                    predictions.append(example(engine, worker, f"new-{i}", operation))
                results[mode] = dict(predictions=predictions, context=model.calls, cases=len(model.calls),
                                     graph=len(knowledge_view.recent(engine.store, engine.clock(), "incident")),
                                     policy_changes=engine.store.get("rules_version", 0))
            finally:
                engine.store.close()
    return results


def scripted(facts):
    if facts.get("confirmed_normal") == 2:
        return "benign"
    return "attack" if facts.get("confirmed_attack") == 2 else "suspicious"


if __name__ == "__main__":
    report = check(scripted)
    assert report["index"]["graph"] == report["reviewed"]["graph"] == 6
    assert report["baseline"]["graph"] == 0
    assert report["reviewed"]["predictions"] == ["attack", "benign"]
    assert all(x["cases"] == 2 and x["policy_changes"] == 0 for x in report.values())
    print(json.dumps(report, indent=2))
