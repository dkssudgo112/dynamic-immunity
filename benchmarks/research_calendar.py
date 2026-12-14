"""Reproduce the paired learner audit and seven scheduled observations without keys or live time."""
from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from dynamic_immunity import config, memory
from dynamic_immunity.defender.providers import ProviderError
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import evolution, hyper, hypotheses

# Independent Codex proposal, written after reviewing the four failed experiments.
# Contrast witnesses identify the required bits. The independent decoder already
# rejects clauses contained in any normal row. Do not edit the decoder.
NEXT = {
    "claim": "Keeping every singleton contrast while removing a second scan will save at least 10% of steps.",
    "mechanism": "Pair intersections lost transfer hits. Accumulate all singleton differences per uncovered row. "
                 "The fixed decoder already tests normal containment for the whole proposal.",
    "scope": "all", "metric": "steps_saved_pct", "minimum": 10,
}
CAPTURE = Path(__file__).with_name("results") / "hypotheses-model.json"
PREVIOUS = "8dc7ded890bc633c19ef9ac295b2ee27c103efc951d84c85323dec09cbca7679"


def previous_state():
    raw = json.loads(CAPTURE.read_bytes())["baseline"]
    if evolution.digest(raw) != PREVIOUS:
        raise ValueError("historical comparator changed")
    agent = {k: "".join(raw[k]) for k in hyper.NAMES}
    researcher = "".join(raw["researcher"])
    scores = [hyper.grade(agent["learn"], hyper.deck("bootstrap", n)).row() for n in range(3)]
    state = dict(version=hyper.VERSION, generation=0, champion=agent, archive=[], researcher=researcher,
                 challenger=agent["revise"], history=[dict(learner_promoted=True, qualification=scores,
                                                          active=hyper.identifier(agent), generation=0)])
    state["stamp"] = hyper._seal(state)
    return state


def retention():
    from retention import measure
    before = measure(source=previous_state()["champion"]["learn"])
    after = measure()
    return {"previous": before, "follow_up": after}


class Recorded:
    """Replay just the frozen learners. Researcher code is held fixed and is not evaluated here."""
    name = "replay"

    def __init__(self, records):
        self.records = records
        self.now = records[0]["at"]

    def clock(self):
        return self.now

    def complete(self, system, prompt, **kwargs):
        if not self.records:
            raise ProviderError("no second independent child")
        record = self.records.pop(0)
        history = json.loads(prompt)["feedback"]["experience"]["prior_predictions"]
        if len(history) != record["prior_forecasts"]:
            raise ValueError("unexpected previous evidence")
        self.now = record["at"]
        return json.dumps({"learn": "".join(record["learn"]), "revise": hyper.SEED_REVISE,
                           "hypothesis": record["prediction"]})


def score(home):
    records = json.loads(CAPTURE.read_bytes())["records"]
    follow_up = {"at": records[-1]["at"] + 60, "learn": hyper.bootstrap()["champion"]["learn"], "prediction": NEXT, "prior_forecasts": len(records)}
    config.init_home(home, {"defender": {"providers": []}})
    ids, generations = [], []
    for batch in (records[:2], records[2:], [follow_up]):
        author = Recorded(batch[:])
        engine = Engine(home, clock=author.clock)
        try:
            if not ids:
                engine.store.put("hyper", previous_state())
            result = hyper.train(engine, author, require_forecast=True)
            for captured, child in zip(batch, result["children"]):
                key = child["hypothesis"]
                ids.append(key)
                detail = hypotheses.report(engine, key)["hypotheses"][0]
                if captured is not follow_up:
                    check = {k: v for k, v in detail["checks"][0].items() if k not in ("day", "measured")}
                    if check != captured["day0"] or child["audit"] != captured["audit"] or child["result"] != captured["result"]:
                        raise ValueError("recorded and replayed observations disagree")
            generations.append({"generation": result["generation"], "proposals": len(batch),
                                "promoted_in_lab": result["learner_promoted"], "control": result["before"],
                                "audit": [c["audit"] for c in result["children"] if "audit" in c]})
        finally:
            engine.store.close()
    days = []
    for day in hypotheses.WINDOWS:
        author.now = follow_up["at"] + day * hypotheses.DAY
        engine = Engine(home, clock=author.clock)
        try:
            memory.prune(engine)
            review = hypotheses.run(engine)
            if review["remaining"] or hypotheses.run(engine)["updated"]:
                raise ValueError("repeated observation")
            observations = []
            for key in ids:
                entry = hypotheses.report(engine, key)["hypotheses"][0]
                check = entry["checks"][-1]
                if check["day"] != day or entry["missed"]:
                    raise ValueError("missed observation")
                observations.append({"verdict": entry["verdict"], "passed": check["passed"],
                                     "lost": check["lost"], "harm": check["candidate"][1],
                                     "steps_saved_pct": check["steps_saved_pct"]})
            days.append({"day": day, "observations": observations})
        finally:
            engine.store.close()
    return {"scope": "Accelerated calendar. Synthetic replays, no deployment or wall-clock year.",
            "order": ["gpt-5.4-mini"] * len(records) + ["Codex follow-up"],
            "generations": generations, "observations": len(ids) * len(days), "days": days}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--retention", action="store_true", help="also compare on the full release regression suite")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        report = score(Path(directory))
        if args.retention:
            report["retention"] = retention()
        print(json.dumps(report, indent=2))
