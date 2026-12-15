"""Offline consistency checks of the recorded observer study. Never contact the internet in CI."""

from __future__ import annotations

import json
import re
import sys

from compare_observers import HERE, OUT
from guide import HASH, require

from dynamic_immunity import memory
from dynamic_immunity.control.observation import FIELDS
from dynamic_immunity.immune import library, observer
from dynamic_immunity.immune import observer_model as model


def read(key):
    return json.loads((OUT / (key + ".json")).read_bytes())


def validate(panel, n):
    for key, r in panel.items():
        tp, fp, tn, fn = (r[k] for k in ("tp", "fp", "tn", "fn"))
        require(min(tp, fp, tn, fn) >= 0)
        require(key != "all" or tp + fp + tn + fn == n)
        require(round((1 + tp / (tp + fn) - fp / (fp + tn)) / 2, 6) == r["balanced"])
        require(0 <= r["auc"] <= 1)


def check():
    from campaign_study import first_plan, second_plan

    sys.path.insert(0, str(HERE.parent))
    from research_campaign import run

    original = read("campaign")
    require(run(legacy=True) == original)
    current = run()
    require(current == read("campaign_preservation"))
    for field in ("sizes", "units", "dispatched", "tools", "manual_approval_replayed", "withdrawn"):
        require(current[field] == original[field])
    for field in ("baseline", "candidate"):
        require(current["test"][field] == original["test"][field])
    require(current["promotions"] == 0 and current["test"]["changes"]["passed"])
    campaign = read("campaign_selection")
    trial = read("campaign_panel")
    require(memory.fingerprint(campaign) == trial["frozen"])
    require(
        [r["plan"] for r in campaign["plans"]]
        == [memory.fingerprint(first_plan()), memory.fingerprint(second_plan())]
    )
    require(trial["cases"] == 32182 and not trial["paired"]["passed"])
    for key in ("baseline", "winner"):
        validate(trial[key], trial["cases"])
    sources = read("references")
    for name, row in sources.items():
        require(library.SOURCES[name] == row["url"] and re.fullmatch("[a-f0-9]{64}", row["digest"]))
        for item in row["documents"]:
            require(
                item["url"] == row["url"]
                or re.fullmatch(r"https://arxiv\.org/abs/[0-9]{4}\.[0-9]{4,5}(v[0-9]+)?", item["url"])
            )
            require(set(item["concepts"]) <= set(library.VOCAB))
            for a, b, n in item["pairs"]:
                require({a, b} <= set(item["concepts"]) and n >= 1)
    proposals, stamp, report = read("proposals"), read("selection"), read("report")
    require(stamp["source"] == HASH and stamp["proposals"] == memory.fingerprint(proposals))
    require(report["frozen"] == memory.fingerprint(stamp))
    for p in proposals:
        observer.validate(p)
        sensor = model.Sensor(p["code"])
        require(len(sensor(tuple(range(len(FIELDS))))) == sensor.width)
        require(
            set(p["concepts"])
            <= set().union(
                *(set(d["concepts"]) for name in library.PLAN[p["topic"]] for d in sources[name]["documents"])
            )
        )
    for v in stamp["selection"].values():
        validate(v["panels"], 142903)
        require(round(model.rank(v["panels"]), 7) == v["score"])
    require(stamp["selected"] == max((p["name"] for p in proposals), key=lambda k: stamp["selection"][k]["score"]))
    previous = json.loads((HERE / "reasoning/triage.json").read_bytes())
    for group, counts in report["results"].items():
        for name in ("priors", "old", "chosen", "same_threshold"):
            validate(counts[name], counts["alerts"])
        if group == "test":
            for metric, v in previous["panels"]["all"]["history"].items():
                require(counts["old"]["all"][metric] == v)
    for group, item in read("followup").items():
        require(item["alerts"] == {"test": 158417, "new": 497, "other_alerts": 28438}[group])
        require(item["cut"] == previous["threshold_per_10000"]["history"])
        for k in ("old", "mixed", "blend", "additive"):
            validate(item[k], item["alerts"])
        if group in report["results"]:
            require(report["results"][group]["old"] == item["old"])
            require(report["results"][group]["same_threshold"] == item["mixed"])
        for k, metric in (("blend", "paired"), ("additive", "review_changes")):
            before, after, delta = item["old"]["all"], item[k]["all"], item[metric]
            require(after["tp"] - before["tp"] == delta["gained"] - delta["lost"])
            require(after["fp"] - before["fp"] == delta["new_false"] - delta["restored"])
            require(
                delta["passed"]
                == (not delta["lost"] and not delta["new_false"] and bool(delta["gained"] + delta["restored"]))
            )
        require(item["review_changes"]["lost"] == item["review_changes"]["restored"] == 0)


if __name__ == "__main__":
    check()
    print("Observation evidence, frozen selection and paired counts checked.")
