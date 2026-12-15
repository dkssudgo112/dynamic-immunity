"""Verify workday evidence in standard-library CI without archives or model credentials."""

from __future__ import annotations

from pathlib import Path

from flow_independent import check, fingerprint, load

from dynamic_immunity.control.workday import CONTROLS, evaluators
from dynamic_immunity.control.workday_review import trial

ROOT = Path(__file__).resolve().parents[1] / "results/workday"


def decisions(state):
    rows = state["scores"]

    def merit(k):
        row = rows[k]["10"]
        return row["incidents"], row["hits"], row["first_day"]

    anchor = max(CONTROLS, key=merit)
    check(anchor == state["anchor"])
    fixed = [*CONTROLS, *["plus_" + k for k in CONTROLS if k != anchor]]
    path = [max(fixed, key=merit)]
    names = list(fixed)
    authored = []
    sources = {}
    for i, reply in enumerate(state["turns"], 1):
        check(
            reply["author"] == "gpt-5.5"
            and reply["usage"]["calls"] == 1
            and reply["usage"]["estimated_calls"] == 0
        )
        options = []
        for j, code in enumerate(reply["proposals"], 1):
            evaluators(code)
            name = f"g{i}_{j}"
            sources[name] = code
            options.extend([name, "plus_" + name])
        check(len(options) in (2, 4))
        old = merit(path[-1])
        eligible = [
            k for k in options if merit(k)[0] >= old[0] and merit(k)[1] >= old[1]
        ]
        path.append(max([path[-1], *eligible], key=merit))
        authored.append(max([*authored[-1:], *options[::2]], key=merit))
        names.extend(options)
    check(
        path == state["leaders"]
        and authored == state["authored"]
        and set(names) == set(rows)
    )
    item, _ = trial()
    check(
        item["study"] == fingerprint(state)
        and item["anchor"] == anchor
        and item["control"] == path[0]
    )
    chosen = path[-1].removeprefix("plus_")
    check(item["name"] == (chosen if chosen in sources else authored[-1]))
    check(item["code"] == sources[item["name"]])
    return [*fixed, "isolation"]


def verify():
    state = load(ROOT / "frozen.json")
    meter = load(ROOT / "usage.json")
    check(0 < len(state["turns"]) == meter["accepted"] <= 6)
    check(meter["accepted"] <= meter["attempts"] <= 8)
    check(meter["accepted"] == 6 or meter["attempts"] == 8)
    check(sum(r["calls"] for r in meter["requests"]) == meter["attempts"])
    for k in ("input", "output"):
        check(meter["accepted_tokens"][k] == sum(a["usage"][k] for a in state["turns"]))
    fixed = decisions(state)
    for phase in ("later", "transfer"):
        report = load(ROOT / (phase + ".json"))
        check(report["frozen"] == fingerprint(state) and report["phase"] == phase)
        rows = report["programs"]
        check(
            report["fixed"] == fixed
            and set(rows) == set(state["scores"]) | {"isolation"}
        )
        cov = report["coverage"]
        names = state["leaders"]
        initial = rows[names[0]]["10"]
        for v in rows.values():
            ten = v["10"]
            check(ten["slots"] == cov["slots"] == sum(w["slots"] for w in v["periods"]))
            check(ten["hits"] == sum(w["hits"] for w in v["periods"]))
            check(
                ten["incidents"] == sum(w["initial_discoveries"] for w in v["periods"])
            )
            check(cov["targets"] == sum(w["marks"] for w in v["periods"]))
            check(
                v["1"]["hits"]
                <= v["5"]["hits"]
                <= ten["hits"]
                <= cov["eligible"]
                <= cov["targets"]
            )
            check(
                v["1"]["incidents"]
                <= v["5"]["incidents"]
                <= ten["incidents"]
                <= cov["cases"]
            )
            for what, field in (("days", "hits"), ("cases", "incidents")):
                pair = v["paired"][what]
                check(pair["kept"] + pair["lost"] == initial[field])
                check(pair["kept"] + pair["gained"] == ten[field])
        decision = report["decision"]
        check(decision["path"] == [rows[k]["10"]["hits"] for k in names])
        check(
            report["standalone"] == [rows[k]["10"]["hits"] for k in state["authored"]]
        )
        check(decision["passed"] == all(decision["requirements"].values()))
        check(decision["requirements"]["complete"] == (meter["accepted"] == 6))
        key = report["sensitivity"]["standalone"]
        check(key == trial()[0]["name"])
        masks = report["sensitivity"]["masks"]
        check(len(masks) == 8 and masks["all"] == rows[key]["10"])
        check(all(entry["slots"] == cov["slots"] for entry in masks.values()))
        schedule = load(ROOT / (phase + "-allowance.json"))
        check(schedule["frozen"] == report["frozen"] and schedule["phase"] == phase)
        check(schedule["standalone"] == key and schedule["fixed"] == masks["all"])
        adaptive = schedule["adaptive"]
        sizes = schedule["by_size"]
        check(
            sum(sizes.values()) == cov["dates"] and all(0 < int(n) <= 15 for n in sizes)
        )
        check(
            sum(int(n) * v for n, v in sizes.items())
            == adaptive["slots"]
            <= cov["slots"]
        )
        for category, field in (("days", "hits"), ("cases", "incidents")):
            changes = schedule["paired"][category]
            check(changes["kept"] + changes["lost"] == masks["all"][field])
            check(changes["kept"] + changes["gained"] == adaptive[field])
        check(adaptive["slots"] == sum(z["slots"] for z in schedule["periods"]))
        print(phase, decision["path"], "qualified", decision["passed"])


if __name__ == "__main__":
    verify()
