"""Check sealed priorities, probe replies and panel arithmetic without private queue data."""

from __future__ import annotations

from pathlib import Path
import re

from dynamic_immunity.control import incident_priority as api, incident_review
from flow_independent import check, load
from priority_audit import assess, lineage
from priority_data import AUDIT, ROOT
from priority_study import (
    CONTROLS,
    VIEWS,
    GROUPS,
    better,
    initial,
    parse_pair,
    quality,
    ROUNDS,
)


def selection(proof):
    board = proof["controls"].copy()
    check(set(board) == set(CONTROLS) and proof["input"]["organizations"] == 99)
    leaders = initial(board)
    check(leaders == proof["initial"] and len(proof["turns"]) == ROUNDS)
    for n, t in enumerate(proof["turns"], 1):
        check(
            1 <= len(t["proposals"]) <= 2
            and t["usage"]["calls"] == 1
            and re.fullmatch("[a-f0-9]{64}", t["request"])
        )
        tags = [f"g{n}_{i + 1}" for i in range(len(t["proposals"]))]
        check(set(tags) == set(t["results"]))
        for k, text in zip(tags, t["proposals"], strict=True):
            parse_pair(text)
            board[k] = t["results"][k]["score"]
            for v in VIEWS:
                probe = t["results"][k]["answers"][v]
                hits = board[k][v]["counts"]["at10"]
                check(
                    len(probe) == len(GROUPS)
                    and all(len(b) == 5 and min(b) >= 0 for b in probe)
                )
                check(list(map(sum, probe)) == [hits, 990 - hits, 990 - hits])
        for v in VIEWS:
            choices = [k for k in tags if better(v, board[k], board[leaders[v]])]
            if choices:
                leaders[v] = max(choices, key=lambda k: quality(v, board[k]))
        check(
            t["winners"] == leaders
            and t["merit"] == [quality(v, board[leaders[v]]) for v in VIEWS]
        )
    paths, programs = lineage(proof)
    return dict(
        fields=list(api.FIELDS),
        controls=proof["initial"],
        winners={v: programs.get(k[-1], k[-1]) for v, k in paths.items()},
    )


def supplementary(proof, panels):
    usage = load(ROOT / "usage.json")
    check(
        usage["accepted"]
        == {
            k: sum(t["usage"][k] for t in proof["turns"])
            for k in ("calls", "input", "output")
        }
    )
    check(
        usage["calls"] <= 8
        and all(
            usage[k] == sum(row[k] for row in usage["attempts"])
            for k in ("calls", "input", "output", "estimated_calls")
        )
    )
    for variant in ("cold", "local"):
        trial = load(ROOT / (variant + ".json"))
        for key, p in panels.items():
            for view in VIEWS:
                s = trial[key][view]
                check(
                    s["control"]["counts"]["at10"]
                    + s["changes"]["gain"]
                    - s["changes"]["lost"]
                    == s["candidate"]["counts"]["at10"]
                )
                if view == "opening":
                    for label in ("control", "candidate"):
                        check(
                            s[label]["counts"]["tickets"]
                            == p["arms"]["local"][view]["counts"]["tickets"]
                        )
    grades = load(ROOT / "grades.json")
    for key, part in grades.items():
        check(sum(part["experts"].values()) == 1000)
        for name in ("dispatch", *VIEWS):
            s = part[name]
            expected = (
                1000
                if name != "dispatch"
                else panels[key]["arms"]["local"]["opening"]["counts"]["tickets"]
            )
            check(
                sum(s["control"].values()) == sum(s["candidate"].values()) == expected
            )
            for grade, n in s["control"].items():
                check(
                    s["candidate"][grade]
                    == n + s["added"][grade] - s["displaced"][grade]
                )
            if name != "dispatch":
                for extension in part["extra"][name].values():
                    check(
                        sum(extension["grades"].values()) == 100
                        and 0 <= extension["first"] <= extension["top_ten"] <= 100
                    )
    memory = load(ROOT / "memory.json")
    for collection in ("expert", "other"):
        for variant in ("all", "contested"):
            rows = memory[collection][variant]
            for stats in rows["methods"].values():
                check(
                    sum(
                        stats[g]
                        for g in (
                            "TruePositive",
                            "FalsePositive",
                            "BenignPositive",
                            "unclear",
                        )
                    )
                    == rows["tickets"]
                )
                check(
                    stats["TruePositive"]
                    == rows["methods"]["local"]["TruePositive"]
                    + stats["gained"]
                    - stats["lost"]
                )
    for control, interval in memory["paired_contested"].items():
        total = 0
        for collection in ("expert", "other"):
            m = memory[collection]["contested"]["methods"]
            total += m["history_ai"]["TruePositive"] - m[control]["TruePositive"]
        check(total == interval["net"])


def verify():
    proof = load(ROOT / "trajectory.json")
    expected = selection(proof)
    file = Path(incident_review.__file__).with_name("incident_priority.json")
    check(load(file) == expected and set(incident_review.compiled()) == set(VIEWS))
    panels = {p: load(ROOT / (p + ".json")) for p in AUDIT}
    check(
        sum(p["input"]["cases"] for p in panels.values()) + proof["input"]["cases"]
        == 207450
    )
    for p in panels.values():
        for arm in p["arms"].values():
            for v in VIEWS:
                score = arm[v]["counts"]
                check(re.fullmatch("[a-f0-9]{64}", arm[v]["order"]))
                check(
                    0
                    <= score["at1"]
                    <= score["at5"]
                    <= score["at10"]
                    <= score["top20_in_ten"]
                    <= score["at20"]
                    <= 2000
                )
                check(
                    score["at1"] <= 100
                    and score["at5"] <= 500
                    and score["top20_in_ten"] <= 1000
                )
    outcome = assess(panels, proof)
    check(outcome == load(ROOT / "assessment.json"))
    supplementary(proof, panels)
    print("Expert priority and first-slice accounting verified", outcome["checks"])


if __name__ == "__main__":
    verify()
