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
    print("Expert priority and first-slice accounting verified", outcome["checks"])


if __name__ == "__main__":
    verify()
