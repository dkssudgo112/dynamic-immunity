"""Small checks for every commit. Full replay starts from the published data and is separate."""

from __future__ import annotations

from pathlib import Path
import re
from tempfile import TemporaryDirectory

from dynamic_immunity.control import flow_queue as queue
from dynamic_immunity.control.flow_pairs import INPUT, PAIR
from flow_independent import check, load
from queue_author import allowed
from queue_corrected import workspace
from queue_eval import assess, lineage
from queue_prepare import FIT, CTU, TEST
from queue_second import improves, rank
from queue_study import ROOT, HERE, CONTROLS, ROUNDS, parse_pair, utility

HEX = re.compile("[0-9a-f]{64}")


def valid(panel, inputs):
    check(set(panel) == set(FIT))
    for key, m in panel.items():
        labels = inputs[key]["source_windows"]
        check(m["windows"] == sum(labels.values()))
        check(m["marked"] == sum(labels.get(v, 0) for v in ("1", "3")))
        check(
            m["reviewed"] == m["hits"] + m["normal"] + m["unconfirmed"] + m["response"]
        )
        check(0 <= m["opening_hits"] <= min(m["hits"], m["openings"]) <= m["marked"])
        check(0 <= m["first_slot"] <= m["hits"] <= m["available"] <= m["marked"])
        check(m["origins_found"] <= m["marked_origins"] <= m["marked"])
        check(HEX.fullmatch(m["decisions"]))


def selection(model, second):
    check(set(model["inputs"]) == set(FIT) and len(model["turns"]) == ROUNDS)
    original = load(HERE.parent / "results/network-transfer/frozen.json")["inputs"]
    for i, key in enumerate(CTU, 1):
        meta = model["inputs"][key]
        check(meta["source_windows"] == original[str(i)]["windows"])
        check(sum(meta["flow_labels"].values()) == original[str(i)]["included"])
    check(set(model["controls"]) == set(CONTROLS))
    board = model["controls"].copy()
    for panel in board.values():
        valid(panel, model["inputs"])
    start = max(CONTROLS, key=lambda k: utility(board[k]))
    check(start == model["start"] == second["first"])
    best = start
    for n, t in enumerate(model["turns"], 1):
        check(
            type(t["author"]) is str
            and len(t["author"]) <= 80
            and HEX.fullmatch(t["request"])
        )
        check(t["usage"]["calls"] == 1 and 1 <= len(t["proposals"]) <= 2)
        check(
            set(t["results"]) == {f"g{n}_{j + 1}" for j in range(len(t["proposals"]))}
        )
        for j, text in enumerate(t["proposals"], 1):
            tag = f"g{n}_{j}"
            allowed(parse_pair(text))
            value = t["results"][tag]
            board[tag] = value["outcomes"]
            valid(board[tag], model["inputs"])
            check(value["score"] == utility(board[tag]))
            if utility(board[tag]) > utility(board[best]):
                best = tag
        check(t["retained"] == best and t["utility"] == utility(board[best]))
    panels = second["development"]
    check(
        set(panels) == set(board)
        and len(second["seconds"]) == ROUNDS + 1
        and panels[start] == board[start]
    )
    active = start
    for i, options in enumerate(
        (CONTROLS, *(tuple(sorted(t["results"])) for t in model["turns"]))
    ):
        winner = active
        for k in options:
            valid(panels[k], model["inputs"])
            for site in FIT:
                for panel in (board[k], panels[k]):
                    check(panel[site]["reviewed"] == board[start][site]["reviewed"])
                check(panels[k][site]["first_slot"] == board[start][site]["first_slot"])
            if improves(panels[k], panels[active]) and rank(panels[k]) > rank(
                panels[winner]
            ):
                winner = k
        check(winner == second["seconds"][i])
        active = winner
    path, programs = lineage(model)
    check(queue.challenger())
    check(
        load(Path(queue.__file__).with_suffix(".json"))
        == dict(**programs[path[-1]], pair_fields=list(PAIR), inputs=list(INPUT))
    )


def verify():
    with TemporaryDirectory() as tmp:
        fresh = Path(tmp) / "alternate"
        check(not fresh.exists())
        check(workspace(fresh).is_dir() and workspace(fresh) == fresh / "sensitivity")
    model = load(ROOT / "frozen.json")
    second = load(ROOT / "second.json")
    selection(model, second)
    records = {k: load(ROOT / (k + "-review.json")) for k in TEST}
    cadence = load(ROOT / "cadence.json")
    check(set(cadence) == set(TEST))
    for key, v in records.items():
        check(set(cadence[key]) == {model["start"], model["turns"][-1]["retained"]})
        for arm, pair in cadence[key].items():
            check(set(pair) == {"split", "hour"})
            baseline = v["outcomes"][arm]
            check(all(pair["hour"][k] == value for k, value in baseline.items()))
            for stat in pair.values():
                check(stat["reviewed"] == baseline["reviewed"])
                check(
                    0
                    <= stat["notified_by_15_min"]
                    <= stat["episodes_seen"]
                    <= stat["openings"]
                )
                check(stat["opening_hits"] <= stat["episodes_seen"] <= stat["hits"])
        a = v["label_audit"]
        check(a["reduced_rows"] == sum(v["input"]["flow_labels"].values()))
        check(a["checked_windows"] == sum(v["input"]["source_windows"].values()))
        for arm, m in {**v["outcomes"], **v["secondary"]["outcomes"]}.items():
            check(
                m["windows"] == a["checked_windows"] and HEX.fullmatch(m["decisions"])
            )
            if key != "campus":
                cases = a["exercises_by_method"][arm]
                check(0 <= cases["single_id"] <= cases["overlap"] <= a["exercises"])
                check(0 <= cases["first_window"] <= cases["overlap"])
    value = assess(records, model, second)
    check(load(ROOT / "assessment-review.json") == value)
    print(
        "Fixed-workload trajectories and accounting verified",
        value["checks"],
        value["secondary"]["checks"],
    )


if __name__ == "__main__":
    verify()
