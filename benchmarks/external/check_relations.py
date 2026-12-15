"""Check the frozen programs, decisions, denominators and display comparisons without NumPy."""

from __future__ import annotations

from pathlib import Path

from flow_independent import check, fingerprint, load

from dynamic_immunity.control.relation_review import profile
from dynamic_immunity.control.relations import compile_pair

RESULTS = Path(__file__).resolve().parent.parent / "results/relations"
TRIAL = RESULTS.parents[2] / "src/dynamic_immunity/control/relation_trial.json"
FIXED = ("blind", "volume", "novelty", "familiar", "peer", "rarity")
REF = "6e74911a9315e2656f7f798ecffeb4f816aa6c9f27e55416b42ddeb50ed0feba"


def decisions(state):
    usage = load(RESULTS / "usage.json")
    turns = state["turns"]
    check(fingerprint(state) == REF)
    check(len(turns) == usage["accepted"] == 5 and usage["planned"] == 6)
    check(usage["attempts"] == sum(row["calls"] for row in usage["authoring_log"]) == 8)
    for k in ("input", "output"):
        check(sum(a["usage"][k] for a in turns) == usage["accepted_tokens"][k])
    results = state["results"]

    def merit(k):
        return results[k]["legacy"]["utility"] + results[k]["remote"]["utility"]

    lead = max(FIXED, key=merit)
    path = [lead]
    authored = []
    programs = {}
    for n, row in enumerate(turns, 1):
        choices = []
        for j, code in enumerate(row["proposals"], 1):
            compile_pair(code)
            key = f"g{n}_{j}"
            programs[key] = code
            choices.append(key)
        authored.append(max([*authored[-1:], *choices], key=merit))
        eligible = [
            k
            for k in choices
            if all(
                results[k][t]["correct"] >= results[lead][t]["correct"]
                for t in ("legacy", "remote")
            )
        ]
        lead = max([lead, *eligible], key=merit)
        path.append(lead)
    check(set(programs) | set(FIXED) == set(results))
    check(all(merit(k) == v["merit"] for k, v in results.items()))
    check(path == state["leaders"] and authored == state["authored"])
    trial = authored[-1]
    check(profile()[0] == trial)
    check(load(TRIAL) == {"name": trial, "study": REF, "source": programs[trial]})
    return trial


def verify():
    state = load(RESULTS / "trajectory.json")
    trial = decisions(state)
    for task in ("legacy", "remote", "rba", "iam"):
        audit = load(RESULTS / (task + ".json"))
        rows = audit["policies"]
        check(
            audit["frozen"] == REF
            and set(rows) == set(state["results"])
            and task == audit["task"]
        )
        lead = rows[state["leaders"][0]]["total"]
        for row in rows.values():
            stats = row["total"]
            for key in (
                "slots",
                "marks",
                "groups",
                "events",
                "windows",
                "subjects",
                "raw_markers",
                "account_marks",
            ):
                check(lead[key] == stats[key])
            for key in (
                "slots",
                "marks",
                "groups",
                "events",
                "windows",
                "subjects",
                "raw_markers",
                "account_marks",
                "correct",
                "accounts",
            ):
                check(
                    stats[key] == sum(row["periods"][k][key] for k in audit["periods"])
                )
            check(
                stats["distinct_hits"]
                <= stats["correct"]
                <= stats["accounts"]
                <= stats["slots"]
            )
            if task == "iam":
                check(
                    "gate" not in audit and "paired" not in row and stats["marks"] == 0
                )
                continue
            check(stats["correct"] <= audit["capacity"] <= stats["marks"])
            paired = row["paired"]
            check(paired["kept"] + paired["lost"] == lead["correct"])
            check(paired["kept"] + paired["gained"] == stats["correct"])
            if task == "legacy":
                check(row["historical"]["kept"] + row["historical"]["lost"] == 20)
                check(
                    row["historical"]["kept"] + row["historical"]["gained"]
                    == stats["correct"]
                )
        if task == "iam":
            continue
        gate = audit["gate"]
        check(gate["path"] == [rows[k]["total"]["correct"] for k in state["leaders"]])
        check(
            audit["author_only"]
            == [rows[k]["total"]["correct"] for k in state["authored"]]
        )
        check(not gate["passed"] and not gate["checks"]["completed"])
        misses = load(RESULTS / (task + "-misses.json"))
        check(misses["frozen"] == REF and misses["task"] == task)
        for k in ("rarity", trial):
            sample = misses["causes"][k]
            check(
                sum(sample.values()) == lead["marks"]
                and sample["selected"] == rows[k]["total"]["correct"]
            )
        print(task, lead["marks"], gate["path"], "no promotion")
        if task == "legacy":
            continue
        extra = load(RESULTS / (task + "-display.json"))
        check(
            extra["study"] == REF
            and extra["task"] == task
            and extra["exploratory"] is True
        )
        for k in ("rarity", trial):
            sample = extra["comparison"][k]
            check(
                sample["original"]
                == lead["slots"]
                <= sample["rows"]
                <= 3 * lead["slots"]
            )
            check(sample["original_hits"] == rows[k]["total"]["correct"])
            check(
                sample["second"] + sample["third"] <= misses["causes"][k]["other_link"]
            )
            check(sample["original_hits"] <= sample["retained"] <= sample["wide_hits"])
        if task == "rba":
            history = load(RESULTS / "habits.json")
            check(
                history["exploratory"] is True
                and history["source"] == audit["data"]["data"]["observations"]
            )
            check(set(history["horizons"]) == {"7", "90"})
            for panel in history["horizons"].values():
                check(
                    panel["marks"]
                    == [rows["rarity"]["periods"][p]["marks"] for p in audit["periods"]]
                )
                check(panel["available"]["marked"]["rows"] == lead["marks"])
                check(panel["available"]["population"]["rows"] == lead["groups"])
                check(len(panel["profiles"]) == 8)
                for result in panel["profiles"].values():
                    check(result["correct"] == sum(result["periods"]) <= lead["marks"])
                    check(result["slots"] == lead["slots"])


if __name__ == "__main__":
    verify()
