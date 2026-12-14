"""Post-selection check against the separate GUIDE case dispositions.

A high-priority case is not automatically confirmed harmful. Join the
disposition only after regenerating the sealed choices, never while scoring.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from pathlib import Path

from flow_independent import check, load
from flow_prepare import write
from priority_data import AUDIT, ROOT, alias, labels, FILES, verified
from priority_audit import lineage
from priority_study import VIEWS, dataset, program, choose, measure

GRADES = ("TruePositive", "BenignPositive", "FalsePositive", "unclear")


def outcomes(work):
    import duckdb

    file = work / "source/Test.csv"
    n, h = FILES["Test"]
    verified(file, dict(bytes=n, sha256=h))
    db = duckdb.connect(
        config={
            "memory_limit": "1800MB",
            "threads": 3,
            "autoinstall_known_extensions": False,
            "autoload_known_extensions": False,
        }
    )
    try:
        table = db.execute(
            """SELECT OrgId::bigint,IncidentId::bigint,
        CASE WHEN count(DISTINCT IncidentGrade)=1 AND count(IncidentGrade)=count(*)
             THEN min(IncidentGrade) ELSE 'unclear' END
        FROM read_csv(?,all_varchar=true,header=true,delim=',') GROUP BY 1,2""",
            [str(file)],
        )
        mapping = defaultdict(dict)
        for org, key, label in table.fetchall():
            mapping[org][alias(org, key)] = label if label in GRADES else "unclear"
        return mapping
    finally:
        db.close()


def panel(work, key, paths, programs, stored):
    queues, ranks = dataset(work, key)
    chosen = {}
    # Never use incident grade to compute priority or eligibility.
    for view in VIEWS:
        chosen[view] = []
        for tag in (paths[view][0], paths[view][-1]):
            picks = choose(queues[view], program(tag, programs))
            status, _ = measure(queues[view], ranks, picks, view == "opening")
            check(status == stored["arms"][tag][view])
            chosen[view].append(picks)
    return ranks, chosen


def run(work, source):
    paths, formulas = lineage(load(ROOT / "trajectory.json"))
    programs = {k: {"rank": code} for k, code in formulas.items()}
    decisions = {
        k: panel(work, k, paths, programs, load(source / (k + ".json"))) for k in AUDIT
    }
    mapping = outcomes(work)
    table = {}

    def empty():
        return Counter({name: 0 for name in GRADES})

    for p, (ranks, chosen) in decisions.items():
        _, ids, _ = labels(work / "source", p)
        table[p] = dict(experts=empty())
        # Secondary diagnostic after the ten-slot evaluation. Keep the original ten
        # and compare the two different ways to spend a single additional review.
        table[p]["extra"] = {}
        for v in VIEWS:
            alternative = {
                role: dict(top_ten=0, first=0, grades=empty())
                for role in ("control", "candidate")
            }
            for org, index in ids.items():
                original, ranked = (choices[index][0] for choices in chosen[v])
                current = set(original[:10])
                for name, key in (
                    ("control", original[10]),
                    ("candidate", next(k for k in ranked if k not in current)),
                ):
                    check(key not in current)
                    alternative[name]["grades"][mapping[org][key]] += 1
                    alternative[name]["top_ten"] += int(ranks[index].get(key, 21) <= 10)
                    alternative[name]["first"] += int(ranks[index].get(key, 21) == 1)
            table[p]["extra"][v] = alternative
        for v in (*VIEWS, "dispatch"):
            actual = v if v in VIEWS else "opening"
            box = {
                name: empty() for name in ("control", "candidate", "added", "displaced")
            }
            table[p][v] = box
            for org, i in ids.items():
                grades = mapping[org]
                if v == "full":
                    table[p]["experts"].update(
                        grades[c] for c, rank in ranks[i].items() if rank <= 10
                    )
                before, after = [
                    set(advice[i][1].values())
                    if v == "dispatch"
                    else set(advice[i][0][:10])
                    for advice in chosen[actual]
                ]
                check(len(before) == len(after))
                for name, cases in (
                    ("control", before),
                    ("candidate", after),
                    ("added", after - before),
                    ("displaced", before - after),
                ):
                    box[name].update(grades[c] for c in cases)
            check(
                all(
                    box["candidate"][g]
                    == box["control"][g] + box["added"][g] - box["displaced"][g]
                    for g in GRADES
                )
            )
    return table


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    result = run(args.work, ROOT if args.verify else args.work / "results")
    if args.verify:
        check(load(ROOT / "grades.json") == result)
    else:
        write(args.work / "results/grades.json", result)
    print("disposition audit completed on four fixed panels")
