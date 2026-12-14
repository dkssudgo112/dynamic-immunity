"""Sensitivity to a missing external component reference, using the same frozen cases."""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from dynamic_immunity.control.incident_priority import snapshots
from flow_independent import check, load
from flow_prepare import write
from priority_audit import compare, lineage
from priority_data import ROOT, AUDIT, labels, records, unpack
from priority_study import VIEWS, measure, choose, program


def local_replay(folder, mapping, work):
    current = defaultdict(list)
    prior = defaultdict(list)
    cases = set()
    for event in records(folder, mapping, False, work):
        current[event[1]].append(event)
        cases.add(event[2])
    for event in records(folder, mapping, True, work, within=True):
        if event[2] not in cases:
            prior[event[1]].append(event)
    for org in current:
        yield from snapshots(prior[org], current[org])


def sensitivity(work, local=False):
    folder = work / "source"
    unpack(folder)
    paths, formulas = lineage(load(ROOT / "trajectory.json"))
    specs = {k: {"rank": v} for k, v in formulas.items()}
    result = {}
    for key in AUDIT:
        _, mapping, ranks = labels(folder, key)
        table = {v: defaultdict(dict) for v in VIEWS}
        stream = (
            local_replay(folder, mapping, work)
            if local
            else snapshots((), records(folder, mapping, False, work))
        )
        for v, org, case, w, terms in stream:
            table[v][org][case] = (w, tuple(x for _, x in terms))
        source = load(ROOT / f"{key}.json")
        result[key] = {}
        for v in VIEWS:
            check(sum(map(len, table[v].values())) == source["input"]["cases"])
            start, end = paths[v][0], paths[v][-1]
            a = choose(table[v], program(start, specs))
            b = choose(table[v], program(end, specs))
            before = measure(table[v], ranks, a, v == "opening")[0]
            after = measure(table[v], ranks, b, v == "opening")[0]
            result[key][v] = dict(
                control=before, candidate=after, changes=compare(ranks, a, b, v)
            )
        print(
            key,
            "checked local history" if local else "checked without reference data",
            flush=True,
        )
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("--verify", action="store_true")
    p.add_argument("--local", action="store_true")
    args = p.parse_args()
    result = sensitivity(args.work, args.local)
    file = "local.json" if args.local else "cold.json"
    if args.verify:
        check(result == load(ROOT / file))
    else:
        write(args.work / "results" / file, result)
