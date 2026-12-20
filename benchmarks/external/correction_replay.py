"""Independent future clocks for a fixed correction procedure. No model access or reselection."""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.immune.correction import Policy, limits
from corroboration_replay import RESULTS, changes, load
from correction_sources import INPUTS, cards, develop, transfer
from correction_study import run

SEAL = "8e1340d03ef8340dd98f3fcadfacfeb2634721e8b2d013600c9f74054d5047a7"


def frozen():
    body = load(RESULTS / "correction-study.json")
    require(body["seal"] == SEAL == digest({k: v for k, v in body.items() if k != "seal"}))
    require(body["inputs"] == digest(load(INPUTS)))
    require(body["usage"]["calls"] == len(body["answers"]) == 7 and body["usage"]["cost_usd"] <= 1.5)
    return body


def score(trial, records):
    require(len(records) == len({t.key for t in records}))
    cases = [c for t in records for c in t.cases]
    base = [{(t.key, i) for t in records for i, y in t.warnings.items() if y == k} for k in (1, 0, 2)]
    primary = {(t.key, a): when for t in records for a, when in t.first.items()}
    state, reports = {}, {}
    first = trial["steps"][0]["chosen"]["revised"]
    paths = {k + str(s["generation"]): v for s in trial["steps"] for k, v in s["chosen"].items()}
    for name, edits in {"primary": [], **trial["policies"]}.items():
        model = Policy(trial["root"], edits)
        labels = [s.copy() for s in base]
        times, selected, lines, count = primary.copy(), [], set(), Counter()
        for i, c in enumerate(cases):
            if name == "primary":
                break
            stage = model.match(c.values)
            if not stage:
                continue
            key = c.source, c.line
            require(all(key not in s for s in labels))
            labels[(1, 0, 2).index(c.verdict)].add(key)
            selected.append((c.source, c.line, c.observed))
            count[c.late, c.verdict] += 1
            lines.add(i)
            if c.verdict == 1:
                actor = c.source, c.actor
                times[actor] = min(times.get(actor, c.observed), c.observed)
        state[name] = (*labels, times)
        reports[name] = dict(warnings=list(map(len, labels)), subjects=len(times),
                             added=[len(s - b) for s, b in zip(labels, base)],
                             split=[[count[flag, y] for y in (1, 0, 2)] for flag in (False, True)],
                             signature=digest(sorted(selected)))
        if name == "seed":
            reports[name]["ceilings"] = limits(cases, lines)

    def delta(a, b):
        old, new = state[b], state[a]
        return dict(changes(new, old), removed_normal=len(old[1] - new[1]))

    for k, d in reports.items():
        d["basic"] = delta(k, "primary")
        d["change"] = delta(k, "seed")
        require(not d["basic"]["lost"] and not d["basic"]["later"])
    controls = []
    for step in trial["steps"]:
        chosen = step["chosen"]
        adaptive = chosen["revised"]
        controls.append(dict(previous=delta(adaptive, step["parents"]["revised"]),
                             first=delta(adaptive, first),
                             **{k: delta(adaptive, chosen[k]) for k in
                                ("fixed", "nonai", "same_parent", "fixed_support", "fixed_order", "only_add")}))
    return dict(records=len(records), events=sum(t.events for t in records),
                reviews=sum(len(t.picks) for t in records), pending=sum(t.pending for t in records),
                opportunities=len(cases), grades=[sum(c.verdict == grade for c in cases) for grade in (1, 0, 2)],
                dispatch=digest(sorted((t.key, i, ts) for t in records for i, ts in t.picks.items())),
                primary=digest(sorted((t.key, i, y) for t in records for i, y in t.warnings.items())),
                evidence=digest(sorted((c.source, c.line, c.observed, c.verdict, c.values) for c in cases)),
                results=reports, paths=paths, contrasts=controls)


def development(directory, transactions, ibm, scratch, *, keep=None):
    bundle = frozen()
    rows = develop(directory, transactions, ibm, scratch)
    trial = run((c for t in rows for c in t.cases), lambda tag, before, msg: bundle["answers"][tag])
    require(trial == bundle["trial"])
    if keep is not None:
        keep.extend(c for t in rows for c in t.cases)
    return score(trial, rows)


def future(ibm):
    trial = frozen()["trial"]
    records = list(cards(ibm))
    return dict(later=score(trial, records[:6]), unseen=score(trial, records[6:]))


def capacity(trial, development_rows, held_out):
    """Retrospective counts only. Do not return a subset, policy, rank or recommendation."""
    from itertools import product
    from dynamic_immunity.immune.correction import Study
    from dynamic_immunity.immune.corroboration import project

    model = Policy(trial["root"], [])
    labels, triggers = {}, {}
    for name, cases in held_out.items():
        for row in cases:
            if not (row.values[16] or row.values[22]):
                continue
            key = name, row.source, row.line
            labels[key] = row.verdict
            triggers[key] = model.origin(row.values), row.values
    output = {}
    for pool in ("pool", "manual"):
        lab = Study(development_rows, trial["root"])
        offers = [tuple(v) for step in trial["steps"] for v in step[pool].values()]
        cells = set()
        for i, bits in enumerate(sorted(set(offers))):
            # The permissive two-pair learner sees every original error. Subsequent
            # corrections only remove errors, and all other support tests are stricter.
            path = "audit" + str(i)
            entry = lab.propose("seed", path, list(bits), "two")
            if entry["eligible"]:
                for edit in lab.paths[path]:
                    cells.update((bits, *item) for item in edit["cells"])
        any_overlap = []
        for bits, stage, cell, code, outcome in sorted(cells):
            require(bool(stage) != bool(outcome))
            rows = {k for k, (origin, values) in triggers.items()
                    if origin == (stage, cell) and project(values, bits) == code}
            harmful = {k for k in rows if labels[k] != outcome}
            any_overlap.append((rows, harmful))
        for step in trial["steps"]:
            for arm, key in step["chosen"].items():
                if (arm == "nonai") == (pool == "manual"):
                    require(all((tuple(e["features"]), *item) in cells
                                for e in trial["policies"][key] for item in e["cells"]))
        info = dict(offers=len(offers), distinct=len(set(offers)), cells=len(cells),
                    harmful=sum(bool(bad) for _, bad in any_overlap),
                    inactive=sum(not rows for rows, _ in any_overlap),
                    productive=sum(bool(rows) and not bad for rows, bad in any_overlap))
        if pool == "pool" and len(cells) <= 12:
            # All matches at an original cell point in one direction. Count each
            # affected row once even if several proposals fire on it.
            sizes = Counter()
            for selection in product((False, True), repeat=len(cells)):
                seen, bad = set(), set()
                for enabled, (affected, errors) in zip(selection, any_overlap):
                    if enabled:
                        seen.update(affected)
                        bad.update(errors)
                sizes["harmful" if bad else "productive" if seen else "inactive"] += 1
            info["subsets"] = {k: sizes[k] for k in ("inactive", "harmful", "productive")}
        output[pool] = info
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("history", "transactions", "ibm", "external", "scratch"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    result = load(RESULTS / "correction-transfer.json")
    require(result["seal"] == SEAL)
    trial = frozen()["trial"]
    training, held_out = [], {}
    require(development(args.history, args.transactions, args.ibm, args.scratch, keep=training) == result["development"])
    require(future(args.ibm) == result["future"])
    for name in ("ieee", "bgl"):
        data = transfer(args.external, name)
        require(score(trial, data) == result["transfer"][name])
        held_out[name] = [c for record in data for c in record.cases]
    require(capacity(trial, training, held_out) == result["posthoc_capacity"])
    print("Verified correction histories, delayed evidence, retained and displaced decisions.")


if __name__ == "__main__":
    main()
