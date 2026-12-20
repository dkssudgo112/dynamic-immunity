"""Frozen, paired study of targeted corrections with real, delayed operator feedback."""
from __future__ import annotations

import json
from dynamic_immunity.control.model import exact, digest, require
from dynamic_immunity.immune.correction import FIELDS, FIXED, METRICS, ORDERS, SUPPORT, Study, limits, projection
from normal_replay import frozen

SYSTEM = """Design bounded corrections to a proposed, offline defensive policy and its learning procedure.
Use numeric JSON only. No text, code or tools. Never change primary reviews or primary alarms.
One opportunity per confirmed incident, when a different subsequent event has corroborating history.
The existing four-stage supplemental policy previously accumulated false positives it could never undo.
Your goals are to remove those erroneous alerts, keep every prior true alert and add new true alerts.
Never introduce a new false alert. Aim for unseen time periods, subjects and domains, not training recall.

Propose TWO different, compact subsets of 2..8 feature indices. No repeats across proposals. The learner
groups by original fired stage AND original cell, then exact agreement on your selected bits. Existing
non-alerts have a separate origin. A cell can be suppressed only when another cell of that same origin
has a real positive as contrast. New alerts need bit 16 or 22. All corrections are vetoed if their cell
has conflicting or unknown outcomes. Two distinct (record,actor) pairs of matching errors are needed
in the earlier half of recordings. Only retain cells that also fix real errors in later halves, and
never lose a confirmed positive, restored normal case or correct abstention. Both halves are development.
New sources are inaccessible. There is no benefit to memorizing identifiers, which are not supplied.

32 existing binary observations with zero-based indices in fields. Times after the delayed confirmation:
0 peer equals incident peer, 1 repeated peer, 2 same known action as incident, 3 repeated known action,
4 missing action, 5/6/7 gap <=60/300/3600s, 8 two earlier seconds in an hour, 9 three in five minutes,
10 many peers, 11 one repeated peer, 12 one repeated action, 13 within five minutes, 14 after an hour,
15 multiple incidents, 16 earlier primary warning true, 17 earlier primary warning false, 18 normal
review since activation, 19 similar recent gaps. 20 past normal actor, 21 peer in prior normal reviews,
22 measured normal interval, 23 three such intervals, 24 gap <=normal median /4, 25 between half and
twice median, 26 >2 times median, 27 below minimum, 28 usual hour, 29 same peer has normal interval,
30/31 like 24/25 on this peer. A single source may have many near-duplicates. Prefer transferable evidence.
Profiles contain [count, bit percentages] for false alarms, retained hits in the same original cells,
misses and correctly held normals. Groups below five are omitted. A compact projection may be too broad.
Use the listed review errors and opposite examples to find a complementary discriminator.

Also decide how to learn NEXT generation from those errors. Choose support: two=default, separate=at
least two contributing records, three=at least three independent pairs, margin=at least two differing
selected bits from the nearest opposite in the origin, reproduced=two records and two pairs per half.
Choose order: balanced ranks total corrections then actors, protect ranks restored normals, recover ranks
new hits, breadth ranks records then actors, time ranks later corrections then balance. Both paths see
the same proposals and past failures. Fixed learning always uses two, balanced. Revised follows your
previous method. Histories show feature indices then metrics for fixed and revised candidates. Values
are: restored normals, recovered risks, actors changed, records, later restorations, later recoveries,
raw early proposal's later lost hits, raw later new false alerts, raw later unknown, admitted cells,
weakest full support, mixed cells, dropped cells, eligible. Primary goal is genuine repeated improvement
on unseen data without lost alerts or new errors. A more restrictive choice may leave no demonstrations.
A generation can abstain. Output only JSON."""


def schema():
    array = dict(type="array", minItems=2, maxItems=8, items=dict(type="integer", minimum=0, maximum=31))
    props = dict(left=array, right=array, support=dict(type="string", enum=list(SUPPORT)),
                 order=dict(type="string", enum=list(ORDERS)))
    obj = dict(type="object", properties=props, required=list(props), additionalProperties=False)
    return {"format": dict(type="json_schema", name="corrections", strict=True, schema=obj)}


def validate(answer):
    exact(answer, ("left", "right", "support", "order"))
    require(answer["support"] in SUPPORT and answer["order"] in ORDERS)
    for k in ("left", "right"):
        require(type(answer[k]) is list)
        projection(sorted(answer[k]))
    require(set(answer["left"]) != set(answer["right"]))
    return answer


def baseline():
    trial = frozen()["trial"]
    return trial["policies"][trial["steps"][-1]["chosen"]["revised"]]


def manual():
    return [[0, 1, 2, 3, 6, 14, 23, 25], [1, 2, 5, 13, 15, 16, 24, 27],
            [0, 2, 3, 16, 22, 26, 28, 29], [2, 3, 4, 5, 6, 23, 24, 27],
            [0, 1, 5, 6, 13, 14], [1, 2, 3, 7, 8, 15, 16, 17],
            [0, 1, 2, 3, 20, 21, 22, 23], [5, 6, 7, 13, 14, 24, 25, 26],
            [0, 2, 5, 15, 21, 23, 27, 28], [0, 1, 8, 16, 17, 18, 19, 29],
            [1, 3, 6, 8, 14, 22, 24, 27], [0, 1, 2, 4, 10, 15, 16, 23],
            [2, 5, 6, 13, 23, 25, 27, 29], [0, 1, 3, 5, 6, 14, 16, 22]]


def profile(lab, path):
    active = lab.decisions[path]
    regions = {lab.origins[i] for i in active if lab.rows[i].verdict == 0}
    groups = {"false": [], "opposite": [], "miss": [], "held": []}
    for i, row in enumerate(lab.rows):
        if row.verdict == 2:
            continue
        if i not in active:
            category = "miss" if row.verdict else "held"
        elif not row.verdict:
            category = "false"
        elif lab.origins[i] in regions:
            category = "opposite"
        else:
            continue
        groups[category].append(row.values)
    return {k: [len(v), [100 * sum(col) // len(v) for col in zip(*v)]] if len(v) >= 5 else []
            for k, v in groups.items()}


def run(rows, author):
    root = baseline()
    lab = Study(rows, root)
    parents = dict.fromkeys(("fixed", "revised", "nonai", "only_add", "fixed_own", "revised_own"), "seed")
    methods = FIXED
    steps, history, calls = [], [], 0
    controls = manual()
    for number in range(1, 5):
        summaries = {a: profile(lab, parents[a]) for a in ("fixed", "revised")}
        shared = dict(round=number, history=history, profiles=summaries, fields=FIELDS, stages=root)
        sides = ("seed",) if number == 1 else ("fixed", "revised") if number % 2 == 0 else ("revised", "fixed")
        answers = {}
        for side in sides:
            method = methods if side == "revised" else FIXED
            msg = json.dumps(dict(shared, path=side, method=method), sort_keys=True, separators=(",", ":"))
            require(len(msg.encode()) + len(SYSTEM.encode()) <= 19500)
            answer = author(str(number) + side[0], calls, msg)
            require(answer["request"] == digest(msg) and answer["usage"]["calls"] == 1)
            calls += 1
            try:
                answers[side] = validate(answer["output"])
            except (ValueError, KeyError, TypeError):
                pass
        pool, chosen, details = {}, {}, {}
        accepted = len(answers) == len(sides)
        if accepted:
            for side in sorted(sides):
                for i, key in enumerate(("left", "right")):
                    pool[f"{number}{side[0]}{i}"] = sorted(answers[side][key])
        start = max(0, (number - 1) * 4 - 2)
        nonai = {f"{number}c{i}": controls[start + i] for i in range(len(pool))}
        for arm in (*parents, "same_parent", "fixed_support", "fixed_order"):
            offers = nonai if arm == "nonai" else pool
            if number > 1 and arm.endswith("_own"):
                offers = {k: v for k, v in pool.items() if k[1] == arm[0]}
            settings = dict(methods if arm.startswith("revised") else FIXED)
            if arm == "fixed_support":
                settings["order"] = methods["order"]
            if arm == "fixed_order":
                settings["support"] = methods["support"]
            start_path = parents.get(arm, parents["revised"])
            choice, reports = lab.choose(start_path, offers, settings, additions=arm == "only_add")
            details[arm] = [[*r["metrics"], r["rejected"], int(r["eligible"])] for r in reports]
            chosen[arm] = choice
        steps.append(dict(generation=number, parents=parents, method=methods, pool=pool, manual=nonai,
                          shared=digest(shared), accepted=accepted, chosen=chosen, audit=details))
        parents = {a: chosen[a] for a in parents}
        if accepted:
            for i, bits in enumerate(pool.values()):
                history.append([bits, details["fixed"][i], details["revised"][i]])
            proposal = answers["seed" if number == 1 else "revised"]
            methods = {key: proposal[key] for key in FIXED}
    keys = sorted({"seed", *(k for step in steps for k in step["chosen"].values())})
    return dict(calls=calls, fields=list(FIELDS), metrics=list(METRICS), system=digest(SYSTEM),
                root=root, steps=steps, policies={k: lab.paths[k] for k in keys},
                coverage={k: limits(lab.rows, lab.decisions[k]) for k in keys})
