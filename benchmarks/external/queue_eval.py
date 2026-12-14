"""Evaluate only the frozen winners on later flows and a second lab. No authoring code or credentials."""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from dynamic_immunity.control.flow_pairs import learner
from dynamic_immunity.control.flow_queue import method
from flow_independent import arithmetic, check, load
from flow_prepare import digest, write
from queue_prepare import TEST
from queue_second import merge
from queue_truth import audit
from queue_study import (
    ROOT,
    ROUNDS,
    CONTROLS,
    apply,
    independent,
    parse_pair,
    points,
    pooled,
    read,
    report,
)

GROUPS = {"later": TEST[:3], "second": TEST[3:5], "campus": TEST[5:]}


def lineage(model):
    sequence = [model["start"]]
    catalog = {}
    check(len(model["turns"]) == ROUNDS)
    for n, turn in enumerate(model["turns"], 1):
        new = turn["retained"]
        if new != sequence[-1]:
            check(new in turn["results"] and new.startswith(f"g{n}_"))
            catalog[new] = parse_pair(turn["proposals"][int(new.split("_")[1]) - 1])
        sequence.append(new)
    return sequence, catalog


def audited(pair, masked):
    main = learner(pair, masked=masked)
    secondary = independent(pair)
    rank = arithmetic(pair["rank"])

    def score(row):
        actual = main(row.x, row.edges)
        other = rank(row.x + (0,) * 5) if masked else secondary(row)
        check(actual == other)
        return actual

    return score


def paired(model, second):
    check(second["first"] == model["start"] and len(second["seconds"]) == ROUNDS + 1)
    path = ["pair_" + k for k in second["seconds"]]
    programs = {}
    for generation, tag in enumerate(second["seconds"]):
        if tag in CONTROLS:
            continue
        turn, index = map(int, tag[1:].split("_"))
        check(1 <= turn <= generation and tag in model["turns"][turn - 1]["results"])
        programs[tag] = parse_pair(model["turns"][turn - 1]["proposals"][index - 1])
    return path, programs


def unique_arms(model, second):
    _, programs = lineage(model)
    programs.update(paired(model, second)[1])
    arms = {k: method(k, {}) for k in CONTROLS}
    for key, pair in programs.items():
        arms[key] = audited(pair, False)
        arms[key + "_masked"] = audited(pair, True)
    return arms


def tags(labels, selected, baseline):
    marked = {(w, s) for (w, s), y in labels.items() if y in (1, 3)}
    before = set(baseline) & marked
    after = set(selected) & marked
    days = defaultdict(lambda: [0, 0, 0, 0, 0])
    for w, s in marked:
        days[str(w // 288)][0] += 1
    for w, s in selected:
        row = days[str(w // 288)]
        row[1] += 1
        row[2] += int((w, s) in marked)
    for w, s in after - before:
        days[str(w // 288)][3] += 1
    for w, s in before - after:
        days[str(w // 288)][4] += 1
    return dict(gained=len(after - before), lost=len(before - after), days=dict(days))


def evaluate(work, key, model, second):
    meta = load(work / (key + ".json"))
    if key.startswith("office"):
        check(meta["start"] > model["inputs"]["office1"]["end"])
    data = {key: read(work, key)}
    reports, picks = apply(data, unique_arms(model, second))
    base = picks[model["start"]][key]
    path, programs = paired(model, second)
    mix = {k: picks[k][key] for k in CONTROLS}
    for tag in dict.fromkeys(second["seconds"]):
        mix["pair_" + tag] = merge(base, picks[tag][key])
        if tag in programs:
            mix["pair_" + tag + "_masked"] = merge(base, picks[tag + "_masked"][key])
    _, plain = lineage(model)
    keys = set(CONTROLS) | set(plain) | {k + "_masked" for k in plain}
    secondary = dict(
        input=meta,
        model=digest(second),
        outcomes={k: report(data[key][1], v) for k, v in mix.items()},
        changes={k: tags(data[key][1], v, mix[path[0]]) for k, v in mix.items()},
    )
    return dict(
        input=meta,
        model=digest(model),
        label_audit=audit(
            work, key, data[key][1], {**{k: picks[k][key] for k in keys}, **mix}, meta
        ),
        outcomes={k: reports[k][key] for k in keys},
        changes={k: tags(data[key][1], picks[k][key], base) for k in keys},
        secondary=secondary,
    )


def assess(records, model, second):
    path, catalog = lineage(model)
    expected = set(CONTROLS) | set(catalog) | {k + "_masked" for k in catalog}
    result = gate(records, model, path, expected)
    path, programs = paired(model, second)
    mix_keys = set(CONTROLS) | set(path) | {"pair_" + k + "_masked" for k in programs}
    other = {k: p["secondary"] for k, p in records.items()}
    for key, panel in other.items():
        check(panel["input"] == records[key]["input"])
        check(
            all(panel["outcomes"][k] == records[key]["outcomes"][k] for k in CONTROLS)
        )
    result["secondary"] = gate(other, second, path, mix_keys)
    return result


def gate(records, model, path, expected):
    check(set(records) == set(TEST))
    for panel in records.values():
        check(
            panel["model"] == digest(model)
            and set(panel["outcomes"]) == set(panel["changes"]) == expected
        )
        original = panel["outcomes"][path[0]]
        for name, m in panel["outcomes"].items():
            diff = panel["changes"][name]
            check(m["hits"] == original["hits"] + diff["gained"] - diff["lost"])
            check(
                m["reviewed"]
                == m["hits"] + m["normal"] + m["response"] + m["unconfirmed"]
            )
            check(
                m["hits"] <= m["available"] <= m["marked"]
                and m["first_slot"] <= m["marked_hours"]
            )
            check(
                m["opening_hits"] <= min(m["openings"], m["hits"])
                and m["hits"] >= m["mixed"]
            )
            check(
                [sum(v[i] for v in diff["days"].values()) for i in range(5)]
                == [m["marked"], m["reviewed"], m["hits"], diff["gained"], diff["lost"]]
            )
    totals = {
        m: {s: v["outcomes"][m] for s, v in records.items()} for m in sorted(expected)
    }
    pooled_groups = {
        group: {name: pooled(v, sites) for name, v in totals.items()}
        for group, sites in GROUPS.items()
    }
    scores = {
        group: {k: points(v) for k, v in table.items()}
        for group, table in pooled_groups.items()
    }
    progression = [sum(v[k] for v in scores.values()) for k in path]
    wins = [
        group
        for group, v in scores.items()
        if v[path[-1]] > max(v[k] for k in (*CONTROLS, path[0]))
    ]
    merged = {k: pooled(v, TEST) for k, v in totals.items()}
    start = merged[path[0]]
    final = merged[path[-1]]
    criteria = dict(
        eligible=all(
            p[path[0]]["marked"] > 0
            and any(
                records[t]["input"]["source_windows"].get("2", 0) > 0 for t in GROUPS[g]
            )
            for g, p in pooled_groups.items()
        ),
        equal_workload=all(
            len({m["reviewed"] for m in q["outcomes"].values()}) == 1
            for q in records.values()
        ),
        nondecreasing=all(b >= a for a, b in zip(progression, progression[1:])),
        repeated=sum(b > a for a, b in zip(progression, progression[1:])) >= 2,
        retained=all(v[path[-1]] >= v[path[0]] for v in scores.values()),
        independent_gain="campus" in wins and len(wins) >= 2,
        more_hits=final["hits"] > start["hits"],
        more_openings=final["opening_hits"] > start["opening_hits"],
        workload_cost=final["normal"] + final["response"]
        <= start["normal"] + start["response"],
    )
    return dict(
        path=path,
        score_sum=progression,
        checks=criteria,
        passes=all(criteria.values()),
        groups=pooled_groups,
        scores=scores,
        totals=merged,
        deployment=False,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("panel", choices=(*TEST, "assessment"))
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    frozen = load(ROOT / "frozen.json")
    second = load(ROOT / "second.json")
    if args.panel == "assessment":
        result = assess(
            {
                name: load(
                    (ROOT if args.verify else args.work) / (name + "-review.json")
                )
                for name in TEST
            },
            frozen,
            second,
        )
        print(result["path"], result["score_sum"], result["checks"], flush=True)
    else:
        result = evaluate(args.work, args.panel, frozen, second)
        print(
            args.panel,
            [(k, v["reviewed"], v["hits"]) for k, v in result["outcomes"].items()],
            flush=True,
        )
    target = args.panel + "-review.json"
    if args.verify:
        check(result == load(ROOT / target))
    else:
        write(args.work / target, result)
