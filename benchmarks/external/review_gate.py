"""Check history-based confirmations on the SR-BH source and prior reviewed AIT observations."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from functools import lru_cache
from itertools import groupby
from pathlib import Path

from ait_review import PROGRAMS, RESULT as PREVIOUS, SITES, collect
from dynamic_immunity.immune import review_gate as learner
from dynamic_immunity.immune.program import Program
from dynamic_immunity.innate.web_profile import require
from mixed_trace import DAY, START, compile_rule, read, timeline, training_rows

RESULT = PROGRAMS.with_name("review-gate.json")
CUT = 5687


def inputs(data):
    previous = json.loads(PROGRAMS.read_text(encoding="utf-8"))
    require(previous["studies"]["83"]["seal"] == data["source"])
    return [dict(previous["rules"][k], cut=CUT, cells=[1]) for k in previous["paths"]["revised"]]


def build_filter(source):
    program = Program(source, "observe")

    @lru_cache(maxsize=4096)
    def apply(votes, ages):
        require(len(votes) == 6 and len(ages) == 24)
        flag, = program.run(tuple(votes + ages), fuel=1800).value
        require(flag in (0, 1))
        return flag
    return apply


def check_rows(rows, data, expected, *, records=None, with_waf=False, capture=None, directional=False):
    """Independently rebuild the input projection, first match, masks and cumulative alerts."""
    raw = [compile_rule(r) for r in inputs(data)]
    gates = {k: build_filter(v) for k, v in data["chosen"].items()}
    columns = {k: bytearray() for k in ("di", "review", "truth")}
    if records is None:
        columns["cold"] = bytearray()
    if with_waf:
        columns["waf"] = bytearray()
    marks = {"open": bytearray()}
    for k in gates:
        marks[k] = bytearray()
        marks[k + "-masked"] = bytearray()
        if directional:
            marks[k + "-unprotected"] = bytearray()
    clock, observations = hashlib.sha256(), hashlib.sha256()
    # Post-freeze diagnosis only. Keep every other vote and age unchanged.
    without_category_normal = bytearray()
    revised_filter = gates[data["arms"]["revised"]]
    for i, (t, _, x, ages, blocked, label, picked, cold, proof) in enumerate(rows):
        if records is not None:
            clock.update(t.to_bytes(8, "big") + records[i][1].to_bytes(8, "big"))
            observations.update(x + bytes([proof]) + ages)
        else:
            columns["cold"].append(cold)
        columns["truth"].append(2 if label is None else label)
        columns["di"].append(blocked)
        columns["review"].append(picked)
        if with_waf:
            columns["waf"].append(records[i][-1])
        hit = 0
        if not blocked:
            for index, op in enumerate(raw, 1):
                if op(x, ages):
                    hit = index
                    break
        marks["open"].append(hit)
        if not directional:
            without_category_normal.append(hit and revised_filter(b"\0" + x[26:], ages))
        if capture is not None and hit:
            completed = picked and (t // 60 + 1) * 60 + 3600 < records[-1][0]
            capture.append((label if completed else None, tuple(x + b"\0" + ages)))
        for key, op in gates.items():
            full = hit and hit * op(x[25:], ages)
            masked = hit and hit * op(bytes(6), ages)
            if directional:
                marks[key + "-unprotected"].append(full)
                if masked and not (x[27] or x[28]):
                    full = masked
            marks[key].append(full)
            marks[key + "-masked"].append(masked)
    if records is not None:
        require(len(columns["truth"]) == len(records) and clock.hexdigest() == expected["clock"])
        require(observations.hexdigest() == expected["observations"])
    for key, col in columns.items():
        require(hashlib.sha256(col).hexdigest() == expected["hashes"][key])

    def count(flags):
        totals = Counter(y for y, b in zip(columns["truth"], flags, strict=True) if b)
        return [totals[k] for k in (1, 0, 2)]

    require(count(bytes([1]) * len(columns["truth"])) == expected["rows"])
    for key in ("di", "review", "waf"):
        if key in columns:
            require(count(columns[key]) == expected[key])
    if with_waf:
        require(count(a or b for a, b in zip(columns["di"], columns["waf"], strict=True)) == expected["combined"])
    require(set(marks) == set(expected["gates"]))
    for key, hits in marks.items():
        result = expected["gates"][key]
        require(hashlib.sha256(hits).hexdigest() == result["matched"])
        final = bytes(old or bool(flag) for old, flag in zip(columns["di"], hits, strict=True))
        require(hashlib.sha256(final).hexdigest() == result["digest"])
        require(count(hits) == result["add"])
        require(count(a and not b for a, b in zip(marks["open"], hits, strict=True)) == result["lost_proposal"])
        require(count(a and b for a, b in zip(columns["review"], hits, strict=True)) == result["reviewed"])
        if "cold" in columns:
            require(count(a and b for a, b in zip(columns["cold"], hits, strict=True))[:2] == result["cold"])
        if with_waf:
            require(count(a and not b for a, b in zip(hits, columns["waf"], strict=True)) == result["off_waf"])
    fixed, revised = (marks[data["arms"][k]] for k in ("fixed", "revised"))
    if directional:
        raw = marks[data["arms"]["previous_revised"] + "-unprotected"]
        scoped = marks[data["arms"]["previous_revised"]]
        require(all(not a or a == b for a, b in zip(raw, scoped, strict=True)))
        return {"previous_restored": count(b and not a for a, b in zip(raw, scoped, strict=True)),
                "fixed_only": count(a and not b for a, b in zip(fixed, revised, strict=True)),
                "revised_only": count(b and not a for a, b in zip(fixed, revised, strict=True))}
    return {"fixed_only": count(a and not b for a, b in zip(fixed, revised, strict=True)),
            "revised_only": count(b and not a for a, b in zip(fixed, revised, strict=True)),
            "fixed_only_restored_without_category_normal": count(
                a and not b and c for a, b, c in zip(fixed, revised, without_category_normal, strict=True))}


def verify_selection(data, early, history):
    """Replay all choices using only public expressions and the original prior-review slots."""
    fit, dev, base, _, reviewed, normals, incidents = early
    rules = inputs(data)
    raw = [compile_rule(r) for r in rules]
    study = learner.Study(rules, fit, dev, [(CUT * b,) for b in base], history=history)
    programs = data["programs"]
    require(len(programs) == 23 and set(programs) == set(data["metrics"]))
    require(set(data["chosen"]) == set(data["arms"].values()) - {"open"})
    require(all(programs[k] == v for k, v in data["chosen"].items()))
    for key, code in programs.items():
        require(study.assess(code) == data["metrics"][key])
    status = dict(fixed="pace", revised="pace", fixed_own="pace", revised_own="pace")
    only = {"fixed": None, "revised": None}

    def select(pool, prior, rank):
        names = ([prior] if prior is not None else []) + list(pool)
        eligible = []
        score = learner.ranker(rank)
        for name in names:
            report = data["metrics"][name]
            if report["eligible"]:
                v = report["values"]
                priority = score(tuple(v[k] for k in learner.METRICS))
                if priority:
                    eligible.append(((priority, v["dev_gain"], v["dev_categories"]), name))
        return max(eligible, key=lambda x: x[0])[1] if eligible else prior

    require(len(data["steps"]) == 4 and data["arms"]["nonai"] == "pace")
    require(select(data["steps"][0]["pool"], None, data["fixed_rank"]) == data["arms"]["first_ai"])
    for n, step in enumerate(data["steps"], 1):
        require(status == step["old"] and step["generation"] == n and step["accepted"])
        require(len(set(step["pool"])) == len(step["pool"]) == 4)
        fixed = data["fixed_rank"]
        require(select(step["pool"], status["revised"], fixed) == step["same_parent"] == data["arms"]["same" + str(n)])
        for arm in status:
            pool = step["pool"]
            if n > 1 and arm.endswith("_own"):
                pool = [key for key in pool if key[1] == arm[0]]
            rank = step["rank"] if arm.startswith("revised") else fixed
            status[arm] = select(pool, status[arm], rank)
            require(status[arm] == data["arms"][arm + str(n)])
        require(status == step["selected"])
        for arm in only:
            rank = step["rank"] if arm == "revised" else fixed
            only[arm] = select(step["pool"], only[arm], rank)
            require(only[arm] == data["arms"]["only_" + arm + str(n)])
    require(all(data["arms"][k] == winner for k, winner in status.items()))
    for key, source in data["chosen"].items():
        confirm = build_filter(source)

        def active(x):
            return (any(op(bytes(x[:31]), bytes(x[32:])) for op in raw)
                    and confirm(bytes(x[25:31]), bytes(x[32:])))

        misses = {r[-1][:31] for r in incidents if not active(r[-1])}
        counts = [sum(active(r[-1]) for r in incidents), sum(active(r[-1]) for r in normals),
                  sum(r[-1][:31] not in misses for r in normals)]
        require(counts == data["matched"][key])
        vetoes = [any(op(bytes(x[:31]), bytes(x[32:])) and confirm(bytes(x[25:31]), bytes(x[32:]))
                      for x in reviewed) for op in raw]
        require(vetoes == data["veto"][key])
    print("verified", len(programs), "programs and", len(history), "previous observations", flush=True)


def verify(root, archive, workers):
    data = json.loads(RESULT.read_text(encoding="utf-8"))
    previous = json.loads(PREVIOUS.read_text(encoding="utf-8"))
    history = []
    for name in SITES:
        expected = data["history"][name]
        source = collect(archive, name, expected, previous["hashes"], None)
        stream = ((t, c, x, y, b) for t, _, c, x, y, b, _ in source)
        print(name, check_rows(timeline(stream), data, expected, records=source, capture=history), flush=True)
    records = read(root, workers)

    def phase(row):
        return "history" if row[0] <= START else "later" if row[0] < 19 * DAY else "next_day" if row[0] < 20 * DAY else "retention"

    by_period = groupby(timeline(records), key=phase)
    name, stream = next(by_period)
    require(name == "history")
    verify_selection(data, training_rows(records, stream), history)
    remaining = set(data["panels"])
    for name, stream in by_period:
        remaining.remove(name)
        print(name, check_rows(stream, data, data["panels"][name]), flush=True)
    require(not remaining)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="directory containing sr-bh.csv")
    parser.add_argument("archive", type=Path, help="AIT-LDS-v1_0.zip")
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=3)
    args = parser.parse_args()
    verify(args.root, args.archive, args.workers)
