"""Rebuild the directional review comparison from the original, locally supplied records."""
from __future__ import annotations

import argparse
import json
from concurrent.futures import ProcessPoolExecutor
from itertools import groupby
from pathlib import Path

import ait_history
import ait_review
from dynamic_immunity.immune import review_gate as learner
from dynamic_immunity.immune.program import Program
from dynamic_immunity.innate.web_profile import require
from mixed_trace import DAY, START, read, timeline, training_rows
from review_gate import CUT, RESULT as PRIOR, build_filter, check_rows, inputs

RESULT = PRIOR.with_name("review-direction.json")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def check_choices(data):
    """Replay fixed, revised, same-parent, isolated and earlier selection on identical offers."""
    offers, scores, arms = data["programs"], data["metrics"], data["arms"]
    require(set(offers) == set(scores))
    require(set(data["chosen"]) == set(arms.values()) - {"open"})
    require(all(data["chosen"][k] == offers[k] for k in data["chosen"]))
    require(len(data["steps"]) == 4 and len(data["authors"]) == 7)
    require(sum(a["usage"]["calls"] for a in data["authors"]) == 7)

    def select(names, old, rank, legacy=False):
        op = Program(rank, "rank")
        result, best = old, (0, 0, 0)
        metrics = learner.METRICS if legacy else learner.METRICS + learner.DIRECTIONS
        for key in ([old] if old else []) + names:
            row = scores[key]["legacy" if legacy else "direction"]
            if not row["eligible"]:
                continue
            v = row["values"]
            value, = op.run(tuple(min(255, v[m]) for m in metrics), fuel=1800).value
            current = value, v["dev_gain"], v["dev_categories"]
            if value and current > best:
                result, best = key, current
        return result

    fixed = data["fixed_rank"]
    base = select(["restored", "regular", "repeat"], None, fixed)
    require(base == arms["nonai"])
    status = dict(fixed=base, revised=base, fixed_own=base, revised_own=base,
                  only_fixed=None, only_revised=None, legacy=arms["previous_fixed"])
    seen = {offers[k] for k in ("pace", "old_ai", "first", "blanket", "regular", "repeat", "restored")}
    next_rank = fixed
    for i, step in enumerate(data["steps"], 1):
        require(status == step["old"] and step["generation"] == i and step["rank"] == next_rank)
        authors = data["authors"][:1] if i == 1 else data["authors"][2 * i - 3:2 * i - 1]
        require([a["name"] for a in authors] == (["seed"] if i == 1 else [f"{i-1}f", f"{i-1}r"]))
        require(len({a["common"] for a in authors}) == 1)
        expected = all("failure" not in a and a["usage"]["calls"] == 1 for a in authors)
        require(expected == step["accepted"])
        pool = []
        if expected:
            for a in authors:
                for n in range(1, 5 if i == 1 else 3):
                    name = a["name"] + str(n)
                    if offers[name] not in seen:
                        pool.append(name)
                    seen.add(offers[name])
            next_rank = authors[-1]["next_rank"]
        require(pool == step["pool"])
        require(select(pool, status["revised"], fixed) == step["same_parent"] == arms["same" + str(i)])
        for k in status:
            candidates = pool
            if i > 1 and k.endswith("_own"):
                candidates = [name for name in pool if name[1] == k[0]]
            rank = data["legacy_rank"] if k == "legacy" else step["rank"] if "revised" in k else fixed
            status[k] = select(candidates, status[k], rank, k == "legacy")
            require(status[k] == arms[k + str(i)])
        require(status == step["selected"])
    require(all(arms[k] == v for k, v in status.items()) and arms["first_ai"] == arms["only_fixed1"])


def check_training(data, original, history):
    fit, dev, flags, _, hidden, normals, incidents = original
    before = [(CUT * bit,) for bit in flags]
    rules = inputs(data)
    earlier = learner.Study(rules, fit, dev, before, history=history)
    current = learner.Study(rules, fit, dev, before, history=history, directional=True)
    require(len(history) == 956 and sum(y == 0 for y, _ in history) == 34)
    require(sum(y is None for y, _ in history) == 922)
    decisions = set()
    for name, code in data["programs"].items():
        require(earlier.assess(code) == data["metrics"][name]["legacy"])
        result = current.assess(code)
        require(result == data["metrics"][name]["direction"])
        op = build_filter(code)
        # Reconstruct the direction of the effect without the confirmation wrapper.
        changes = [0] * 8
        actual = bytearray()
        for part, label, x in current.evidence:
            votes, ages = bytes(x[25:31]), bytes(x[32:])
            full, empty = op(votes, ages), op(bytes(6), ages)
            keep = full or (empty and not any(votes[2:4]))
            actual.append(keep)
            changes[0] += part == "dev" and label == 1 and not keep
            changes[1] += label == 1 and keep and not empty
            changes[2] += label == 0 and not keep and empty
            changes[3] += label == 1 and not keep and empty
            changes[4] += label == 0 and keep and not empty
            changes[5] += label is None and keep != empty
            changes[6] += keep and not full
            changes[7] += part == "fit" and label == 1 and not keep
        require(changes == [result["values"][k] for k in learner.DIRECTIONS])
        if result["eligible"]:
            decisions.add(bytes(actual))
    from dynamic_immunity.immune.observation_trace import detector

    for name in data["matched"]:
        key = name.removesuffix("-unprotected")
        extra = {"directional": True} if key == name else {}
        ops = [detector(dict(r, confirm=data["chosen"][key], **extra)) for r in rules]
        require([any(op(x) for x in hidden) for op in ops] == data["veto"][name])
        missed = [r for r in incidents if not any(op(r[-1]) for op in ops)]
        keys = {r[-1][:31] for r in missed}
        require([len(incidents) - len(missed), sum(any(op(r[-1]) for op in ops) for r in normals),
                 sum(r[-1][:31] not in keys for r in normals)] == data["matched"][name]["observed"])
    print("verified programs", len(data["programs"]), "distinct eligible decisions", len(decisions), flush=True)


def site(job):
    name, directory, tools, historical = job
    data = load(RESULT)
    prior = load(ait_review.RESULT if historical else ait_history.RESULT)
    target = data["history" if historical else "regression"][name]
    archive = directory if historical else directory / (name + "_no-pcaps.zip")
    reader = ait_review.entries if historical else ait_history.entries
    rows = ait_review.collect(archive, name, target, prior["hashes"], tools, reader=reader)
    evidence = [] if historical else None
    stream = ((t, c, x, y, b) for t, _, c, x, y, b, _ in rows)
    totals = check_rows(timeline(stream), data, target, records=rows, capture=evidence,
                        with_waf=bool(tools), directional=True)
    return name, totals, evidence


def verify(root, archive, directory, tools, workers):
    data = load(RESULT)
    check_choices(data)
    jobs = [(s, archive, tools, True) for s in ait_review.SITES]
    jobs.extend((s, directory, tools, False) for s in ait_history.SITES)
    history = []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for name, totals, captured in pool.map(site, jobs):
            print(name, totals, "including Coraza" if tools else "without Coraza", flush=True)
            history.extend(captured or [])
    records = read(root, workers)

    def phase(row):
        if row[0] <= START:
            return "history"
        return "later" if row[0] < 19 * DAY else "next_day" if row[0] < 20 * DAY else "retention"

    groups = groupby(timeline(records), key=phase)
    name, stream = next(groups)
    require(name == "history")
    check_training(data, training_rows(records, stream), history)
    remaining = set(data["panels"])
    for name, stream in groups:
        remaining.remove(name)
        print(name, check_rows(stream, data, data["panels"][name], directional=True), flush=True)
    require(not remaining)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--coraza", nargs=3, type=Path, metavar=("BINARY", "CONFIG", "CRS"))
    parser.add_argument("--workers", type=int, choices=range(1, 5), default=3)
    args = parser.parse_args()
    tools = [p.resolve() for p in args.coraza] if args.coraza else None
    verify(args.root, args.archive, args.directory, tools, args.workers)
