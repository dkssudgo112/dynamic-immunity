"""Offline analysis of quota decisions. All orderings are fixed before assigning labels."""

from __future__ import annotations

import argparse
import json
import random
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path

from auth_fusion import proposals, rescored
from auth_study import all_trials, panels, rank
from flow_independent import arithmetic, check, fingerprint, load

from dynamic_immunity.control.access_allocation import PIN, Allocation, policy, pressure

HERE = Path(__file__).parent
REFERENCE = Path("benchmarks/results/access-review")
LOCKED = Path("src/dynamic_immunity/control/access_allocation.json")
METHODS = ("fixed", "pressure", "ai_1", "ai_2")
ORDERS = ("rarity", "learned", "fused")
TIMETABLES = tuple(q for q in product(range(5, 21), repeat=3) if sum(q) == 30)


def fixed(v):
    return 10


def choices():
    check(sha256(LOCKED.read_bytes().replace(b"\r\n", b"\n")).hexdigest() == PIN)
    answer = load(LOCKED)
    check(answer["author"] == "claude-opus-5-5" and len(answer["proposals"]) == 2)
    return {
        n: Allocation(fn)
        for n, fn in zip(
            METHODS, (fixed, pressure, *map(policy, answer["proposals"])), strict=True
        )
    }


def prepare(root):
    state = load(REFERENCE / "frozen.json")
    pilot = load(REFERENCE / "audit.json")
    challenger = proposals(state)[-1]
    code = next(t["code"] for t in all_trials(state) if t["name"] == challenger)
    locked = load(LOCKED)
    secondary = {
        k: arithmetic(code)
        for k, code in zip(METHODS[2:], locked["proposals"], strict=True)
    }
    allocators = choices()
    evidence = []
    for partition in ("dev", "audit"):
        data, info = panels(root, partition)
        check(info == (state["development"] if partition == "dev" else pilot["audit"]))
        for base, other in zip(data, rescored(data, code), strict=True):
            index, rows, marks = base
            check(index == len(evidence) == other[0])
            orders = [rank(group, None) for group in (rows, other[1], other[2])]
            check(min(map(len, orders)) >= 20)
            quotas = {}
            for k, model in allocators.items():
                n, v = model.plan(index, orders[0])
                if k in secondary:
                    check(model.fn(v) == secondary[k](v))
                quotas[k] = n
            # Store in memory only. No evidence, keys, or account labels in the report.
            keys = {
                name: [r[2] for r in order[:20]]
                for name, order in zip(ORDERS, orders, strict=True)
            }
            evidence.append((index, keys, quotas, marks))
        del data
    check(len(evidence) == 174)
    return evidence


def identity(table):
    return sum(abs(x - 10) for x in table)


def count(row, order, n):
    return len(set(row[1][order][:n]) & row[3])


def days(data):
    check(len(data) % 3 == 0)
    return [data[i : i + 3] for i in range(0, len(data), 3)]


def calendar(data):
    # Use only the original 10-day development period. Days 1-2 are flat for every method.
    def key(t):
        correct = sum(count(r, "rarity", t[r[0] % 3]) for r in data[6:])
        return (-correct, identity(t), t)

    return min(TIMETABLES, key=key)


def table(data, mode):
    return [q[mode] for _, _, q, _ in data]


def report(data, order, method, annotated=True):
    shifts = table(data, method)
    check(
        all(5 <= v <= 20 for v in shifts)
        and all(sum(group) == 30 for group in days(shifts))
    )
    total = []
    actors = set()
    selected = set()
    hashes = sha256()
    fixed_hits = set()
    for (t, ranks, _, marks), n in zip(data, shifts, strict=True):
        batch = ranks[order][:n]
        check(len(batch) == n)
        hashes.update(bytes.fromhex(fingerprint([t, batch])))
        actors.update(batch)
        selected.update((t, k) for k in batch if k in marks)
        fixed_hits.update((t, k) for k in ranks[order][:10] if k in marks)
        total.append(len(set(batch) & marks))
    result = {
        "reviews": sum(shifts),
        "unique_reviewed": len(actors),
        "review_hash": hashes.hexdigest(),
        "peak": max(shifts),
        "minimum": min(shifts),
        "moves": identity(shifts) // 2,
        "allocation": shifts,
        "distribution": {str(k): v for k, v in sorted(Counter(shifts).items())},
    }
    if annotated:
        result.update(
            hit=len(selected),
            gained=len(selected - fixed_hits),
            displaced=len(fixed_hits - selected),
            marked_actors=len({k for t, k in selected}),
            by_shift=total,
            daily=[sum(x) for x in days(total)],
        )
    return result


def upper_bound(data, order):
    optimal = sum(
        max(
            sum(count(row, order, n) for row, n in zip(group, allocation, strict=True))
            for allocation in TIMETABLES
        )
        for group in days(data)
    )
    unrestricted = sum(
        max(
            sum(min(len(row[3]), n) for row, n in zip(group, allocation, strict=True))
            for allocation in TIMETABLES
        )
        for group in days(data)
    )
    return {
        "known_order": optimal,
        "perfect_ranking": unrestricted,
        "fixed_perfect_ranking": sum(min(len(r[3]), 10) for r in data),
        "marked": sum(len(r[3]) for r in data),
    }


def confidence(before, after):
    check(len(before) == len(after) == 20)
    rng = random.Random(593)
    diffs = [y - x for x, y in zip(before, after, strict=True)]
    draws = sorted(sum(rng.choices(diffs, k=20)) for _ in range(2000))
    return {
        "low": draws[49],
        "high": draws[1949],
        "net": sum(diffs),
        "better_days": sum(v > 0 for v in diffs),
        "worse_days": sum(v < 0 for v in diffs),
    }


def score(all_rows):
    dev, active, unmarked = all_rows[:30], all_rows[30:90], all_rows[90:]
    default = calendar(dev)
    for t, _, q, _ in all_rows:
        q["calendar"] = 10 if t < 6 else default[t % 3]
    methods = (*METHODS, "calendar")
    initial = {n: report(dev, "rarity", n) for n in methods}
    order = sorted(METHODS, key=lambda n: (-initial[n]["hit"], initial[n]["moves"]))
    winner = order[0]
    later = {k: {n: report(active, k, n) for n in methods} for k in ORDERS}
    best = {k: upper_bound(active, k) for k in ORDERS}
    reference = load(REFERENCE / "independent.json")
    for k in ORDERS:
        check(later[k]["fixed"]["hit"] == reference[k]["marked_by_budget"]["10"])
        check(
            later[k]["fixed"]["marked_actors"]
            == reference[k]["distinct_marked_found_at_10"]
        )
        check(max(v["hit"] for v in later[k].values()) <= best[k]["known_order"])
    base = later["rarity"]["fixed"]
    candidate = later["rarity"][winner]
    paired = {
        n: confidence(base["daily"], later["rarity"][n]["daily"]) for n in methods
    }
    tests = {
        "work": candidate["reviews"] == base["reviews"] == 600,
        "more_hits": candidate["hit"] > base["hit"],
        "all_periods": all(
            sum(candidate["daily"][i:j]) >= sum(base["daily"][i:j])
            for i, j in ((0, 6), (6, 13), (13, 20))
        ),
        "no_lost_hits": candidate["displaced"] == 0,
        "coverage": candidate["marked_actors"] >= base["marked_actors"],
        "lower_positive": paired[winner]["low"] > 0,
        "other_orders": sum(
            later[k][winner]["hit"] > later[k]["fixed"]["hit"] for k in ORDERS
        )
        >= 2,
    }
    return {
        "development": initial,
        "calendar": list(default),
        "winner": winner,
        "orders": later,
        "capacity": best,
        "changes": paired,
        "no_marks_work_only": {
            n: report(unmarked, "rarity", n, False) for n in methods
        },
        "checks": tests,
        "passed": all(tests.values()),
        "policy_changed": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    result = score(prepare(args.root))
    target = HERE / "results.json"
    if args.verify:
        check(result == load(target))
    else:
        with target.open("x") as out:
            json.dump(result, out, sort_keys=True, indent=2)
            out.write("\n")
    print(result["winner"], result["checks"])
    for k in ORDERS:
        print(
            k,
            [(n, z["hit"], z["displaced"]) for n, z in result["orders"][k].items()],
            result["capacity"][k],
        )
