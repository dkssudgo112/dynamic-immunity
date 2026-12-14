"""Separate retrospective test of co-occurring enterprise event sources."""

from __future__ import annotations

import argparse
import json
import subprocess
from collections import Counter, deque
from itertools import groupby
from math import log2
from pathlib import Path
from tempfile import TemporaryDirectory

from auth_study import panels, rank
from download import fetch
from flow_independent import check, load
from shift_study import HERE, REFERENCE, confidence, report


def build(root):
    for name in ("dns", "flows", "proc", "auth"):
        fetch(root, name)
    dest = root / "joined.tsv"
    check(not dest.exists() and not dest.is_symlink())
    with TemporaryDirectory(dir=root) as temp:
        command = Path(temp) / "join"
        subprocess.run(
            [
                "c++",
                "-std=c++17",
                "-O3",
                str(HERE / "join_counts.cpp"),
                "-lz",
                "-o",
                str(command),
            ],
            check=True,
        )
        receipt = subprocess.check_output(
            [str(command), str(root / "source"), str(dest)], text=True
        )
    fields = list(map(int, receipt.split()))
    check(len(fields) == 7)
    print("Original volumes", fields, flush=True)
    (root / "joined-counts.json").write_text(json.dumps(fields))


def read_context(path):
    with path.open() as src:

        def stream():
            for line in src:
                t, k, *bins = map(int, line.split())
                check(len(bins) == 8 and min(bins) >= 0)
                yield t, k, bins

        for t, group in groupby(stream(), key=lambda r: r[0]):
            result = {}
            for _, key, values in group:
                check(key not in result)
                result[key] = values
            yield t, result


def analyze(root):
    shifts = load(HERE / "results.json")
    chosen = shifts["winner"]
    sequence = (
        shifts["development"][chosen]["allocation"]
        + shifts["orders"]["rarity"][chosen]["allocation"]
        + shifts["no_marks_work_only"][chosen]["allocation"]
    )
    counts = load(root / "joined-counts.json")
    history = deque()
    h = [Counter() for _ in range(8)]
    stream = iter(read_context(root / "joined.tsv"))
    output = []
    totals = [0] * 8
    exposed = Counter()
    for phase in ("dev", "audit"):
        data, receipt = panels(root, phase)
        check(
            receipt
            == (
                load(REFERENCE / "frozen.json")["development"]
                if phase == "dev"
                else load(REFERENCE / "audit.json")["audit"]
            )
        )
        for t, rows, labels in data:
            when, signals = next(stream)
            check(t == when == len(output) and len(signals) == len(rows))
            base = rank(rows, None)
            other = []
            for user, score, features, key in rows:
                original = signals[user]
                check(min(255, sum(original)) == features[4])
                values = tuple(min(x, 255) for x in original)
                for i, n in enumerate(original):
                    totals[i] += n
                for bit in (1, 2, 4):
                    exposed[bit] += int(
                        any(n and bit & i for i, n in enumerate(original))
                    )
                weight = sum(
                    round(10000 * log2(1 + hist[v]))
                    for v, hist in zip(values, h, strict=True)
                )
                other.append((score - weight, key, user, values))
            # Advance strictly after scoring. The same auth bins and tie keys are used.
            part = [Counter(col) for col in zip(*(r[3] for r in other), strict=True)]
            for v, c in zip(h, part, strict=True):
                v.update(c)
            history.append(part)
            if len(history) > 21:
                for v, c in zip(h, history.popleft(), strict=True):
                    v.subtract(c)
            other.sort(key=lambda r: (-r[0], r[1]))
            keys = {
                "rarity": [r[2] for r in base[:20]],
                "joined": [r[2] for r in other[:20]],
            }
            output.append((t, keys, {"fixed": 10, "selected": sequence[t]}, labels))
        del data
    check(
        len(output) == 174 and next(stream, None) is None and sum(totals) == counts[2]
    )
    results = {}
    for name, quota in (("fixed", "fixed"), ("selected", chosen)):
        a = report(output[30:90], "rarity", name)
        b = report(output[30:90], "joined", name)
        check(a["review_hash"] == shifts["orders"]["rarity"][quota]["review_hash"])

        def found(order, name=name):
            return {
                (t, k)
                for t, ranks, schedule, y in output[30:90]
                for k in ranks[order][: schedule[name]]
                if k in y
            }

        prior = found("rarity")
        after = found("joined")
        check(len(prior) == a["hit"] and len(after) == b["hit"])
        results[name] = {
            "quota_rule": quota,
            "original": a,
            "additional_features": b,
            "gained": len(after - prior),
            "lost": len(prior - after),
            "change": confidence(a["daily"], b["daily"]),
        }
        print(
            name,
            quota,
            a["hit"],
            b["hit"],
            len(after - prior),
            len(prior - after),
            flush=True,
        )
    return {
        "inputs": dict(
            zip(
                (
                    "authentication",
                    "used",
                    "relationships",
                    "account_shifts",
                    "dns",
                    "flows",
                    "processes",
                ),
                counts,
                strict=True,
            )
        ),
        "shift_presence": {
            "dns": exposed[1],
            "flows": exposed[2],
            "processes": exposed[4],
        },
        "relationship_counts": totals,
        "comparison": results,
        "policy_changed": False,
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("root", type=Path)
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    if args.build:
        build(args.root)
    else:
        result = analyze(args.root)
        path = HERE / "context.json"
        if args.verify:
            check(load(path) == result)
        else:
            with path.open("x") as f:
                json.dump(result, f, indent=2, sort_keys=True)
                f.write("\n")
