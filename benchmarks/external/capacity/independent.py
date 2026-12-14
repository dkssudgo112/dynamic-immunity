"""Second implementation of pressure, scoring, daily budgets and choices.
Use Python -S with PYTHONPATH=benchmarks/external on prepared pseudonymous data.
"""

import gzip
import sys
from collections import Counter, defaultdict, deque
from hashlib import sha256
from itertools import groupby
from math import log2
from pathlib import Path

from flow_independent import arithmetic, check, fingerprint, load
from independent_ranking import credit, independent_candidate

HERE = Path(__file__).parent


def middle(nums):
    items = sorted(nums)
    return items[(len(items) - 1) // 2] if items else 0


def allocations(stream):
    choices = {"fixed": [], "pressure": [], "ai_1": [], "ai_2": []}
    formulas = list(
        map(
            arithmetic,
            load(Path("src/dynamic_immunity/control/access_allocation.json"))[
                "proposals"
            ],
        )
    )
    stats = []
    for t, raw in enumerate(stream):
        total = len(raw)
        center = raw[total // 2][0]
        top = raw[total // 10][0]
        measures = [
            max(0, min(1000 * (s - center) // max(top - center, 1), 1000000))
            for s, _ in raw[:200]
        ]
        history = stats[max(0, t - 21) :]
        aligned = history[::-1][2::3]
        pivots = [middle(r[1] for r in h) for h in (history, aligned)]
        past_ranks = [middle(r[j] for r in history) for j in (0, 2)]
        count = [sum(float(s) > a for s in measures) for a in pivots + past_ranks]
        v = [total] + [measures[i] for i in (0, 4, 9, 14, 19, 29)] + pivots
        v.append(middle(abs(r[1] - pivots[0]) for r in history))
        v.extend(count)
        v.extend([middle(r[-1] for r in h) for h in (history, aligned)])
        v.extend(
            [sum(vec[j] != 0 for _, vec in raw[:20]) for j in (6, 10, 11, 18, 5, 13)]
        )
        v.append(len(history))
        for mode, out in choices.items():
            used = sum(out[3 * (t // 3) :])
            left = 30 - used
            wait = 2 - t % 3
            request = 10
            if not wait:
                request = left
            elif t >= 6:
                if mode.startswith("ai_"):
                    request = formulas[int(mode[-1]) - 1]((left, wait, *v, out[-1]))
                elif mode == "pressure":
                    request = left * count[0] // (10 * wait + count[0])
            out.append(min(20, left - 5 * wait, max(5, request, left - 20 * wait)))
        stats.append((measures[4], measures[9], measures[19], total))
    return choices


def seals(rows, alloc, n, lo, hi, truth):
    x = sha256()
    y = set()
    actors = set()
    for t in range(lo, hi):
        picked = rows[t][: alloc[t]]
        x.update(bytes.fromhex(fingerprint([t, picked])))
        actors.update(picked)
        y.update((t, a) for a in picked if a in truth[t])
    check(x.hexdigest() == n["review_hash"] and n["unique_reviewed"] == len(actors))
    check(alloc[lo:hi] == n["allocation"])
    check(all(sum(alloc[i : i + 3]) == 30 for i in range(lo, hi, 3)))
    if hi <= 90:
        check(len(y) == n["hit"] and len({a for _, a in y}) == n["marked_actors"])
    return y


def join_table(path):
    with path.open() as f:
        items = (list(map(int, line.split())) for line in f)
        for t, g in groupby(items, key=lambda z: z[0]):
            yield t, {z[1]: z[2:] for z in g}


def verify(root, extra):
    report = load(HERE / "results.json")
    folder = root / "replay"
    lookup = {
        label: int(key)
        for label, key in (
            line.split() for line in (folder / "accounts.tsv").read_text().splitlines()
        )
    }
    truth = defaultdict(set)
    with gzip.open(root / "source/redteam.txt.gz", "rt") as f:
        for line in f:
            t, u, _, _ = line.strip().split(",")
            truth[(int(t) - 1) // 28800].add(lookup.get(u, u))
    tables = defaultdict(list)
    history = deque()
    hist = [Counter() for _ in range(40 if extra else 32)]
    joined = join_table(root / "joined.tsv") if extra else None

    def stream():
        for t in range(174):
            group = "dev" if t < 30 else "audit"
            rows = load(folder / group / f"{t}.json")
            if extra:
                n, context = next(joined)
                check(t == n)
            encoded = {}
            weights = [
                {x: round(10000 * log2(1 + count)) for x, count in h.items() if count}
                for h in hist
            ]
            rarity = {}
            learned = {}
            ties = {}
            added = {}
            for uid, earlier, x in rows:
                ties[uid] = sha256(f"{t}/{uid}".encode()).digest()
                if extra:
                    x = x + [min(255, z) for z in context[uid]]
                encoded[uid] = x
                bits = [h.get(v, 0) for h, v in zip(weights, x, strict=True)]
                check(-sum(bits[:32]) == earlier)
                rarity[uid] = earlier
                learned[uid] = independent_candidate(x)
                if extra:
                    added[uid] = -sum(bits)
            left, right = credit(rarity), credit(learned)
            combined = {a: left[a] + right[a] for a in left}
            for name, scores in (
                ("rarity", rarity),
                ("learned", learned),
                ("fused", combined),
                ("joined", added),
            ):
                if not scores:
                    continue
                ranking = sorted(scores, key=lambda a: (-scores[a], ties[a]))
                tables[name].append(ranking[:20])
                if name == "rarity":
                    view = [(scores[a], encoded[a]) for a in ranking]
            yield view
            step = list(map(Counter, zip(*encoded.values(), strict=True)))
            history.append(step)
            for h, c in zip(hist, step, strict=True):
                h.update(c)
            if len(history) > 21:
                for h, c in zip(hist, history.popleft(), strict=True):
                    h.subtract(c)

    schedules = allocations(stream())
    calendar = report["calendar"]
    schedules["calendar"] = [10] * 6 + calendar * 56
    count = 0
    for name, values in schedules.items():
        seals(tables["rarity"], values, report["development"][name], 0, 30, truth)
        seals(
            tables["rarity"], values, report["no_marks_work_only"][name], 90, 174, truth
        )
        count += 2
        for k in ("rarity", "learned", "fused"):
            seals(tables[k], values, report["orders"][k][name], 30, 90, truth)
            count += 1
    if extra:
        combined = load(HERE / "context.json")["comparison"]
        for entry in combined.values():
            selected = schedules[entry["quota_rule"]]
            old = seals(tables["rarity"], selected, entry["original"], 30, 90, truth)
            new = seals(
                tables["joined"], selected, entry["additional_features"], 30, 90, truth
            )
            check(entry["gained"] == len(new - old) and entry["lost"] == len(old - new))
            count += 1
    print("Independent order hashes checked", count, "shifts", len(tables["rarity"]))


if __name__ == "__main__":
    verify(Path(sys.argv[1]), "--joined" in sys.argv[2:])
