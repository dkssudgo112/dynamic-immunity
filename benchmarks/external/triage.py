"""Retrospective cross-organization prioritization. Scores never change decisions."""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict, deque
from pathlib import Path

from guide import ANCHORS, HASH, database, require

from dynamic_immunity.control.long_cases import HORIZON, LIMIT, Triage


def records(db, part, where):
    require(part in ("Train", "Test"))
    cursor = db.execute(f"""SELECT org,t,alert,detector,cat,{",".join(ANCHORS)},inc,verdict
        FROM alerts_{part} WHERE {where} ORDER BY org,t,alert""")
    last = None
    while batch := cursor.fetchmany(4096):
        for org, t, alert, detector, category, *fields in batch:
            if org != last:
                last, index, cases = org, defaultdict(lambda: deque(maxlen=LIMIT + 1)), set()
            inc, verdict = fields[-2:]
            # Keep the nearest strictly earlier, different detector, sharing an account.
            # Multiple identities and crowded anchors abstain. Same-time alerts never see each other.
            actors = fields[:3]
            anchors = [(i, row[0]) for i, row in enumerate(actors) if row and len(row) == 1]
            history = None
            if all(len(v or []) <= 1 for v in actors):
                for k in anchors:
                    prior = index[k]
                    while prior and t - prior[0][0] > HORIZON:
                        prior.popleft()
                    if len(prior) > LIMIT:
                        continue
                    for ts, prev, identities in reversed(prior):
                        if (
                            ts >= t
                            or prev == detector
                            or any(a and b and a != b for a, b in zip(actors, identities))
                        ):
                            continue
                        if not history or ts > history[0]:
                            history = (ts, prev)
                        break
                for k in anchors:
                    index[k].append((t, detector, actors))
            keys = list(
                Triage.keys(category, detector, *((history[1], t - history[0], "actor") if history else ()))
            )
            yield keys, verdict == "TruePositive", inc not in cases
            cases.add(inc)


def threshold(rows):
    pos, neg = sum(rows[1].values()), sum(rows[0].values())
    require(pos and neg)
    tp, fp, best = 0, 0, (0, 10001)
    for point in sorted(set(rows[0]) | set(rows[1]), reverse=True):
        tp += rows[1][point]
        fp += rows[0][point]
        best = max(best, (tp * neg - fp * pos, point))
    return best[1]


def scores(model, keys):
    return {
        name: round(10000 * model.rate(sequence)[0])
        for name, sequence in (("category", keys[:2]), ("detector", keys[:3]), ("history", keys))
    }


def auc(table):
    positives, negatives = table[1], table[0]
    total = sum(positives.values()) * sum(negatives.values())
    wins = below = 0
    for value in sorted(set(positives) | set(negatives)):
        wins += positives[value] * (2 * below + negatives[value])
        below += negatives[value]
    return round(wins / (2 * total), 6)


def run(root):
    db = database(root)
    model = Triage()
    sizes = Counter()
    for keys, y, _ in records(db, "Train", "org%5 IN (1,2,3)"):
        model.learn(keys, y)
        sizes["fit"] += 1
    dev = defaultdict(lambda: [Counter(), Counter()])
    for keys, y, _ in records(db, "Train", "org%5=4"):
        for k, v in scores(model, keys).items():
            dev[k][int(y)][v] += 1
        sizes["dev"] += 1
    cut = {name: threshold(table) for name, table in dev.items()}
    cut["same_threshold"] = cut["detector"]
    cut["fallback"] = 0
    panels = defaultdict(lambda: defaultdict(lambda: dict(tp=0, fp=0, tn=0, fn=0)))
    curves = defaultdict(lambda: defaultdict(lambda: [Counter(), Counter()]))
    for keys, y, first in records(db, "Test", "org%5=0"):
        sizes["test"] += 1
        values = scores(model, keys)
        values["same_threshold"] = values["history"]
        # Separate operating points. Keep the single-alert baseline on sparse histories.
        enough = len(keys) > 3 and model.cells.get(keys[3], (0, 0))[1] >= 12
        strategy = "history" if enough else "detector"
        values["fallback"] = values[strategy] - cut[strategy]
        for k, v in values.items():
            outcome = ("tp" if y else "fp") if v >= cut[k] else ("fn" if y else "tn")
            groups = ["all"]
            if first:
                groups.append("first_per_incident")
            if keys[2] not in model.cells:
                groups.append("unseen_detector")
            for panel in groups:
                panels[panel][k][outcome] += 1
                curves[panel][k][int(y)][v] += 1
    db.close()
    return {
        "sha256": HASH,
        "counts": dict(sizes),
        "threshold_per_10000": cut,
        "panels": panels,
        "auc": {p: {name: auc(table) for name, table in kinds.items()} for p, kinds in curves.items()},
    }


if __name__ == "__main__":
    path = Path(sys.argv[2])
    result = run(Path(sys.argv[1]))
    path.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(result["counts"], result["threshold_per_10000"])
    for panel, scores_by_kind in result["panels"].items():
        for name, r in scores_by_kind.items():
            tpr = r["tp"] / (r["tp"] + r["fn"])
            fpr = r["fp"] / (r["fp"] + r["tn"])
            print(panel, name, "TPR/FPR/balanced", *(round(v, 4) for v in (tpr, fpr, (1 + tpr - fpr) / 2)))
