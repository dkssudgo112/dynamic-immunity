"""Predict at most one earlier cross-detector parent per alert. No label access during ranking."""

from __future__ import annotations

import argparse
import json
from collections import defaultdict, deque
from pathlib import Path

from guide import HASH, collapse, database, require

from dynamic_immunity.control.long_cases import DAY, HORIZON, LIMIT, Profile, features
from dynamic_immunity.control.model import WINDOW


def anchor_groups(values):
    return tuple(frozenset(ids or ()) for ids in values)


def relation(left, right):
    if any(a and b and a.isdisjoint(b) for a, b in zip(left[:3], right[:3])):
        return ""
    shared = [not a.isdisjoint(b) for a, b in zip(left, right)]
    signals = [any(shared[:3]), *shared[3:]]
    if sum(signals) > 1:
        return "multiple"
    return next((name for name, ok in zip(("actor", "device", "mail", "file"), signals) if ok), "")


def candidates(index, at, detector, category, groups):
    found = {}
    for i, values in enumerate(groups):
        for v in values:
            recents = index[i, v]
            while recents and at - recents[0][0] > HORIZON:
                recents.popleft()
            if len(recents) > LIMIT:
                continue
            for ts, prior, old_detector, cat, anchors in reversed(recents):
                if ts < at and detector != old_detector and prior not in found:
                    match = relation(anchors, groups)
                    if match:
                        found[prior] = (at - ts, match, (cat, category, old_detector, detector))
                        if len(found) > LIMIT:
                            return []
    return sorted(
        (delta, prior, features(kind, delta, len(found), same)) for prior, (delta, kind, same) in found.items()
    )


def stream(db, part):
    cursor = db.execute(f"""SELECT org,t,alert,detector,cat,account,sid,upn,device,mail,filehash,inc
                       FROM alerts_{part} ORDER BY org,t,alert""")
    org = None
    while batch := cursor.fetchmany(4096):
        for tenant, at, alert, detector, category, *rest in batch:
            if org != tenant:
                org, index, labels = tenant, defaultdict(lambda: deque(maxlen=LIMIT + 1)), {}
            groups = anchor_groups(rest[:-1])
            pairs = candidates(index, at, detector, category, groups)
            # Only training/evaluation downstream uses retrospective incident assignments.
            yield org, rest[-1], pairs, labels
            labels[alert] = rest[-1]
            for i, values in enumerate(groups):
                for v in values:
                    index[i, v].append((at, alert, detector, category, groups))


class Score:
    def __init__(self):
        self.totals = [0, 0]
        self.long = [0, 0]
        self.cases = set()
        self.days = set()

    def add(self, link, org, incident, labels):
        if not link:
            return
        delta, prior, _ = link
        correct = labels[prior] == incident
        self.totals[int(correct)] += 1
        if correct:
            self.cases.add((org, incident))
        if delta >= DAY:
            self.long[int(correct)] += 1
            if correct:
                self.days.add((org, incident))

    def result(self):
        return {
            "same": self.totals[1],
            "different": self.totals[0],
            "incidents": len(self.cases),
            "multiday_same": self.long[1],
            "multiday_different": self.long[0],
            "multiday_incidents": len(self.days),
        }


def run(root, folds):
    model, coarse = Profile(), Profile()

    def simpler(key):
        return (*key[:3], int(key[-1][0] == key[-1][1]))

    db = database(root)
    train_pairs = 0
    for _, inc, links, labels in stream(db, "Train"):
        for _, prior, key in links:
            model.observe(key, labels[prior] == inc)
            coarse.observe(simpler(key), labels[prior] == inc)
            train_pairs += 1
    print("training pairs", train_pairs, flush=True)
    scores = {k: Score() for k in ("five_minutes", "fortnight", "coarse", "coarse_priority", "learned", "priority")}
    possible = set()
    for org, inc, links, labels in stream(db, "Test"):
        if not links:
            continue
        ranking = [(model.estimate(key)[0], -dt, -pid, (dt, pid, key)) for dt, pid, key in links]
        probability, _, _, selected = max(ranking)
        rough, _, _, first = max(
            (coarse.estimate(simpler(key))[0], -dt, -pid, (dt, pid, key)) for dt, pid, key in links
        )
        choices = {
            "five_minutes": links[0] if links[0][0] <= WINDOW else None,
            "fortnight": links[0],
            "coarse": first,
            "coarse_priority": first if rough >= 0.90 else None,
            "learned": selected,
            "priority": selected if probability >= 0.90 else None,
        }
        for k, pair in choices.items():
            scores[k].add(pair, org, inc, labels)
        if any(dt >= DAY and labels[prior] == inc for dt, prior, _ in links):
            possible.add((org, inc))
    db.close()
    require(sum(n for _, n in (v for key, v in model.counts.items() if len(key) == 4)) == train_pairs)
    return {
        "dataset_sha256": HASH,
        "folds": folds,
        "training_pairs": train_pairs,
        "reachable_multiday": len(possible),
        "results": {k: s.result() for k, s in scores.items()},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = run(args.root, collapse(args.root))
    args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(result)
