"""Predeclared evaluation across later external corpora. No model calls or threshold fitting."""

from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path

from dynamic_immunity.control.flow_review import ARMS, FIELDS, CARD_WINDOWS, study
from dynamic_immunity.control.flow_timeline import FirstHit, PeerHistory, rule
from context_study import ROOT, TURNS, load, simple
from netflow_fetch import NAMES, check
from flow_prepare import write, digest

ORDER = (*ARMS, "control", *(f"turn{t}" for t in range(1, TURNS + 1)))


def scorers(state):
    basis = study()
    chosen = []
    for turn in state["turns"]:
        pick = next((p for p in turn["proposals"] if p["name"] == turn["winner"]), None)
        chosen.append((rule(pick["code"]), pick["cut"]) if pick else None)
    check(len(chosen) == TURNS)

    def compare(x):
        initial = basis(x[: len(FIELDS)])
        hit = initial[-1]
        out = [*initial, hit or simple(x) > state["control"]["cut"]]
        for extra in chosen:
            if not hit and extra:
                hit = extra[0](x) > extra[1]
            out.append(hit)
        return tuple(out)

    return compare


def records(path, meta):
    with path.open("rb") as f:
        h = sha256()
        for line in f:
            h.update(line)
            w, a, n, total, x = json.loads(line)
            check(0 <= n <= total and total > 0 and len(x) == len(FIELDS))
            yield w, a, n, total, tuple(x)
        check(h.hexdigest() == meta["sha256"])


class Panel:
    def __init__(self):
        self.time = FirstHit()
        self.metrics = Counter(
            tp=0, fp=0, reviewed=0, cards=0, marked_at_open=0, mixed_hits=0, added_tp=0, added_fp=0, lost_tp=0
        )
        self.expiry = {}
        self.days = {}
        self.checksum = sha256()

    def record(self, w, a, label, mixed, alert, baseline):
        self.time.observe(w, a, label, alert)
        if not alert:
            self.metrics["lost_tp"] += int(baseline and label == "incident")
            return
        self.checksum.update(f"{w}/{a}\n".encode("ascii"))
        positive = label == "incident"
        self.metrics["tp" if positive else "fp"] += 1
        self.metrics["reviewed"] += 1
        self.metrics["mixed_hits"] += int(mixed)
        if not baseline:
            self.metrics["added_tp" if positive else "added_fp"] += 1
        day = self.days.setdefault(str(w // 288), [0, 0])
        day[int(not positive)] += 1
        if self.expiry.get(a, -1) <= w:
            self.metrics["cards"] += 1
            self.metrics["marked_at_open"] += int(positive)
            self.expiry[a] = w + CARD_WINDOWS

    def report(self, counts):
        m = dict(self.metrics)
        return dict(
            m,
            **self.time.report(),
            fn=counts["positive"] - m["tp"],
            tn=counts["normal"] - m["fp"],
            decisions=self.checksum.hexdigest(),
            days=self.days,
        )


def audit(work, name, state):
    meta = load(work / (name + ".json"))
    rows = records(work / (name + ".jsonl"), meta)
    compare = scorers(state)
    history = PeerHistory()
    branches = {k: Panel() for k in ORDER}
    days = {}
    counts = Counter(positive=0, normal=0, mixed=0, source_windows=0)
    for w, items in groupby(rows, key=lambda r: r[0]):
        entries = list(items)
        observations = {a: x for _, a, _, _, x in entries}
        check(len(entries) == len(observations))
        extended = history.extend(w, observations)
        decisions = {a: compare(x) for a, x in extended.items()}
        day = days.setdefault(str(w // 288), [0, 0])
        for _, a, n, total, _ in entries:
            label = "incident" if n else "normal"
            mixed = 0 < n < total
            counts["source_windows"] += 1
            counts["positive" if n else "normal"] += 1
            day[int(not n)] += 1
            counts["mixed"] += int(mixed)
            flags = decisions[a]
            for method, f in zip(branches.values(), flags, strict=True):
                method.record(w, a, label, mixed, f, flags[ARMS.index("combined")])
    check(all(meta.get(k, 0) == counts[k] for k in ("positive", "mixed", "source_windows")))
    results = {k: p.report(counts) for k, p in branches.items()}
    return dict(input=meta, counts=dict(counts), days=days, methods=results, frozen=digest(state))


def assess(panels):
    check(set(panels) == set(NAMES))
    rows = {}
    hits = [0] * (TURNS + 1)
    for name, report in panels.items():
        counts = report["counts"]
        scores = report["methods"]
        old = scores["combined"]
        best = scores[f"turn{TURNS}"]
        for i, key in enumerate(("combined", *(f"turn{t}" for t in range(1, TURNS + 1)))):
            hits[i] += scores[key]["episodes_at_start"]
        rows[name] = dict(
            eligible=bool(counts["positive"] and counts["normal"]),
            early_gain=best["within_two_more_windows"]
            > max(old["within_two_more_windows"], scores["control"]["within_two_more_windows"]),
            normal_budget=1000 * best["added_fp"] <= 5 * counts["normal"],
            workload_budget=100 * (best["reviewed"] - old["reviewed"]) <= 2 * counts["source_windows"],
        )
    rules = {
        key: all(row[key] for row in rows.values()) for key in ("eligible", "normal_budget", "workload_budget")
    }
    rules["three_corpora"] = sum(r["early_gain"] for r in rows.values()) >= 3
    rules["two_improving_turns"] = sum(a < b for a, b in zip(hits, hits[1:])) >= 2
    return dict(
        episodes_at_start=hits,
        per_corpus=rows,
        checks=rules,
        meets_transfer_criteria=all(rules.values()),
        deployment=False,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("dataset", choices=(*NAMES, "all"))
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    frozen = load(ROOT / "frozen.json")
    results = {}
    for name in NAMES if args.dataset == "all" else (args.dataset,):
        rep = audit(args.work, name, frozen)
        key = name + "-review.json"
        if args.verify:
            check(rep == load(ROOT / key))
        else:
            write(args.work / key, rep)
        print(name, rep["counts"], rep["methods"]["combined"]["tp"], rep["methods"]["turn6"]["tp"], flush=True)
        results[name] = rep
    if args.dataset == "all":
        print(assess(results))
