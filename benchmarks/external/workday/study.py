"""Select daily investigations in development. Freeze each decision before later grading."""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from corpus import ROOT, data, save
from flow_independent import check, fingerprint, load
from grade import Labels, interval, release
from vector import Panel

from dynamic_immunity.control.workday import CONTROLS, supplement

TURNS = 6
DEPTH = (1, 5, 10)


def fill(left, right):
    return {t: supplement(q, right[t]) for t, q in left.items()}


def generated(state):
    return {
        f"g{i}_{j}": code
        for i, row in enumerate(state["turns"], 1)
        for j, code in enumerate(row["proposals"], 1)
    }


def merit(entry):
    v = entry["10"]
    return (v["incidents"], v["hits"], v["first_day"])


class Experiment:
    def __init__(self, work, phase):
        self.phase = phase
        self.info, rows = data(work, release(phase), phase == "development")
        self.start, self.stop = interval(phase, self.info["days"])
        self.panel = Panel(rows)
        self.days = [t for t, _ in self.panel.spans if self.start <= t < self.stop]
        self.counts = {t: sl.stop - sl.start for t, sl in self.panel.spans}
        self.controls = {
            k: self.panel.order(scores) for k, scores in self.panel.controls().items()
        }
        check(tuple(self.controls) == CONTROLS)
        self.labels = Labels(work, phase)
        self.marked = defaultdict(set)
        for day, u in self.labels.targets:
            self.marked[day].add(u)
        self.eligible = {}
        for t, sl in self.panel.spans:
            if self.marked[t]:
                for j, u in enumerate(self.panel.user[sl]):
                    if int(u) in self.marked[t]:
                        self.eligible[t, int(u)] = sl.start + j
        self.arms = dict(self.controls)
        self.scores = {}
        self.frames = {}
        self.base = None

    def evidence(self, order, k, *, depths=None):
        chosen = [(t, int(self.panel.user[i])) for t in self.days for i in order[t][:k]]
        required = (
            {t: min(self.counts[t], k) for t in self.days} if depths is None else depths
        )
        check(
            all(
                len(order[t][:k]) == required[t] <= min(self.counts[t], k)
                for t in self.days
            )
        )
        check(len(set(chosen)) == len(chosen) == sum(required.values()))
        positives = {z for z in chosen if self.labels.cases.get(z)}
        found = {}
        for z in sorted(positives):
            for incident in self.labels.cases[z]:
                found.setdefault(incident, z[0])
        first = self.labels.first
        delay = sorted(t - first[i] for i, t in found.items())
        new = set(found) - self.labels.previous
        return {
            "slots": len(chosen),
            "actors": len({a for _, a in chosen}),
            "positive_actors": len({a for _, a in positives}),
            "hits": len(positives),
            "incidents": len(found),
            "new_incidents": len(new),
            "first_day": delay.count(0),
            "delay_median_low": delay[(len(delay) - 1) // 2] if delay else None,
            "order": fingerprint(chosen),
            "matched": fingerprint(sorted(positives)),
            "reached": fingerprint(sorted(found.items())),
        }, (positives, found)

    def score(self, key, order):
        self.arms[key] = order
        self.scores[key] = {}
        for k in DEPTH:
            row, frame = self.evidence(order, k)
            self.scores[key][str(k)] = row
            if k == 10:
                self.frames[key] = frame

    def initialize(self, base=None):
        for k in self.controls:
            self.score(k, self.controls[k])
        if self.phase == "development":
            self.base = max(self.controls, key=lambda k: merit(self.scores[k]))
        else:
            check(base in CONTROLS)
            self.base = base
        for name, order in self.controls.items():
            if name != self.base:
                self.score("plus_" + name, fill(self.controls[self.base], order))

    def add(self, key, code):
        order = self.panel.order(self.panel.author(code))
        self.score(key, order)
        self.score("plus_" + key, fill(self.controls[self.base], order))

    def receipt(self):
        return {
            "start": self.start,
            "stop": self.stop,
            "truth": self.labels.meta,
            "cases": len(self.labels.first),
            "previous": len(self.labels.previous),
            "targets": len(self.labels.targets),
            "eligible": len(self.eligible),
            "dates": len(self.days),
            "slots": sum(min(10, self.counts[t]) for t in self.days),
            "accounts_days": sum(self.counts[t] for t in self.days),
        }

    def means(self, key):
        selected = {i for t in self.days for i in self.arms[key][t]}
        valid = {i for key, i in self.eligible.items() if self.labels.cases.get(key)}
        groups = {
            "hit": selected & valid,
            "other": selected - valid,
            "miss": valid - selected,
        }
        result = {}
        for tag, idx in groups.items():
            if len(idx) >= 8:
                pick = sorted(idx)
                # Aggregates only. Never transmit a row, identifier or date.
                result[tag] = [
                    len(pick),
                    *[
                        int(a[pick].clip(0, 1023).sum() * 10 // len(pick))
                        for a in self.panel.base
                    ],
                    *[
                        int((a[pick] > 0).sum() * 100 // len(pick))
                        for a in self.panel.base[:16]
                    ],
                ]
        return result


def packet(state):
    codes = generated(state)
    lead = state["leaders"][-1]
    active = lead.removeprefix("plus_")
    authors = state["authored"][-1:]
    retained = dict.fromkeys([active, *authors, *list(codes)[-2:]])
    receipt = state["development"]
    return {
        "turn": len(state["turns"]) + 1,
        "lead": lead,
        "anchor": state["anchor"],
        "eligible": [
            receipt[k] for k in ("accounts_days", "dates", "slots", "targets", "cases")
        ],
        "comparisons": {
            k: [*merit(row), row["10"]["positive_actors"], row["5"]["hits"]]
            for k, row in state["scores"].items()
        },
        "evidence": state["diagnosis"][-1],
        "past": {k: codes[k] for k in retained if k in codes},
    }


def start(exp):
    exp.initialize()
    lead = max(exp.scores, key=lambda k: merit(exp.scores[k]))
    print("fixed", exp.base, lead, merit(exp.scores[lead]), flush=True)
    return {
        "development": exp.receipt(),
        "turns": [],
        "leaders": [lead],
        "anchor": exp.base,
        "authored": [],
        "scores": dict(exp.scores),
        "diagnosis": [{"lead": exp.means(lead)}],
    }


def add(exp, state, turn):
    check(turn["request"] == fingerprint(packet(state)) and turn["author"] == "gpt-5.5")
    check(turn["usage"]["calls"] == 1 and turn["usage"]["estimated_calls"] == 0)
    n = len(state["turns"]) + 1
    check(n <= TURNS and 1 <= len(turn["proposals"]) <= 2)
    old = state["leaders"][-1]
    newest = []
    names = []
    for j, code in enumerate(turn["proposals"], 1):
        key = f"g{n}_{j}"
        exp.add(key, code)
        names.append(key)
        for option in (key, "plus_" + key):
            newest.append(option)
            state["scores"][option] = exp.scores[option]
    points = lambda k: merit(state["scores"][k])
    accepted = [
        k
        for k in newest
        if all(x >= y for x, y in zip(points(k)[:2], points(old)[:2], strict=True))
    ]
    lead = max([old, *accepted], key=points)
    best = max([*state["authored"][-1:], *names], key=points)
    state["turns"].append(turn)
    state["leaders"].append(lead)
    state["authored"].append(best)
    state["diagnosis"].append({"lead": exp.means(lead), "standalone": exp.means(best)})
    print(n, lead, points(lead), best, points(best), flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("turn", type=int, choices=range(TURNS + 1), nargs="?", default=0)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    exp = Experiment(args.work, "development")
    packets = args.work / "packets"
    if args.verify:
        ref = load(ROOT / "frozen.json")
        state = start(exp)
        for row in ref["turns"]:
            add(exp, state, row)
        check(state == ref)
        print("all development decisions verified")
    else:
        packets.mkdir(mode=0o700, exist_ok=True)
        if not args.turn:
            state = start(exp)
        else:
            state = load(args.work / f"state-{args.turn - 1}.json")
            check(
                args.turn == len(state["turns"]) + 1
                and state["development"] == exp.receipt()
            )
            exp.initialize()
            check(state["anchor"] == exp.base)
            for key, code in generated(state).items():
                exp.add(key, code)
            check(exp.scores == state["scores"])
            add(exp, state, load(packets / f"answer-{args.turn}.json"))
        save(args.work / f"state-{args.turn}.json", state)
        if args.turn < TURNS:
            save(packets / f"request-{args.turn + 1}.json", packet(state))
