"""Replay frozen review windows from the pinned SR-BH CSV. No model or service required.

This reader independently rebuilds timing and review summaries, checks the
frozen choices with the product fitter and scores them without the predictor.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import operator
from collections import defaultdict, deque
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from itertools import groupby, islice
from pathlib import Path

from common import guard
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import observation_trace
from dynamic_immunity.immune.program import Program
from dynamic_immunity.innate.web_profile import require, sample
from web_cases import SALT, sr_cases

HORIZON = 14 * 86400
DAY = 86400
START = 18 * 86400 + 7 * 3600
RESULT = Path(__file__).resolve().parents[1] / "results" / "mixed-trace.json"


def shape(observation):
    category, path, pairs = observation
    values = [v for _, v in pairs]
    text = path + "".join(values)
    special = set(text).difference("a0u ")
    widths = list(map(len, values))
    runs = [len(list(chars)) for _, chars in groupby(text)]
    names = len({k for k, _ in pairs})
    features = [
        1, len(path), path.count("/"), len(values), names, sum(widths), max(widths, default=0),
        text.count("a"), text.count("0"), sum(c in special for c in text), text.count(" "),
        text.count("u"), len(special), len(runs), max(runs, default=0), len(values) - names,
        len(set(values)), values.count(""), sum(v.isalpha() for v in values), sum(v.isdigit() for v in values),
        len(set(widths)), len(set(path)), sum(bool(special.intersection(v)) for v in values),
        len(text) // max(1, len(runs)), sum(c == d and c in special for c, d in zip(text, text[1:])),
    ]
    return category, bytes(min(n, 255) for n in features)


def batch(block):
    records = []
    with guard() as engine:
        for _, t, y, method, target, headers, body in block:
            headers.setdefault("host", "example.org")
            headers.setdefault("accept", "*/*")
            if "transfer-encoding" not in headers and (body or "content-length" in headers):
                headers["content-length"] = str(len(body))
            event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000.0)
            category, features = shape(sample(event.view, SALT))
            blocked = False
            if t >= 18 * DAY:
                answer = engine.evaluate(event)
                require(not answer.shed)
                blocked = answer.blocked
            records.append((t, category, features, int(y), int(blocked)))
    return records


def read(root, workers):
    source = sr_cases(root, include_labeled_history=True)
    records, pending = [], deque()
    with ProcessPoolExecutor(max_workers=workers) as pool:
        while block := list(islice(source, 1024)):
            pending.append(pool.submit(batch, block))
            if len(pending) >= 2 * workers:
                records.extend(pending.popleft().result())
        for work in pending:
            records.extend(work.result())
    require(len(records) == 907813)
    return sorted(records, key=operator.itemgetter(0))


def intervals(t, history):
    ages = [min(255, t - seen) if seen >= t - HORIZON else 0 for seen in history]
    return bytes(ages + [0] * (12 - len(ages)))


def timeline(records):
    pooled, signals = deque(maxlen=12), defaultdict(lambda: deque(maxlen=12))
    prior, pending = defaultdict(lambda: deque(maxlen=64)), deque()
    known = set()
    last = None
    for t, items in groupby(records, key=operator.itemgetter(0)):
        block = list(items)
        while pending and pending[0][0] < t:
            ready, category, at, features, label = pending.popleft()
            prior[category].appendleft((ready, at, features, label))
        for _, category, x, y, base in block:
            picked = last != t // 60
            if picked:
                last = t // 60
                # An unresolved review consumes the slot without becoming a vote.
                if y is not None:
                    pending.append(((last + 1) * 60 + 3600, category, t, x, y))
            if t <= START:
                known.add(category)
            history = [v for v in prior[category] if v[1] >= t - HORIZON]
            votes = [0] * 6
            exact = []
            if history:
                for ready, at, features, verdict in history:
                    votes[verdict] += 1
                    if features == x:
                        votes[2 + verdict] += 1
                        exact.append((ready, at))
                votes[4] = (t - history[0][0]).bit_length()
                votes[5] = (history[0][0] - history[-1][0]).bit_length()
            ages = intervals(t, pooled) + intervals(t, signals[category, x])
            followup = len(exact) >= 2 and not votes[3] and exact[0][1] > exact[-1][0]
            yield t, category, x + bytes(votes), ages, base, y, picked, category not in known, followup
        # Equal timestamps cannot supply one another's history.
        for _, category, x, _, _ in block:
            pooled.appendleft(t)
            signals[category, x].appendleft(t)


def fit_sample(first_day):
    """Reconstruct the earlier study's biased sample, including its withheld example per label."""
    groups = defaultdict(list)
    for i, (t, category, _, y, _) in enumerate(first_day):
        groups[category, y].append(i)
    reserved = {ids[min(18, len(ids) - 1)] for ids in groups.values()}
    available = [i for i in range(len(first_day)) if i not in reserved]
    cutoff = first_day[available[len(available) * 3 // 5]][0]
    pool = [i for i in available if first_day[i][0] < cutoff]
    return set(sorted(pool, key=lambda i: hashlib.sha256(f"fit:{i}".encode()).digest())[:8192])


def training_rows(records, stream):
    sample_ids = fit_sample([row for row in records if row[0] < 18 * DAY])
    fit, dev, base, controls, reviewed = [], [], [], [], []
    for i, (t, cat, x, ages, blocked, y, pick, _, proof) in enumerate(stream):
        vector = (*x, int(proof), *ages)
        row = (i, cat, None, y, 0, vector)
        if (t // 60 + 1) * 60 + 3600 < 18 * DAY:
            if i in sample_ids:
                fit.append(row)
            elif not y:
                controls.append(vector)
                if pick:
                    reviewed.append(vector)
        elif 18 * DAY + 1320 < t < 18 * DAY + 21600:
            dev.append(row)
            base.append(blocked)
    require([len(fit), len(dev), len(controls), len(reviewed)] == [7729, 157325, 20438, 370])
    positives = {r[-1][:31] for r in fit if r[3]}
    normals = [r for r in fit if not r[3] and r[-1][31] and r[-1][:31] in positives]
    shared = {r[-1][:31] for r in normals}
    incidents = [r for r in fit if r[3] and r[-1][:31] in shared]
    require((len(normals), len(incidents)) == (33, 45))
    return fit, dev, base, controls, reviewed, normals, incidents


def verify_training(records, stream, fixture):
    fit, dev, base, controls, reviewed, normals, incidents = training_rows(records, stream)
    cut = 5687
    for name, keys in fixture["paths"].items():
        flags = base.copy()
        caught = set()
        for step, key in enumerate(keys):
            frozen = fixture["rules"][key]
            measure = observation_trace.Measurement(frozen["code"], ages_only=True)
            before = [(cut if flag else 0,) for flag in flags]
            if "window" in frozen:
                rank = fixture["rankers"][name][step]
                rule = observation_trace.calibrate_window(fit, dev, before, measure, cut, rank, {})
                require(rule.get("window") == frozen["window"])
            else:
                rule = observation_trace.calibrate(fit, dev, before, measure, cut)
                require(rule.get("condition") == frozen["condition"])
            matches = observation_trace.detector(rule)
            require(not any(matches(r[-1]) for r in normals))
            caught.update(r[0] for r in incidents if matches(r[-1]))
            flags = [old or matches(r[-1]) for old, r in zip(flags, dev, strict=True)]
            if "window" in frozen:
                hits = [sum(matches(x) for x in rows) for rows in (controls, reviewed)]
                require(hits == fixture["omitted_normal_hits"][key])
                # The two subsequent vetoes never affect the historical selection.
                check = observation_trace.outside_support(fit, rule)
                require([check["supported"], check["unsupported"], check["passed"]] == fixture["outside"][key])
                require(observation_trace.normal_conflict(rule, reviewed) == bool(hits[1]))
        require([len(caught), sum(flags) - sum(base)] == fixture["training"][name])
        print("fit incidents, development gains", name, *fixture["training"][name])


def compile_rule(rule):
    program = Program(rule["code"], "observe")

    @lru_cache(maxsize=8192)
    def measure(ages):
        score, = program.run((0,) * 31 + tuple(ages), fuel=1800).value
        return score

    if "context" in rule:
        context = Program(rule["context"], "observe")
        time, minimum = rule["window"]["time"], rule["window"]["minimum"]
        maximum = rule["window"].get("maximum", 255)

        @lru_cache(maxsize=8192)
        def severity(x):
            require(len(x) == 31)
            value, = context.run(tuple(x), fuel=1800).value
            return value

        return lambda x, ages: any(ages) and measure(ages) == time and minimum <= severity(x) <= maximum
    if "window" in rule:
        j, key, lower, upper = rule["window"]
        return lambda x, ages: x[j] == key and any(ages) and lower <= measure(ages) <= upper
    j, op, bound, higher, split = rule["condition"]
    match = {"==": operator.eq, "<": operator.lt, ">": operator.gt}[op]
    return lambda x, ages: match(x[j], bound) and (measure(ages) > split) == higher


def replay(records, fixture, verify=verify_training):
    rules = {k: compile_rule(v) for k, v in fixture["rules"].items()}
    paths = fixture["paths"]
    remaining = set(fixture["panels"])
    def period(row):
        t = row[0]
        if t <= START:
            return "training"
        return "later" if t < 19 * DAY else "next_day" if t < 20 * DAY else "retention"

    groups = groupby(timeline(records), key=period)
    first, evidence = next(groups)
    require(first == "training")
    verify(records, evidence, fixture)
    for part, stream in groups:
        remaining.remove(part)
        columns = {k: bytearray() for k in ("di", "truth", "review", "cold", *rules)}
        for _, _, x, ages, base, label, picked, cold, _ in stream:
            columns["di"].append(base)
            columns["truth"].append(label)
            columns["review"].append(picked)
            columns["cold"].append(cold)
            for k, rule in rules.items():
                columns[k].append(rule(x, ages))
        expected = fixture["panels"][part]
        for name, data in columns.items():
            require(hashlib.sha256(data).hexdigest() == expected["digests"][name])
        for name, steps in paths.items():
            current = columns["di"].copy()
            for step, rule in enumerate(steps):
                current = bytearray(a | b for a, b in zip(current, columns[rule], strict=True))
                if "steps" in expected:
                    require(hashlib.sha256(current).hexdigest() == expected["steps"][name][step])
            gains = [0, 0]
            for old, new, label in zip(columns["di"], current, columns["truth"], strict=True):
                require(new >= old)
                gains[1 - label] += new - old
            require(gains == expected["additional"][name])
            print(part, name, *gains)
    require(not remaining)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="directory containing sr-bh.csv")
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=3)
    args = parser.parse_args()
    replay(read(args.root, args.workers), json.loads(RESULT.read_text(encoding="utf-8")))
