"""Paired model-authored learners working from a growing prefix of graded reviews."""
from __future__ import annotations

from collections import Counter
from itertools import combinations
import json
import re

from dynamic_immunity.control.model import digest, exact, require
from dynamic_immunity.control.refinement import METRICS, VOLUME, Repair, candidates, covers, free, seed, validate
from dynamic_immunity.immune.episode_order import FIELDS, OrderPolicy
from dynamic_immunity.immune.invariance import Condition, counts, retained
from dynamic_immunity.immune.corroboration import project
from dynamic_immunity.immune.rehearsal import eligible
from invariance_replay import frozen as preceding
from rehearsal_study import baseline, flatten

SYSTEM = """You design an offline repair learner for a rejected supplemental warning.
No active defense can be removed. Old rule covers confirmed risks but also normal operations.
Learn to recover recurring risky cases while excluding counterexamples. Do not relax the veto.
Each month we remove any repair branch matching a graded normal or unknown anywhere so far.
You choose six additional observation indices from the available list for a new repair branch.
We try every conjunction of 1..width of them (width 1..3) using both true and false bit values.
Each candidate covers previously unrecovered positives from at least minimum distinct actors
in one month, and zero normal or unknown examples across history. Exactly one best-scoring
branch is added to the surviving union. Ties favor shorter then lexicographically smaller splits.
Your six observations are shared with the fixed control. You can revise the learning procedure
(minimum, width and numeric scoring algorithm) using the prior evaluation. Fixed keeps the first
procedure forever. Main aim is to recover mixed cases across future months while retaining hits
and avoiding new false alarms. Mixed means a positive indistinguishable from a normal on 32
old bits but now separable by new observations. Seek recurrence and new coverage.
Write rank as a short ASCII program of the form def rank(counts): then newline and an indented
return [integer expression]. Only integer literals, counts[0]..counts[11], simple arithmetic
including //, max and min. Bound the one returned score to 0..1000000 for inputs 0..50000.
No imports, comments or prose. Use fewer than 800 characters. Program is interpreted locally.
Metrics in order: newly covered training positives, mixed among them, max actors in one month,
streams represented, months represented, latest-month hits, hits outside largest month,
fewest hits per month including zeros, conjunction width, distinct projected negative patterns
one bit away, distinct full signatures, previously covered positives also matched.
Probes list [index, additional positives, mixed] for safe one-bit repairs. Failures describe
prior branches on the next month before updating. Missing failures are unobserved.
pairs lists [first index, second index, training positives, mixed] for informative two-bit
splits using all your history. Prioritize mixed preservation and robustness over training fit."""


def original():
    rule = preceding()["trial"]["steps"][0]["results"][0]["revised"]
    require(not rule["accepted"] and rule["matched"] == [734, 3, 0])
    return seed(rule["candidate"])


def local_seed(rows):
    """The system log has a different action vocabulary. Choose its first rejected cell locally."""
    stats = {}
    for r in eligible(OrderPolicy(*baseline()), rows):
        key = project(r.values, retained(255)), r.values[61]
        stats.setdefault(key, Counter())[r.verdict] += 1
    mixed = [k for k in stats if stats[k][0] and stats[k][1]]
    if mixed:
        context, tag = min(mixed, key=lambda k: (-stats[k][1], k))
        return Condition(255, (61,), context, tag)
    return None


def schema():
    def number(lo, hi):
        return dict(type="integer", minimum=lo, maximum=hi)

    props = dict(observations=dict(type="array", minItems=6, maxItems=6, items=number(0, 63)),
                 minimum=number(2, 8), width=number(1, 3), rank=dict(type="string"))
    obj = dict(type="object", properties=props, required=list(props), additionalProperties=False)
    return dict(format=dict(type="json_schema", name="repair", strict=True, schema=obj))


def normalize(output):
    """The response schema specifies an unordered set and a numeric score.
    Preserve the receipt; adapt only the ordering and the scalar/list boundary.
    The same bounded rank interpreter still validates and evaluates the result.
    """
    exact(output, ("observations", "minimum", "width", "rank"))
    bits, program = output["observations"], output["rank"]
    require(type(bits) is list and all(type(i) is int for i in bits))
    require(type(program) is str and len(program) <= 800 and program.isascii())
    scalar = re.fullmatch(r"(def rank\(counts\):\n +return +)([^\n]+)", program)
    if scalar and not scalar[2].lstrip().startswith("["):
        program = scalar[1] + "[(" + scalar[2] + ")]"
    return dict(output, observations=sorted(bits), rank=program)


def automatic(lab, path, simple=False):
    bits = sorted(r[0] for r in lab.probes(path)[:6])
    return dict(observations=bits, minimum=2, width=1 if simple else 3, rank=VOLUME)


def pair_probes(lab, path):
    kept = lab.survivors(path)
    rows = [(v, len(ids), sum(lab.weights[i][1] for i in ids)) for v, ids in lab.table.items()
            if v not in lab.blocked and not any(c.matches(v) for c in kept)]
    patterns = set()
    result = []
    for i, j in combinations(free(lab.original), 2):
        bad = {v[i] * 2 + v[j] for v in lab.blocked}
        if len(bad) == 4:
            continue
        cells = [[], [], [], []]
        for k, (v, n, mixed) in enumerate(rows):
            pos = v[i] * 2 + v[j]
            if pos not in bad:
                cells[pos].append(k)
        for cell in cells:
            if not cell or tuple(cell) in patterns:
                continue
            patterns.add(tuple(cell))
            result.append([i, j, sum(rows[k][1] for k in cell), sum(rows[k][2] for k in cell)])
    return sorted(result, key=lambda row: (-row[3], -row[2], row[0], row[1]))[:10]


def feedback(lab, previous, show):
    info = dict(grades=lab.grades, indistinguishable=lab.ambiguous,
                probes=lab.probes(previous["revised"])[:10])
    for key, path in previous.items():
        uncovered = [i for i, r in enumerate(lab.rows) if not covers(path, r)]
        known = counts(r for r in lab.rows if covers(path, r))
        errors = dict(normal=known[1], unknown=known[2], missed=lab.grades[0] - known[0],
                      lost_mixed=sum(lab.weights[i][1] for i in uncovered))
        info[key] = dict(hits=known[0], failures=errors if show else None)
    return info


def prompt(lab, generation, history, current):
    request = dict(generation=generation, available={str(i): FIELDS[i] for i in free(lab.original)},
                   metrics=METRICS, history=history, update=current)
    message = json.dumps(request, sort_keys=True, separators=(",", ":"))
    require(len(SYSTEM.encode()) + len(message.encode()) <= 19500)
    return message


def proposals(first, seen, blind, lab, paths):
    frozen = dict(first, observations=seen["observations"])
    return dict(simple=automatic(lab, paths.get("simple", ()), True),
                greedy=automatic(lab, paths.get("greedy", ())),
                shared=dict(seen, width=3, minimum=2, rank=VOLUME),
                restart=seen, fixed=frozen, revised=seen, same_parent=frozen,
                blind=blind, blind_fixed=dict(first, observations=blind["observations"]))


def advance(lab, restart, paths, methods):
    output, reports = {}, {}
    for k, method in methods.items():
        previous = paths.get("revised" if k == "same_parent" else k, ())
        learner = restart if k == "restart" else lab
        learned, stats = learner.advance(previous, method)
        output[k] = learned
        reports[k] = dict(summary=stats, rules=[r.export() for r in learned])
    return output, reports


def train(groups, author=None, *, answers=None, candidate=None):
    require(len(groups) == 4 and (author is None) != (answers is None))
    original_rule = original() if candidate is None else candidate
    parent = OrderPolicy(*baseline())
    history = dict(seen=[], blind=[])
    steps, paths, first, calls = [], {}, None, 0
    for index in range(4):
        month = index + 1
        prefix = groups[:month]
        lab = Repair(parent, original_rule, prefix)
        restart = Repair(parent, original_rule, prefix, restart=True)
        if author is None:
            response = answers[index]
        else:
            if index == 0:
                auto = automatic(lab, ())
                ready = {tuple(r.matches(v) for v in lab.table) for r, _ in lab.options((), auto)}
                if len(ready) < 2:
                    break
            order = ("seen",) if not index else ("blind", "seen") if month % 2 else ("seen", "blind")
            response = {}
            current = Repair(parent, original_rule, [groups[index]])
            for name in order:
                previous = {"fixed": paths.get("fixed" if name == "seen" else "blind_fixed", ()),
                            "revised": paths.get("revised" if name == "seen" else "blind", ())}
                status = feedback(current, previous, name == "seen") if index else dict(grades=lab.grades)
                status.update(cumulative=lab.grades, probes=lab.probes(previous["revised"])[:12],
                              pairs=pair_probes(lab, previous["revised"]))
                request = prompt(lab, month, history[name], status)
                raw = author(str(month) + name[0], calls, request)
                calls += 1
                require(raw["request"] == digest(request) and raw["usage"]["calls"] == 1)
                try:
                    method = normalize(raw["output"])
                    validate(method, original_rule)
                    response[name] = method
                except (KeyError, TypeError, ValueError, ArithmeticError, RecursionError):
                    pass
            if len(response) != len(order):
                break
        seen = response["seen"]
        blind = response.get("blind", seen)
        first = first or seen
        methods = proposals(first, seen, blind, lab, paths)
        paths, report = advance(lab, restart, paths, methods)
        steps.append(dict(generation=month, response=response, methods=methods, paths=report))
        for name, control, revised in (("seen", "fixed", "revised"), ("blind", "blind_fixed", "blind")):
            history[name].append(dict(plan=response.get(name, seen), fixed=report[control]["summary"],
                                      revised=report[revised]["summary"]))
    return dict(seed=original_rule.export(), system=digest(SYSTEM), steps=steps, calls=calls)


def run(traces, author):
    return train([flatten(g) for g in traces], author)
