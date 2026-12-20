"""Only the fit and error periods cross the author boundary."""
from __future__ import annotations

from collections import Counter
from itertools import combinations
import json

from dynamic_immunity.control.model import digest, exact, require
from dynamic_immunity.immune.corroboration import project
from dynamic_immunity.immune.episode_order import FIELDS, OrderPolicy
from dynamic_immunity.immune.invariance import GROUPS, NAMES, RANKS, Path, Study, retained, validate
from rehearsal_study import baseline, flatten

DEFAULT = [48, 52, 255]
BROAD = [32, 33, 37, 45, 60, 61]
PROBES = [[i] for i in range(32, 64)] + [BROAD, [60, 61, 62, 63], [36, 40, 44, 48],
                                       [32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 60, 62]]
SYSTEM = """Design offline supplemental incident warnings. Do not displace any review or old alert.
Given only counts, learn which old differences can be ignored across independent actors.
Choose one sorted unique list of additional observations (1..12 indices in 32..63)
for each of A and B. Also design one common learning procedure:
drop is three distinct integers 1..255, each a bitmask adding the named group weights
whose differences you allow when grouping training examples. The groups are peer, action,
current gap, local activity, age since confirmation, repeated incident, regular gap,
and normal behavior. The missing-action bit and prior adjudication flags never vary.
Example: 48 ignores age and repeated incident, 255 permits all eight groups to vary.
A rule requires matching all retained observations AND your new observations. It must
generalize across at least two old contexts and minimum distinct actors, and distinguish
a training normal sharing its retained context. A normal or unknown full match is a veto.
One candidate per generation maximizes your chosen lexicographic rank over all three masks.
volume favors fit hits, contrasts favors previously mixed but now separable risks,
transfer favors hits outside the largest old context, actors favors distinct actors,
diversity favors distinct old contexts. Rejected proposals also spend the attempt.
An independent feedback period must show new positive hits with no errors. Fixed uses
your first procedure with your current observations. Revised uses your new procedure.
Aim primarily for NEW hits among risks that had identical old context to a normal but
can be separated by new observations. Also avoid any false alarms. Learn from past
failures and revise grouping where appropriate. Do not equate higher counts with safety.
Probes summarize training only. Each row shows detail, number
of candidate rules, maximum mixed fit hits, maximum total fit hits, and the best mask
for mixed hits, then all three masks tested together. A missing error profile is unobserved."""


def schema():
    def integers(n, m, low, high):
        return dict(type="array", minItems=n, maxItems=m, items=dict(type="integer", minimum=low, maximum=high))

    fields = dict(A=integers(1, 12, 32, 63), B=integers(1, 12, 32, 63),
                  drop=integers(3, 3, 1, 255), minimum=dict(type="integer", minimum=2, maximum=6),
                  rank=dict(type="string", enum=list(RANKS)))
    obj = dict(type="object", properties=fields, required=list(fields), additionalProperties=False)
    return {"format": dict(type="json_schema", strict=True, name="invariance", schema=obj)}


def procedure(detail, rank="volume", drop=None, minimum=2):
    return dict(detail=detail, drop=DEFAULT if drop is None else drop, minimum=minimum, rank=rank)


def prepare(groups):
    require(len(groups) == 2)
    lab = Study(OrderPolicy(*baseline()), *map(flatten, groups))
    # Positive pairs suggest context differences that a hard-coded menu misses.
    old = Counter(r.values[:32] for r in lab.fit if r.verdict == 1)
    varied = Counter()
    for (a, n), (b, m) in combinations(old.most_common(64), 2):
        mask = sum(1 << j for j, group in enumerate(GROUPS.values()) if any(a[i] != b[i] for i in group))
        if mask and project(a, retained(mask)) == project(b, retained(mask)):
            varied[mask] += n * m
    derived = list(dict.fromkeys([m for m, _ in varied.most_common(3)] + DEFAULT))[:3]
    examples, decisions = [], set()
    for bits in PROBES:
        for masks in (DEFAULT, derived) if derived != DEFAULT else (DEFAULT,):
            pool = list(lab.options(Path(), procedure(bits, drop=masks)))
            if not pool:
                continue
            best, metrics = max(pool, key=lambda o: (o[1][3], o[1][0]))
            examples.append([bits, len(pool), metrics[3], max(m[0] for _, m in pool), best.drop, masks])
            for rule, _ in pool:
                decisions.add(rule)
    examples.sort(key=lambda e: (e[2], e[3], e[1]), reverse=True)
    choice = (examples[0][0], examples[0][-1]) if examples else (BROAD, DEFAULT)
    return lab, dict(fit=lab.support["fit"], mixed_fit=lab.support["mixed_fit"],
                     rules=len(decisions), probes=examples[:8]), choice


def arms(first, seen, blind, domain, trained):
    detail = seen[domain]

    def step(answer, method):
        return procedure(answer[domain], method["rank"], method["drop"], method["minimum"])

    return dict(locked=procedure(detail, drop=[0]), broad=procedure(BROAD),
                volume=procedure(trained[0], drop=trained[1]), contrasts=procedure(trained[0], "contrasts", trained[1]),
                shared=procedure(detail), fixed=step(seen, first), revised=step(seen, seen),
                same_parent=step(seen, first), blind=step(blind, blind), blind_fixed=step(blind, first))


def error_profile(lab, path, record):
    missed = [r for r in lab.feedback if r.verdict == 1 and not path.covers(r)]
    targets = [r for r in missed if r.values in lab.targets]
    different = Counter()
    candidate = record["candidate"]
    if candidate:
        keep = retained(candidate["drop"])
        for r in targets:
            if project(r.values, candidate["detail"]) != candidate["value"]:
                continue
            delta = project(r.values, keep) ^ candidate["context"]
            indices = {i for j, i in enumerate(keep) if delta & (1 << j)}
            for name, group in GROUPS.items():
                if indices.intersection(group):
                    different[name] += 1
    return dict(normal=record["matched"][1], unknown=record["matched"][2],
                missed=len(missed), mixed_missed=len(targets), differences=dict(different))


def prompt(g, inputs, history):
    info = dict(generation=g, inputs=inputs, metrics=NAMES, observations=dict(enumerate(FIELDS[32:], 32)),
                groups={k: 1 << j for j, k in enumerate(GROUPS)}, history=history,
                fit="incident, normal, unknown", errors="differences count retained groups differing on "
                "missed separable risks matching the selected new observations; groups may overlap")
    value = json.dumps(info, sort_keys=True, separators=(",", ":"))
    require(len(SYSTEM.encode()) + len(value.encode()) <= 19500)
    return value


def advance(lab, paths, methods):
    states, reports = {}, {}
    for name, step in methods.items():
        parent = paths.get("revised" if name == "same_parent" else name, Path())
        child, record = lab.advance(parent, step, locked=name == "locked")
        states[name] = child
        reports[name] = dict(record, rules=child.export(), errors=error_profile(lab, child, record))
    return states, reports


def feedback(report, show):
    return dict(options=report["options"], metrics=report["metrics"], positive=report["matched"][0],
                errors=report["errors"] if show else None)


def run(domains, author):
    require(len(domains) == 2)
    labs, inputs, trained = zip(*(prepare(d) for d in domains), strict=True)
    histories = {"seen": [], "blind": []}
    states, steps, first, calls = [{}, {}], [], None, 0
    # Different conditions alone do not justify a call. They must lead to distinct
    # decisions on feedback rows even before using their labels for ranking.
    space = []
    for lab, (bits, masks) in zip(labs, trained, strict=True):
        outcomes = {tuple(i for i, r in enumerate(lab.feedback) if rule.matches(r.values))
                    for rule, _ in lab.options(Path(), procedure(bits, drop=masks))}
        space.append(len(outcomes - {()}))
    if any(n >= 2 for n in space):
        for g in range(1, 5):
            order = ("seen",) if g == 1 else ("blind", "seen") if g % 2 else ("seen", "blind")
            answers = {}
            for label in order:
                text = prompt(g, inputs, histories[label])
                receipt = author(str(g) + label[0], calls, text)
                require(receipt["request"] == digest(text) and receipt["usage"]["calls"] == 1)
                calls += 1
                try:
                    a = receipt["output"]
                    exact(a, ("A", "B", "drop", "minimum", "rank"))
                    for d in "AB":
                        validate(procedure(a[d], a["rank"], a["drop"], a["minimum"]))
                    answers[label] = a
                except (KeyError, ValueError, TypeError):
                    pass
            if len(answers) != len(order):
                break
            seen = answers["seen"]
            first = first or seen
            methods, results = [], []
            for i, domain in enumerate("AB"):
                proposals = arms(first, seen, answers.get("blind", seen), domain, trained[i])
                states[i], report = advance(labs[i], states[i], proposals)
                methods.append(proposals)
                results.append(report)
            for label, fixed, revised in (("seen", "fixed", "revised"), ("blind", "blind_fixed", "blind")):
                show = label == "seen"
                histories[label].append(dict(proposal=answers.get(label, seen),
                                             fixed=[feedback(r[fixed], show) for r in results],
                                             revised=[feedback(r[revised], show) for r in results]))
            steps.append(dict(generation=g, methods=methods, results=results))
    return dict(system=digest(SYSTEM), inputs=list(inputs), space=space, calls=calls, steps=steps)
