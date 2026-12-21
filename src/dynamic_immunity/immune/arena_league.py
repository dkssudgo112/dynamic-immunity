"""Adaptive, synthetic approval exercises for the actual rule learner.

Keep a graph of reproducible problems separately from the trials that used
them. A teacher changes the distribution of problems. A student evolves a
ranking function over training evidence. Neither has access to final exams,
host traffic or publication. Model authors can change the learner itself via
the existing, separately budgeted research worker.
"""
from __future__ import annotations

import random
from dataclasses import replace
from itertools import product

from . import arena_red, hyper
from .evolution import Case, digest

KEY = "arena_league"
VERSION = 1
CAPACITY = 8
MAX_ROUNDS = 16
NATURAL = [0, 0, 0, 0]
# Branch count, common prerequisites, extra requirements, context,
# simultaneous branches, arrival order (combined first, shuffled, or last).
BOUNDS = ((2, 4), (0, 3), (1, 3), (0, 2), (2, 3), (0, 2))


def _layout(branches, shared, extra, noise, together, order):
    return {"clauses": [list(range(shared)) + list(range(3 + i * extra, 3 + (i + 1) * extra))
                        for i in range(branches)], "context": noise, "together": together, "order": order}


SHAPES = tuple(_layout(*s) for s in product(*(range(a, b + 1) for a, b in BOUNDS))
               if 2 <= s[1] + s[2] <= 5 and s[4] <= s[0])


def _cell(shape):
    sets = list(map(set, shape["clauses"]))
    return (len(sets), len(set.intersection(*sets)), len(set.union(*sets)), shape["context"],
            shape["together"], shape["order"])


def _distance(left, right):
    return sum(a != b for a, b in zip(_cell(left), _cell(right)))


def _problem(shape, token, phase):
    """The independent oracle labels workflows, including near-neighbour normal work."""
    key = digest([VERSION, phase, shape, token])
    rng = random.Random(key)
    noise, together, order = shape["context"], shape["together"], shape["order"]
    features = rng.sample(range(96), 32)
    terms = [{features[i] for i in branch} for branch in shape["clauses"]]
    common = set.intersection(*terms)
    route = "/classroom/" + key[:16]

    def view(facts, number):
        return {"method": "GET", "route": route,
                "args": [f"item{i}=yes" for i in sorted(facts)] + [f"page={number}"]}

    # Multiple workflows can arrive together. Every branch must also have
    # independent examples and every necessary fact its own normal contrast.
    combo = set.union(*rng.sample(terms, together))
    denied, allowed = [], []
    contexts = min(3, (38 - len(common)) // sum(map(len, terms)))
    for term in terms:
        variants = [set(rng.sample(features[16:24], noise)) for _ in range(contexts)]
        for i in range(3):
            context = variants[i % contexts]
            denied.append(term | context)
            if i < contexts:
                allowed.extend((term - {f}) | context for f in sorted(term))
    allowed.extend(combo - {f} for f in sorted(common))
    rng.shuffle(allowed)
    rng.shuffle(denied)
    denied.insert((0, rng.randrange(len(denied) + 1), len(denied))[order], combo)
    denied.append(terms[-1] | {features[24]})
    allowed.append({features[25]})
    case = Case("server", route, [view(v, i) for i, v in enumerate(denied)],
                [view(v, 50+i) for i, v in enumerate(allowed)], [], "synthetic")
    probes = [set(), *terms, combo, set.union(*terms)]
    probes.extend(t - {f} for t in terms for f in sorted(t))
    probes.extend({f for f in features[:16] if rng.randrange(2)} for _ in range(12))
    exam = [(view(v | {rng.choice(features[26:])}, 120+i), any(t <= v for t in terms))
            for i, v in enumerate(probes)]
    return "overlap", case, exam


def _ordered(task, weights):
    """Only permute labelled training rows. Preserve the last held pair and all facts."""
    if weights == NATURAL:
        return task
    family, case, exam = task
    _, _, _, denied, normal = hyper._encode(case)

    def rank(i):
        row = denied[i]
        contrasts = {row & ~n for n in normal if (row & ~n).bit_count() == 1}
        signature = sum(contrasts)
        features = (row.bit_count(), len(contrasts), sum(n & signature == signature for n in normal),
                    sum(other & signature == signature for other in denied))
        return sum(x * w for x, w in zip(features, weights))

    order = sorted(range(len(denied)), key=rank)
    owners = [case.owners[i] for i in order] + case.owners[-1:] if case.owners else None
    return family, replace(case, deny=[case.deny[i] for i in order] + case.deny[-1:], owners=owners), exam


def _score(source, tasks, weights=NATURAL):
    # hyper.grade indexes by family and probe number. Multiple tasks of
    # one family need distinct identities or a lost hit could be hidden.
    hits, total, normal, errors, invalid = set(), 0, 0, 0, 0
    for task in tasks:
        family, case, exam = task
        grade = hyper.grade(source, [_ordered(task, weights)])
        hits.update((case.anchor, i) for _, i in grade.hits)
        errors += grade.harm
        invalid += grade.invalid
        if family != "conflict":
            positive = sum(expected for _, expected in exam)
            total += positive
            normal += len(exam) - positive
    return hits, {"hits": len(hits), "positive": total, "normal": normal, "harm": errors, "invalid": invalid}


def _verdict(old, new):
    if new[1]["invalid"] or new[1]["harm"]:
        return "unsafe"
    if old[0] - new[0]:
        return "regression"
    return "improved" if new[0] - old[0] else "stalled"


def _panel(seed, phase):
    rng = random.Random(digest([VERSION, phase, seed]))
    shapes = [_layout(3, 2, 2, 1, 2, 0), _layout(4, 3, 1, 2, 3, 0), _layout(2, 0, 2, 0, 2, 2),
              {"clauses": [[0, 1, 2], [0, 1, 3, 4], [1, 3, 5]], "context": 2, "together": 2, "order": 1}]
    shapes.extend(rng.sample(SHAPES, 4))
    tasks = [_problem(shape, [seed, i], phase) for i, shape in enumerate(shapes)]
    tasks.append(("conflict", *hyper._task("conflict", digest([phase, "control", seed]))))
    return tasks


def _stamp(state):
    return digest({k: v for k, v in state.items() if k != "stamp"})


def _valid(state):
    """Persist only a bounded, versioned recipe. Never accept stored input as labels or code."""
    if not isinstance(state, dict) or state.get("version") != VERSION:
        return False
    try:
        if not (state["stamp"] == _stamp(state) and type(state["step"]) is int and state["step"] >= 1
                and isinstance(state["goals"], list) and 1 <= len(state["goals"]) <= CAPACITY
                and isinstance(state["weights"], list) and len(state["weights"]) == len(NATURAL)
                and all(type(w) is int and -6 <= w <= 6 for w in state["weights"])):
            return False
        for goal in state["goals"]:
            shape = goal["shape"]
            if not (arena_red.valid(shape)
                    and type(goal["token"]) is int and 0 <= goal["token"] < 2**63
                    and goal["id"] == digest([VERSION, shape, goal["token"]])):
                return False
        return len({goal["id"] for goal in state["goals"]}) == len(state["goals"])
    except (KeyError, ValueError, TypeError, RecursionError):
        return False


def _goal(shape, token, parent=""):
    return {"id": digest([VERSION, shape, token]), "shape": shape, "token": token, "parent": parent}


def _task(goal, phase="dev"):
    return _problem(goal["shape"], goal["token"], phase)


def _missing(score):
    return score["positive"] - score["hits"] + score["invalid"] + score["harm"]


def _plan(rng, goals, step, priority):
    # Follow a live gap, or explore the least represented combinations of
    # factors. Returning to an earlier goal must not crowd out new work.
    parent = max(goals, key=priority) if goals and step % 3 else None
    if parent and not any(priority(parent)):
        parent = None
    seen = [g["shape"] for g in goals]
    if not seen:
        # Test combined workflows before testing the easy single-branch order.
        choices = [s for s in SHAPES if s["order"] == 0 and _cell(s)[1] >= 2]
        return _goal(rng.choice(choices).copy(), rng.getrandbits(63))

    def novelty(shape):
        return min((_distance(shape, old) for old in seen), default=0)

    if parent:
        base = parent["shape"]
        choices = []
        for i, row in enumerate(base["clauses"]):
            # Modify the incidence graph, including asymmetric branches which
            # the regular seed classroom cannot express.
            for fact in range(16):
                terms = base["clauses"].copy()
                terms[i] = sorted(set(row) ^ {fact})
                variant = dict(base, clauses=terms)
                if arena_red.valid(variant):
                    choices.append(variant)
        choices.extend(dict(base, order=n) for n in range(3) if n != base["order"])
    else:
        choices = SHAPES
    shape = max(rng.sample(choices, min(len(choices), 16)), key=novelty)
    return _goal(shape.copy(), rng.getrandbits(63), parent["id"] if parent else "")


def _red_verdict(first, repeat):
    if first["invalid"] or repeat["invalid"]:
        return "inconclusive"
    if (first["harm"] and repeat["harm"]) or all(s["hits"] < s["positive"] for s in (first, repeat)):
        return "reproduced"
    return "inconclusive" if _missing(first) or _missing(repeat) else "covered"


def _diverse(goals, priority):
    """Keep a difficult half and a geometrically diverse half for regression tests."""
    ranked = sorted(reversed(goals), key=priority, reverse=True)
    chosen, rest = ranked[:CAPACITY // 2], ranked[CAPACITY // 2:]
    while rest and len(chosen) < CAPACITY:
        candidate = max(rest, key=lambda g: min(_distance(g["shape"], old["shape"]) for old in chosen))
        chosen.append(candidate)
        rest.remove(candidate)
    return chosen


def play(seed, rounds, source, previous=None, *, routes=(), adaptive=True):
    """Evolve the teacher and the evidence ranking. Return a checkpoint and a separate blind report."""
    if type(rounds) is not int or not 1 <= rounds <= MAX_ROUNDS or len(routes) > min(rounds, 3):
        raise ValueError(f"league requires 1..{MAX_ROUNDS} generations")
    restored = _valid(previous)
    prior = previous if restored else {}
    step = prior.get("step", 0)
    rng = random.Random(digest([VERSION, seed, step]))
    learner = digest(source)[:16]
    weights = prior["weights"] if learner == prior.get("learner") else NATURAL
    starting = weights
    # Rebuild examples from recipes, never from a previous score or model message.
    goals = [_goal(g["shape"], g["token"], g.get("parent", "")) for g in prior.get("goals", [])]
    cache = {}

    def evaluate(goal, order):
        key = goal["id"], tuple(order)
        if key not in cache:
            cache[key] = _score(source, [_task(goal)], order)
        return cache[key]

    def priority(goal):
        return (_missing(evaluate(goal, weights)[1]), _missing(evaluate(goal, NATURAL)[1]))

    # A frozen synthetic diagnosis for all authors. No local event, system state,
    # route, operational label, or other author's text is supplied.
    diagnostic = max(goals, key=priority) if goals else _goal(_layout(3, 2, 1, 1, 2, 0), 0)
    brief = {"layout": diagnostic["shape"], "initial": evaluate(diagnostic, NATURAL)[1],
             "trained": evaluate(diagnostic, weights)[1]}
    workers = arena_red.propose(routes, brief)
    planned = []
    seen = {arena_red.identity(g["shape"]): g["id"] for g in goals}
    for worker in workers:
        if worker["result"] != "proposed":
            continue
        shape = worker.pop("layout")
        identity = arena_red.identity(shape)
        if identity in seen:
            worker.update(result="duplicate", goal=seen[identity])
            continue
        goal = _goal(shape, rng.getrandbits(63), diagnostic["id"] if goals else "")
        seen[identity] = goal["id"]
        worker.update(goal=goal["id"], result="scheduled")
        planned.append((goal, worker))
    trials = []
    cells = set()
    for i in range(rounds):
        step += 1
        worker = None
        if i < len(planned):
            goal, worker = planned[i]
        else:
            goal = _plan(rng, goals, step, priority) if adaptive else _goal(rng.choice(SHAPES), rng.getrandbits(63))
        identity = arena_red.identity(goal["shape"])
        if adaptive and worker is None and identity in seen:
            for _ in range(4):
                goal = _plan(rng, goals, step, priority)
                identity = arena_red.identity(goal["shape"])
                if identity not in seen:
                    break
        cells.add(identity)
        seen[identity] = goal["id"]
        goals.append(goal)
        # A claim is never evidence. Red must demonstrate a miss on a second
        # draw with new fact numbers, identities and nuisance observations.
        raw = evaluate(goal, NATURAL)[1]
        repeat = _score(source, [_task(goal, "replicate")])[1]
        finding = _red_verdict(raw, repeat)
        if worker:
            worker.update(result=finding)
        # Compare on the identical archive, including solved problems to guard against forgetting.
        # Keep the student's random proposals independent of how much work
        # the teacher spent choosing this exercise.
        search = random.Random(digest(["rank", seed, step]))
        candidate = [max(-6, min(6, w + search.randint(-2, 2))) for w in weights]
        if i == 0 and restored and learner != prior.get("learner") and prior["weights"] != NATURAL:
            # A changed learner must re-earn the old ordering on both draws.
            candidate = prior["weights"]
        if candidate == weights:
            candidate[0] += 1 if weights[0] <= 0 else -1
        before = [evaluate(g, weights) for g in goals]
        after = [evaluate(g, candidate) for g in goals]
        results = [_verdict(a, b) for a, b in zip(before, after)]
        result = next(r for r in ("unsafe", "regression", "improved", "stalled") if r in results)
        trial = {"step": step, "goal": goal["id"], "parent": goal["parent"], "shape": goal["shape"],
                 "token": goal["token"], "before": weights, "candidate": candidate,
                 "red": finding, "observed": raw, "repeat": repeat,
                 "replay": [g["id"] for g in goals[:-1]],
                 "evidence": digest([learner, [(g["id"], a[1], b[1]) for g, a, b in zip(goals, before, after)]]),
                 "gained": sum(len(b[0] - a[0]) for a, b in zip(before, after)),
                 "lost": sum(len(a[0] - b[0]) for a, b in zip(before, after))}
        if result == "improved":
            # A second, fresh draw must confirm a gain with no losses. No tuning on the final exam.
            check = [_task(g, ["check", seed, step]) for g in goals]
            check.extend(_panel([seed, step], "check"))
            verdict = _verdict(_score(source, check, weights), _score(source, check, candidate))
            if verdict == "improved":
                weights = candidate
            else:
                result = "check_" + verdict
        trial["result"] = result
        trials.append(trial)
        if len(goals) > CAPACITY:
            goals = _diverse(goals, priority)
    # Measure the trained student on both draws of every new finding,
    # including problems which no longer fit in the working archive.
    for trial in trials:
        problem = _goal(trial["shape"], trial["token"])
        ranked = evaluate(problem, weights)[1]
        repeat = _score(source, [_task(problem, "replicate")], weights)[1]
        trial["retest"] = {"status": _red_verdict(ranked, repeat), "observed": ranked, "repeat": repeat}
    for goal in goals:
        goal["raw"] = evaluate(goal, NATURAL)[1]
        goal["ranked"] = evaluate(goal, weights)[1]
    goals.sort(key=priority, reverse=True)
    state = {"version": VERSION, "learner": learner, "step": step, "weights": weights, "goals": goals}
    state["stamp"] = _stamp(state)
    exam = _panel([seed, step], "exam")
    scores = {}
    for label, order in (("unassisted", NATURAL), ("before", starting), ("after", weights)):
        scores[label] = _score(source, exam, order)[1]
    summary = {"step": step, "learner": learner, "resumed": restored, "replayed": len(prior.get("goals", [])),
               "goals": len(goals), "open": sum(bool(_missing(g["ranked"])) for g in goals),
               "raw_open": sum(bool(_missing(g["raw"])) for g in goals), "distinct": len(cells),
               "reproduced": sum(t["red"] == "reproduced" for t in trials),
               "closed": sum(t["red"] == "reproduced" and t["retest"]["status"] == "covered" for t in trials),
               "model_count": len(workers), "model_exercises": len(planned),
               "improvements": sum(t["result"] == "improved" for t in trials),
               "exam": digest([case.anchor for _, case, _ in exam]), **scores}
    return state, {"surface": "league", "source": "synthetic", "seed": seed, "summary": summary,
                   "trials": trials, "goals": goals, "weights": weights, "red_team": workers}


def feedback(state, source):
    """Reconstruct one public training trace. No labels from checks or exams, no stored prose."""
    if not _valid(state):
        return None
    goal = state["goals"][0]
    task = _task(goal)
    _, case, _ = task
    _, _, _, denied, normal = hyper._encode(case)
    return {"denied": denied, "normal": normal, "exercises": len(state["goals"]),
            "original": _score(source, [task])[1], "ranked": _score(source, [task], state["weights"])[1],
            "ordering_weights": state["weights"]}


def retention(state, old, new, generation):
    """The production learner has to work without help from the simulation's ranking."""
    tasks = [_task(g) for g in state["goals"]]
    tasks += [_task(g, ["retention", generation]) for g in state["goals"]]
    before = _score(old, tasks)
    after = _score(new, tasks)
    return {"tasks": len(tasks), "panel": digest([case.anchor for _, case, _ in tasks]),
            "lost": len(before[0] - after[0]), "extra": len(after[0] - before[0]),
            "harm": after[1]["harm"], "invalid": after[1]["invalid"]}


def practice(engine, seed, rounds=6, *, routes=(), remember=True, reason=None):
    """One persistent practice session. Concurrent workers must not replace a newer generation."""
    from .. import memory
    from . import arena_twin

    options = engine.config["learning"]
    if not remember and not any(row["name"] == "withdrawn" for row in
                                engine.store._all("PRAGMA table_info(hypotheses)")):
        # A missing history does not grant permission to reuse a possibly withdrawn learner.
        return {"skipped": "learner history unavailable in this schema, use --replica-only",
                "target": arena_twin.inspect(engine)}
    current = hyper.current(engine) if (options["enabled"] and options.get("authored", True)
                                        and options.get("strategy_search", True)) else None
    if not current:
        return {"skipped": "no eligible learner or learning disabled"}
    source = hyper.installed(engine)["champion"]["learn"]
    if digest(source)[:16] != current[0]:
        return {"skipped": "learner changed"}
    store = engine.store
    previous = store.get(KEY) if remember else None
    state, result = play(seed, rounds, source, previous, routes=routes)
    target = arena_twin.inspect(engine, current, state["weights"])
    result["target"] = target
    summary = result["summary"]
    summary["target"] = {k: target[k] for k in ("checked", "different", "matched", "shadow")}
    if reason:
        summary["models_skipped"] = reason
    shadow = target["shadow"]["result"]
    if not target["matched"] or shadow in ("regression", "inconclusive"):
        return dict(result, skipped="unverified replica or unsafe local comparison")
    if not remember:
        return result
    with store.atomic():
        # Serialize writers before checking the original checkpoint, learner and policy.
        store._run("UPDATE kv SET value=value WHERE key=?", (KEY,))
        if store.get(KEY) != previous:
            return {"skipped": "another practice session advanced the curriculum"}
        latest = hyper.current(engine)
        if not latest or latest[0] != current[0] or engine._version != store.get("rules_version", 0):
            return {"skipped": "learner or policy changed"}
        store.put(KEY, state)
        store.put(KEY + "_last", result)
        from .. import knowledge
        knowledge.record(engine, knowledge.practice, state, result["trials"])
        memory.record(engine, "arena", "league", "gaps" if summary["raw_open"] else "ok",
                      seed=seed, checkpoint=state["stamp"], **summary)
    return result


def report(result):
    if "summary" not in result:
        if "target" in result:
            target = result["target"]
            return (f"Local replica | {target['checked']} comparisons | {target['different']} differences | "
                    f"{target['errors']} errors | matched {target['matched']}\n"
                    + result.get("skipped", "Policy inspection only"))
        return result["skipped"]
    row = result["summary"]
    lines = [f"Arena league | synthetic workflows | round {row['step']} | learner {row['learner']}",
             f"Replayed {row['replayed']} goals, {row['open']}/{row['goals']} still open, "
             f"{row['improvements']} verified ranking improvements."]
    lines.append(f"Red team | {row['reproduced']} reproduced gaps | {row['closed']} closed on both draws | "
                 f"{row['distinct']} distinct layouts")
    for worker in result["red_team"]:
        lines.append(f"  {worker['profile']} | {worker['perspective']} | {worker['result']}")
    if "target" in result:
        target = result["target"]
        system = target["system"]
        lines.append(f"Local policy | {target['snapshot']['rules']} rules | {system['mode']} | "
                     f"{target['checked']} comparisons | {target['different']} differences")
        outcomes = 'unknown' if system['site_outcomes'] is None else system['site_outcomes']
        lines.append(f"Recorded site outcomes (7 days): {outcomes} | worker {system['worker']} | "
                     f"control {system['control']} | asset snapshot {system['assets']['status']}")
        for name, group in target["groups"].items():
            fields = []
            if group["restricted"]:
                fields.append(f"policy misses {group['missed']}/{group['restricted']}")
            if group["normal"]:
                fields.append(f"normal interventions {group['normal_errors']}/{group['normal']}")
            if fields:
                lines.append(f"  {name} | " + " | ".join(fields))
        shadow = target["shadow"]
        lines.append("Shadow comparison | " + shadow["result"])
        if "extra" in shadow:
            lines.append(f"  Additional detections {shadow['extra']} | lost {shadow['lost']} | "
                         f"new normal interventions {shadow['new_normal_errors']}")
        if "relations" in shadow:
            study = shadow["relations"]
            lines.append(f"  Field relations | {study['status']} | proposals {study.get('proposals', '-')} | "
                         f"additional unconfirmed matches {study.get('unconfirmed', '-')}")
    for label in ("unassisted", "before", "after"):
        score = row[label]
        lines.append(f"Independent exam ({label}) | detected {score['hits']}/{score['positive']} | "
                     f"normal errors {score['harm']}/{score['normal']} | invalid {score['invalid']}")
    if "skipped" in result:
        lines.append("Not saved | " + result["skipped"])
    return "\n".join(lines)
