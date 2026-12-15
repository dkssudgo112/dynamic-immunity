"""Learn bounded observation functions against independent labels. No provider or storage access."""

from __future__ import annotations

import hashlib
import math
from collections import Counter, defaultdict
from functools import lru_cache

from ..control.observation import FIELDS, REVIEW_FIELDS, VOTE_FIELDS, TRACE_FIELDS
from .program import Invalid, Program, check

ZERO = "def observe(counts):\n    return [0]"
FUEL = 1800
ROUNDS = 32
DEPTH = 3
MIN_SUPPORT = 5
WITH_REVIEWS = len(FIELDS) + len(VOTE_FIELDS)
WITH_FOLLOWUP = len(FIELDS) + len(REVIEW_FIELDS)
WITH_TRACE = WITH_FOLLOWUP + len(TRACE_FIELDS)
REVIEW_SIZES = (WITH_REVIEWS, WITH_FOLLOWUP, WITH_TRACE)


class Sensor:
    """One fixed-width, total measurement function. No changing future rows or label access."""

    def __init__(self, code, tools=(), *, reviews=False):
        size = WITH_REVIEWS if reviews else len(FIELDS)
        self.reviews = reviews
        check(type(code) is str and len(code) <= 2000 and "#" not in code)
        check(len(tools) <= 4 and all(type(t) is str and len(t) <= 1600 and "#" not in t for t in tools))
        pipeline = [Program(text, "observe") for text in tools]
        program = Program(code, "observe")
        self.code = code
        widths = []
        for tool in pipeline:
            widths.append(len(tool.run([0] * (size + sum(widths)), fuel=FUEL).value))

        def measure(x):
            check(len(x) == size and all(type(n) is int and 0 <= n <= 255 for n in x))
            for tool, width in zip(pipeline, widths):
                extra = tool.run(x, fuel=FUEL).value
                check(len(extra) == width)
                x = (*x, *extra)
            return tuple(program.run(x, fuel=FUEL).value)

        self.measure = lru_cache(maxsize=8192)(measure)
        self.width = len(self.measure((0,) * size))
        self((255,) * size)

    def __call__(self, vector):
        # Preserve offsets, negative indices and len(counts) for existing
        # programs and tool chains. Never backfill a missing review snapshot.
        if len(vector) in REVIEW_SIZES:
            vector = vector[:WITH_REVIEWS if self.reviews else len(FIELDS)]
        values = self.measure(vector)
        check(len(values) == self.width)
        return values


def _sensor(spec):
    return Sensor(spec["code"], spec.get("tools", ()), reviews=spec.get("reviews", False))


def _corroborated(vector, *, followup=False):
    """One principal's history or a conflicting vote cannot relax an alert."""
    if len(vector) not in REVIEW_SIZES:
        return False
    if followup and (len(vector) < WITH_FOLLOWUP or type(vector[WITH_REVIEWS]) is not int or vector[WITH_REVIEWS] != 1):
        return False
    normal, _, exact_normal, exact_incident, _, _ = vector[len(FIELDS):WITH_REVIEWS]
    return normal > 0 and exact_normal >= 2 and exact_incident == 0


def contrasts(rows, incumbent):
    """Aggregate fit-only contradictions without exposing keys, values or individual labels.

    Match on the inputs available at prediction time, before scores collapse
    dissimilar observations. Count groups, not the number of repeated rows.
    """
    parts = (incumbent, incumbent.get("anchor"), incumbent.get("support"))
    sensors = [_sensor(m) for m in parts if m]
    needs_reviews = any(sensor.reviews for sensor in sensors)
    cells = defaultdict(lambda: ([], []))
    for group, cat, signal, label, _, vector in rows:
        if needs_reviews and len(vector) not in REVIEW_SIZES:
            return None
        observed = tuple(sensor(vector) for sensor in sensors)
        cells[cat, signal, observed][label].append((group, vector))
    positive, normal = set(), set()
    separated = [set() for _ in FIELDS]
    for clean, restricted in cells.values():
        if not clean or not restricted:
            continue
        normal.update(g for g, _ in clean)
        positive.update(g for g, _ in restricted)
        for i, groups in enumerate(separated):
            values = {v[i] for _, v in clean}
            groups.update(g for g, v in restricted if v[i] not in values)
    if min(len(positive), len(normal)) < 5:
        return None
    # Suppress small cohorts; a split is a research lead, never evidence of safety.
    return {
        "normal_groups": len(normal),
        "restricted_groups": len(positive),
        "split_groups": {i: len(groups) for i, groups in enumerate(separated) if len(groups) >= 5},
    }


def key(cat, signal):
    return f"{cat}/{signal}"


def priors(rows):
    """Use other groups only when encoding a fit row. No target encoding on its own organization."""
    counts = Counter()
    hits = Counter()
    for group, cat, signal, y, _, _ in rows:
        for name in ("", cat, key(cat, signal)):
            for k in (name, (group, name)):
                counts[k] += 1
                hits[k] += y
    return {k: [hits[k], n] for k, n in counts.items()}


def base(table, cat, signal, group=None):
    out = []
    rate = 0.5
    for name in ("", cat, key(cat, signal)):
        hits, total = table.get(name, (0, 0))
        if group is not None:
            a, b = table.get((group, name), (0, 0))
            hits, total = hits - a, total - b
        rate = (hits + 12 * rate) / (total + 12)
        if name:
            out.extend([round(255 * rate), total.bit_length()])
    return tuple(out)


def prob(raw):
    return 1 / (1 + math.exp(-raw))


def walk(tree, x):
    while isinstance(tree, list):
        i, t, left, right = tree
        tree = left if x[i] <= t else right
    return tree


def _tree(x, grad, hess, indices, depth, minimum):
    """Small histogram tree. Regularize each leaf by eight pseudo-observations."""
    n = len(indices)
    total = sum(grad[j] for j in indices)
    weight = sum(hess[j] for j in indices)
    leaf = 0.20 * total / (weight + 8)
    if not depth or n < minimum * 2:
        return leaf
    best = total * total / (weight + 8) + 0.01
    split = None
    for i in range(len(x[0])):
        cells = {}
        for j in indices:
            cell = cells.setdefault(x[j][i], [0.0, 0.0, 0])
            cell[0] += grad[j]
            cell[1] += hess[j]
            cell[2] += 1
        g, h, m = 0.0, 0.0, 0
        for t in sorted(cells):
            a, b, c = cells[t]
            g, h, m = g + a, h + b, m + c
            if m < minimum or n - m < minimum:
                continue
            gain = g * g / (h + 8) + (total - g) ** 2 / (weight - h + 8)
            if gain > best:
                best, split = gain, (i, t)
    if not split:
        return leaf
    i, t = split
    sides = ([], [])
    for j in indices:
        sides[int(x[j][i] > t)].append(j)
    return [i, t, *[_tree(x, grad, hess, side, depth - 1, minimum) for side in sides]]


def boost(x, y, minimum, rounds=ROUNDS):
    values = [0.0] * len(y)
    trees = []
    for _ in range(rounds):
        rates = [prob(r) for r in values]
        tree = _tree(
            x, [a - b for a, b in zip(y, rates)], [p * (1 - p) for p in rates], range(len(x)), DEPTH, minimum
        )
        trees.append(tree)
        for j, vec in enumerate(x):
            values[j] += walk(tree, vec)
    return trees


def fit(rows, code, *, trainer=boost, tools=(), sample=None, units=4):
    sensor = Sensor(code, tools)
    check(type(units) is int and 1 <= units <= 4)
    sampler = Program(sample, "sample") if sample else None
    table = priors(rows)
    x, y = [], []
    for group, cat, signal, label, _, vector in rows:
        features = base(table, cat, signal, group) + sensor(vector)
        # A curriculum sees fit labels only. Repeated votes keep their original group.
        n = sampler.run([label, *features], fuel=FUEL).value[0] if sampler else 1
        x.extend([features] * n)
        y.extend([label] * n)
    check(len(x) >= 20 and 0 < sum(y) < len(y))
    minimum = max(5, min(128, len(y) // 50))
    trees = trainer(x, y, minimum) if units == 4 else trainer(x, y, minimum, units * 8)
    return {
        "code": code,
        "priors": {k: v for k, v in table.items() if isinstance(k, str)},
        "trees": trees,
        **({"tools": list(tools)} if tools else {}),
    }


def score(model, sensor, cat, signal, vector):
    x = base(model["priors"], cat, signal) + sensor(vector)
    return round(10000 * prob(sum(walk(tree, x) for tree in model["trees"])))


def combine(prior, candidate, *, preserve):
    """Retain the prior score when a new observation would demote an alert."""
    average = (prior + candidate) // 2
    return max(prior, average) if preserve else average


def category_check(rows, sensor):
    """Refit cell support without each target category. Training feedback only.

    Observer studies retain one row per subject. If that invariant does not
    hold, subtraction by category could count the same subject across folds.
    Never turn this diagnostic into a substitute for held-out decisions.
    """
    seen, targets, incident_inputs = set(), [], set()
    groups = defaultdict(lambda: (Counter(), Counter()))
    for group, cat, _, label, _, vector in rows:
        if group in seen:
            return None
        seen.add(group)
        cell = sensor(vector)
        visible = tuple(vector[:WITH_REVIEWS])
        if label:
            incident_inputs.add(visible)
        if label or _corroborated(vector):
            groups[cell][label][cat] += 1
        if _corroborated(vector, followup=True):
            targets.append((cell, cat, label, visible))
    totals = {cell: (sum(normal.values()), sum(incidents.values()))
              for cell, (normal, incidents) in groups.items()}
    categories, covered = set(), [0, 0]
    unresolved = shared_input = 0
    for cell, cat, label, visible in targets:
        normal, incidents = groups[cell]
        n, p = totals[cell]
        if n - normal[cat] < MIN_SUPPORT or len(normal) - int(cat in normal) < 2 or p != incidents[cat]:
            if not label:
                unresolved += 1
                shared_input += int(visible in incident_inputs)
            continue
        covered[label] += 1
        if not label:
            categories.add(cat)
    return {"categories": len(categories), "normal": covered[0], "incident": covered[1],
            "unresolved": unresolved, "same_input_incident": shared_input}


def normal_support(rows, learner, *, feedback=None):
    """Find observations corroborated across fit groups and categories.

    Use the original reviewed rows. Neither a curriculum nor repeated votes
    can manufacture corroboration or remove a contradictory example.
    """
    sensor = _sensor(learner)
    # Discovery keeps the historical thresholds. A new review policy must
    # additionally pass a separate, non-programmable check on each use.
    check(not learner.get("followup") or sensor.reviews)
    groups, categories = defaultdict(set), defaultdict(set)
    conflicts, known = set(), set()
    for group, cat, _, label, _, vector in rows:
        known.add(cat)
        cell = sensor(vector)
        if label:
            conflicts.add(cell)
        elif not sensor.reviews or _corroborated(vector):
            groups[cell].add(group)
            categories[cell].add(cat)
    shared = {cell for cell, ids in groups.items() if len(ids) >= MIN_SUPPORT and len(categories[cell]) >= 2}
    cells = sorted(bytes(cell).hex() for cell in shared - conflicts)
    if feedback is not None:
        # A small conflict count must not become a claim of zero conflicts.
        # No example, individual value or rare count leaves this function.
        feedback.update(shared_fit=bool(shared), fit_conflict=bool(shared & conflicts), usable_fit=bool(cells))
    return {
        "code": learner["code"], "tools": list(learner.get("tools", ())),
        "known": sorted(known), "cells": cells,
        **({"reviews": True} if sensor.reviews else {}),
        **({"followup": True} if learner.get("followup") else {}),
    }


class Predictor:
    def __init__(self, model):
        self.model = model
        self.traces = []
        if "traces" in model:
            from .observation_trace import MAX_RULES, detector, rules

            check(model["traces"] and len(rules(model)) <= MAX_RULES)
            for rule in model["traces"]:
                check(type(rule["cut"]) is int and 1 <= rule["cut"] <= 10000)
                check(all(type(k) is int and 1 <= k <= 255 for k in rule["cells"]))
                self.traces.append((detector(rule), frozenset(rule["cells"]), rule["cut"]))
        self.sensor = Sensor(model["code"], model.get("tools", ()))
        self.anchor = model.get("anchor")
        self.traced_anchor = None
        if self.anchor:
            check("anchor" not in self.anchor)
            self.previous = Sensor(self.anchor["code"], self.anchor.get("tools", ()))
            if self.anchor.get("traces"):
                self.traced_anchor = Predictor(self.anchor)
        self.support = None
        if "support" in model:
            # Only the unconditioned historical score can be relaxed. Never
            # override a previous observation or stack successive corrections.
            check(self.anchor and self.anchor["code"] == ZERO and "support" not in self.anchor)
            rule = model["support"]
            self.followup = rule.get("followup", False)
            check(not self.followup or rule.get("reviews"))
            same = (not rule.get("reviews") and rule["code"] == model["code"]
                    and rule["tools"] == model.get("tools", []))
            self.support = self.sensor if same else _sensor(rule)
            self.known = frozenset(rule["known"])
            self.cells = frozenset(rule["cells"])

    def __call__(self, cat, signal, vector, *, trace_error=None):
        value = score(self.model, self.sensor, cat, signal, vector)
        if self.anchor:
            prior = score(self.anchor, self.previous, cat, signal, vector)
            original = prior
            if self.traced_anchor:
                prior = self.traced_anchor.apply_traces(prior, vector, trace_error)
            corroborated = (
                self.support is not None and prior == original and value < prior and cat not in self.known
                and cat not in self.model["priors"] and cat not in self.anchor["priors"]
                and (not self.support.reviews or _corroborated(vector, followup=self.followup))
                and bytes(self.support(vector)).hex() in self.cells
            )
            value = combine(prior, value, preserve=not corroborated)
        return self.apply_traces(value, vector, trace_error)

    def apply_traces(self, value, vector, trace_error):
        if self.traces and len(vector) == WITH_TRACE:
            for measure, cells, cut in self.traces:
                try:
                    if value < cut and cells and measure(vector) in cells:
                        value = cut
                except Invalid:
                    # A partial program disqualifies a candidate in research.
                    # The live caller can retain all earlier scores and report it.
                    if trace_error is None:
                        raise
                    trace_error()
        return value


def classify(rows, model):
    predict = Predictor(model)
    for _, cat, signal, y, first, vector in rows:
        value = predict(cat, signal, vector)
        yield value, y, first, key(cat, signal) not in model["priors"]


def choose_cut(pairs, *, preserve=None):
    """Maximize the mean of sensitivity and specificity. Use development only."""
    low, high = 0, 10001
    if preserve is not None:
        previous, cut = preserve
        check(len(pairs) == len(previous))
        for (value, y, *_), (old, label, *_) in zip(pairs, previous, strict=True):
            check(y == label)
            if y and old >= cut:
                high = min(high, value)
            if not y and old < cut:
                low = max(low, value + 1)
        if low > high:
            return None
    bins = [Counter(), Counter()]
    for value, y, _, _ in pairs:
        bins[y][value] += 1
    n, p = (sum(a.values()) for a in bins)
    check(n and p)
    tp, fp = 0, 0
    # If the previous model caught nothing, abstention can restore false
    # positives. Keep the legacy unconstrained tie-breaking unchanged.
    best = (0, 10001) if preserve is not None and high == 10001 else None
    for point in sorted(set(bins[0]) | set(bins[1]), reverse=True):
        tp += bins[1][point]
        fp += bins[0][point]
        if low <= point <= high:
            candidate = (tp * n - fp * p, point)
            best = max(best, candidate) if best is not None else candidate
    return best[1] if best is not None else 10001


def metrics(pairs, cut):
    bins = [Counter(), Counter()]
    for value, y, _, _ in pairs:
        bins[y][value] += 1
    n, p = (sum(a.values()) for a in bins)
    tp, fp, below, wins = 0, 0, 0, 0
    for point in sorted(set(bins[0]) | set(bins[1])):
        a, b = bins[0][point], bins[1][point]
        wins += b * (below * 2 + a)
        below += a
        if point >= cut:
            tp += b
            fp += a
    return {
        "tp": tp,
        "fp": fp,
        "fn": p - tp,
        "tn": n - fp,
        "auc": round(wins / (2 * n * p), 6) if n * p else None,
        "balanced": round((1 + tp / p - fp / n) / 2, 6) if n * p else None,
    }


def panels(pairs, cut):
    return {
        "all": metrics(pairs, cut),
        "first": metrics((r for r in pairs if r[2]), cut),
        "unseen": metrics((r for r in pairs if r[3]), cut),
    }


def rank(panels):
    """Select on development only. Equal weight per available slice and per metric."""
    useful = [r for r in panels.values() if r["balanced"] is not None]
    check(useful)
    return sum(r["balanced"] + r["auc"] for r in useful) / (2 * len(useful))


def gate(before, after, old_cut, new_cut, *, new_context=None):
    """No formerly detected positive may be lost. Additional clean hits disqualify the proposal."""
    check(len(before) == len(after))
    delta = {"lost": 0, "gained": 0, "new_false": 0, "restored": 0}
    for left, right in zip(before, after):
        check(left[1] == right[1])
        a, b = left[0] >= old_cut, right[0] >= new_cut
        if a != b:
            k = ("lost" if a else "gained") if left[1] else ("restored" if a else "new_false")
            delta[k] += 1
    passing = not (delta["lost"] or delta["new_false"]) and bool(delta["gained"] or delta["restored"])
    if new_context is not None:
        check(len(new_context) == len(after))
        unseen = [row for row, unknown in zip(after, new_context, strict=True) if unknown]
        normal = sum(not row[1] for row in unseen)
        alerted = sum(row[0] >= new_cut for row in unseen)
        # A prior can learn to flag novelty itself. Matching the incumbent's
        # errors is not sufficient evidence on an entirely new category.
        blanket = normal > 0 and alerted == len(unseen)
        delta["new_context"] = {"cases": len(unseen), "normal": normal, "alerts": alerted, "blanket": blanket}
        passing = passing and not blanket
    return {**delta, "passed": passing}


def support_gate(rows, trained, after, cut):
    """Isolate the floor change. Every proposed exception needs its own evidence."""
    original = {k: v for k, v in trained.items() if k != "support"}
    before = list(classify(rows, original))
    rule = trained["support"]
    known = set(rule["known"])
    known.update(trained["priors"])
    known.update(trained["anchor"]["priors"])
    delta = gate(before, after, cut, cut, new_context=[r[1] not in known for r in rows])
    # A win on one pattern must not enable untested exceptions on others.
    # Never prune bad cells using the audit or count a replay twice.
    sensor = _sensor(rule)
    confirmations = defaultdict(set)
    for row, old, new in zip(rows, before, after, strict=True):
        if not row[3] and old[0] >= cut > new[0]:
            confirmations[bytes(sensor(row[-1])).hex()].add(row[0])
    confirmed = {cell for cell, groups in confirmations.items() if len(groups) >= MIN_SUPPORT}
    context = delta["new_context"]
    covered = (min(context["normal"], context["cases"] - context["normal"]) >= MIN_SUPPORT
               and bool(confirmed) and confirmed == set(rule["cells"]))
    return {**delta, "covered": covered, "passed": covered and delta["passed"]}


def compare(base, before, learner, after, *, new_context=None, evidence=None, review_code=None):
    """Compare frozen observations locally. An infeasible proposal remains a diagnostic."""
    options = [("standalone", learner, after)]
    if "anchor" not in base["model"]:
        mixed = [(combine(a[0], b[0], preserve=True), *b[1:]) for a, b in zip(before, after, strict=True)]
        options.append(("additive", {**learner, "anchor": base["model"]}, mixed))

    def trial(name, trained, pairs, cut):
        change = gate(before, pairs, base["cut"], cut, new_context=new_context)
        decisions = hashlib.sha256(bytes(score >= cut for score, *_ in pairs)).hexdigest()
        return {"dev": panels(pairs, cut), "cut": cut, "model": trained,
                "method": name, "dev_changes": change, "decision_digest": decisions}

    trials = []
    for name, trained, pairs in options:
        cut = choose_cut(pairs, preserve=(before, base["cut"]))
        if cut is None:
            cut = choose_cut(pairs)
        trials.append(trial(name, trained, pairs, cut))
    # Test a new observation independently from changes to the trees.
    # On an existing ensemble replace only its evidence rule, at the same cut.
    reference = base if "anchor" in base["model"] else trials[-1]
    anchored = reference["model"]
    support_changes = None
    if (evidence is not None and new_context is not None and any(new_context)
            and anchored["anchor"]["code"] == ZERO):
        fit_rows, dev_rows = evidence
        observation = {"code": review_code, "reviews": True} if review_code else learner
        if review_code and base.get("require_followup"):
            observation["followup"] = True
        feedback = {} if review_code else None
        supported = {**anchored, "support": normal_support(fit_rows, observation, feedback=feedback)}
        pairs = list(classify(dev_rows, supported))
        cut = reference["cut"]
        support_changes = support_gate(dev_rows, supported, pairs, cut)
        if observation.get("followup"):
            support_changes["without_category"] = category_check(fit_rows, _sensor(observation))
            # Only aggregate development feedback. Measure the decisions
            # withheld by the verifier without rewarding an unverified rule.
            unchecked = {**supported, "support": {**supported["support"], "followup": False}}
            withheld = gate(pairs, list(classify(dev_rows, unchecked)), cut, cut)
            support_changes.update(followup_veto=bool(withheld["lost"] or withheld["restored"]),
                                   prevented_loss=bool(withheld["lost"]),
                                   withheld_correction=bool(withheld["restored"]))
        if feedback is not None:
            support_changes.update(feedback)
        if support_changes["passed"]:
            trials.append(trial("supported", supported, pairs, cut))
    best = max(trials, key=lambda t: (t["dev_changes"]["passed"], rank(t["dev"])))
    if support_changes is not None:
        best["support_changes"] = support_changes
    return best
