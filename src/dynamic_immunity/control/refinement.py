"""Recover safe subsets of a rejected advisory from delayed counterexamples."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from itertools import combinations

from .model import exact, require
from ..immune.corroboration import project
from ..immune.episode_order import OrderPolicy
from ..immune.invariance import Condition, InvariantPolicy, counts, retained, safe, separated
from ..immune.program import Program
from ..immune.rehearsal import eligible

METRICS = ("new", "mixed", "actors", "streams", "periods", "latest", "outside_largest",
           "worst_period", "width", "near_normal", "distinct_inputs", "old_overlap")
VOLUME = "def rank(counts):\n return [counts[0]]"


def seed(data):
    InvariantPolicy([], [], [data])
    return Condition(**dict(data, detail=tuple(data["detail"])))


def free(rule):
    return tuple(i for i in range(64) if i not in retained(rule.drop) and i not in rule.detail)


def _settings(plan, original, field):
    exact(plan, ("observations", "width", "minimum", field))
    bits = plan["observations"]
    require(type(bits) is list and len(bits) == 6)
    require(all(type(i) is int and i in free(original) for i in bits) and bits == sorted(set(bits)))
    require(type(plan["width"]) is int and 1 <= plan["width"] <= 3)
    require(type(plan["minimum"]) is int and 2 <= plan["minimum"] <= 8)


def validate(plan, original):
    _settings(plan, original, "rank")
    require(type(plan["rank"]) is str and len(plan["rank"]) <= 800)
    scorer = Program(plan["rank"], "rank")
    for value in (0, 1, 50000):
        scorer.run([value] * len(METRICS), fuel=900)
    return scorer


def linear(plan, original):
    """A bounded signed dot product. No source text, clipping or floating point."""
    _settings(plan, original, "weights")
    weights = plan["weights"]
    require(type(weights) is list and len(weights) == len(METRICS))
    require(all(type(x) is int and abs(x) <= 100_000 for x in weights) and max(weights) > 0)
    return tuple(weights)


@dataclass(frozen=True)
class Branch:
    bits: tuple
    value: int

    def matches(self, values):
        return project(values, self.bits) == self.value

    def export(self):
        return dict(bits=list(self.bits), value=self.value)


def branch(data, original):
    exact(data, ("bits", "value"))
    bits, value = data["bits"], data["value"]
    require(type(bits) is list and 1 <= len(bits) <= 3)
    require(all(type(i) is int and i in free(original) for i in bits) and bits == sorted(set(bits)))
    require(type(value) is int and 0 <= value < 2 ** len(bits))
    return Branch(tuple(bits), value)


class RefinedPolicy(OrderPolicy):
    """The v4 rules fire first. The whole failed proposal is never installed."""
    def __init__(self, stages, extensions, rejected, repairs):
        super().__init__(stages, extensions)
        self.original_count = len(self.rules)
        original = seed(rejected)
        require(type(repairs) is list and 1 <= len(repairs) <= 4)
        prefix = retained(original.drop)
        used = prefix + original.detail
        code = original.context | original.value << len(prefix)
        for item in repairs:
            part = branch(item, original)
            entry = (list(used + part.bits), {code | part.value << len(used)})
            require(entry not in self.rules)
            self.rules.append(entry)


def candidates(parent, rows, original):
    rows = eligible(parent, rows)
    targets = separated(rows)
    subset = [r for r in rows if original is None or original.matches(r.values)]
    return subset, targets


def covers(path, row):
    return any(b.matches(row.values) for b in path)


class Repair:
    def __init__(self, parent, original, groups, *, restart=False):
        require(1 <= len(groups) <= 4 and sum(map(len, groups)) <= 50_000)
        self.original = original
        self.periods = len(groups)
        self.rows, self.weights = [], []
        self.table = defaultdict(list)
        for period, rows in enumerate(groups):
            pool, targets = candidates(parent, rows, None if restart else original)
            for r in pool:
                self.table[r.values].append(len(self.rows))
                self.rows.append(r)
                self.weights.append((period, r.values in targets))
        self.grades = counts(self.rows)
        self.blocked = {r.values for r in self.rows if r.verdict != 1}
        self.ambiguous = sum(r.verdict == 1 and r.values in self.blocked for r in self.rows)
        self.reject = [r.values for r in self.rows if r.verdict != 1]

    def survivors(self, path):
        return tuple(b for b in path if not any(b.matches(v) for v in self.blocked))

    def probes(self, path=()):
        """Positive cases retained by a one-bit repair, never sampled raw events."""
        old = self.survivors(path)
        rows = [(v, ids) for v, ids in self.table.items() if v not in self.blocked
                and not any(b.matches(v) for b in old)]
        probes = []
        for j in free(self.original):
            avoid = {v[j] for v in self.blocked}
            hits = [i for v, ids in rows if v[j] not in avoid for i in ids]
            probes.append((j, len(hits), sum(self.weights[i][1] for i in hits)))
        return sorted(probes, key=lambda x: (-x[1], -x[2], x[0]))

    def options(self, path, plan):
        if not self.grades[1]:
            return
        prior = {v for v in self.table if any(b.matches(v) for b in path)}
        for n in range(1, plan["width"] + 1):
            for bits in combinations(plan["observations"], n):
                negatives = {project(v, bits) for v in self.blocked}
                buckets, overlaps = defaultdict(list), Counter()
                for v, ids in self.table.items():
                    index = project(v, bits)
                    if index in negatives:
                        continue
                    if v in prior:
                        overlaps[index] += len(ids)
                    else:
                        buckets[index].extend(ids)
                for index, ids in buckets.items():
                    # Require support from distinct subjects within at least one
                    # period. Local integer identities can restart between periods.
                    actors = defaultdict(set)
                    streams, variants, periods = set(), set(), Counter()
                    mixed = 0
                    for i in ids:
                        r = self.rows[i]
                        p, target = self.weights[i]
                        actor = (r.source, r.actor) if type(r.actor) is int else r.actor
                        actors[p].add(actor)
                        streams.add((p, r.source))
                        variants.add(r.values)
                        periods[p] += 1
                        mixed += target
                    support = max(map(len, actors.values()))
                    if support < plan["minimum"]:
                        continue
                    near = sum((index ^ y).bit_count() == 1 for y in negatives)
                    stats = (len(ids), mixed, support, len(streams), len(periods), periods[self.periods - 1],
                             len(ids) - max(periods.values()), min(periods[j] for j in range(self.periods)),
                             n, near, len(variants), overlaps[index])
                    yield Branch(bits, index), stats

    def score_report(self, previous, method):
        """Expose saturation without changing the candidate set or breaking ties differently."""
        rank = validate(method, self.original)
        scores = Counter(rank.run(stats, fuel=900).value[0]
                         for _, stats in self.options(self.survivors(previous), method))
        top = max(scores, default=None)
        return dict(distinct=len(scores), maximum=top, top_ties=scores[top], at_limit=scores[1_000_000])

    def advance(self, previous, plan, *, weighted=False):
        require(len(previous) < 4)
        if weighted:
            weights = linear(plan, self.original)
        else:
            scorer = validate(plan, self.original)
        kept = self.survivors(previous)
        pool = []
        for candidate, stats in self.options(kept, plan):
            if weighted:
                value = sum(w * x for w, x in zip(weights, stats, strict=True))
            else:
                value = scorer.run(stats, fuel=900).value[0]
            pool.append((value, stats, candidate))
        summary = dict(grades=self.grades, indistinguishable=self.ambiguous,
                       removed=len(previous) - len(kept), options=len(pool), selected=None, metrics=[])
        if weighted:
            maximum = max((entry[0] for entry in pool), default=None)
            tied = [b for score, _, b in pool if score == maximum]
            # Count distinct incremental decisions, not just syntactically distinct branches.
            remaining = [v for v in self.table if not any(b.matches(v) for b in kept)]
            outcomes = {bytes(b.matches(v) for v in remaining) for b in tied}
            summary["ranking"] = dict(maximum=maximum, top_ties=len(tied), outcomes=len(outcomes))
        if pool:
            # Equal scores keep the shortest, then earliest lexicographic split.
            value, stats, selected = min(pool, key=lambda v: (-v[0], len(v[2].bits), v[2].bits, v[2].value))
            summary.update(selected=selected.export(), metrics=list(stats), score=value)
            kept += (selected,)
        summary["retained"] = sum(r.verdict == 1 and covers(kept, r) for r in self.rows)
        require(not any(r.verdict != 1 and covers(kept, r) for r in self.rows))
        return kept, summary


def confirm(path, rows):
    """A later independent review may reject a branch, never replace it."""
    survivors = ()
    decisions = []
    normal = any(r.verdict == 0 for r in rows)
    for part in path:
        matched = counts(r for r in rows if part.matches(r.values) and not covers(survivors, r))
        ok = normal and safe(matched)
        if ok:
            survivors += (part,)
        decisions.append(dict(matched=matched, accepted=ok))
    return survivors, decisions


FORMAT = "di.refinement-study.v1"
WEIGHTED = "di.refinement-study.v2"
FORMATS = (FORMAT, WEIGHTED)


def plan(data):
    exact(data, ("format", "rejected", "records", "rounds"))
    require(data["format"] in FORMATS)
    original = seed(data["rejected"])
    lengths, rounds = data["records"], data["rounds"]
    require(type(lengths) is list and 2 <= len(lengths) <= 5)
    require(all(type(n) is int and 1 <= n <= 16 for n in lengths))
    require(type(rounds) is list and len(rounds) == len(lengths) - 1)
    for step in rounds:
        if data["format"] == WEIGHTED:
            linear(step, original)
        else:
            validate(step, original)
    return data


def contrast(path, reference, rows):
    """Paired changes on the same rows. Totals alone can hide displaced hits."""
    gained, lost = [], []
    for row in rows:
        a, b = covers(path, row), covers(reference, row)
        if a != b:
            (gained if a else lost).append(row)
    return dict(gained=counts(gained), lost=counts(lost))


def reachability(options, review, targets, kept):
    """Upper bound on this confirmation period only, without returning an oracle policy.

    A previously covered example can never increase marginal support. An admitted
    branch must be safe on its own since prior admitted branches never cover a
    negative. The union counts each row once and ignores the one-branch-per-round cap.
    """
    offered = defaultdict(set)
    for part in options:
        offered[part.bits].add(part.value)
    positives = Counter(r.values for r in review if r.verdict == 1)
    blocked = {r.values for r in review if r.verdict != 1}
    possible = set()
    passed = 0
    if any(r.verdict == 0 for r in review):
        for bits, codes in offered.items():
            safe_codes = codes - {project(v, bits) for v in blocked}
            active = set()
            for values in positives:
                code = project(values, bits)
                if code in safe_codes:
                    possible.add(values)
                    active.add(code)
            passed += len(active)
    selected = {v for v in positives if any(b.matches(v) for b in kept)}
    require(selected <= possible)

    def total(signatures):
        return dict(hits=sum(positives[v] for v in signatures),
                    mixed=sum(positives[v] for v in signatures if v in targets))

    return dict(candidates=len(options), admissible=passed, available=total(positives),
                upper_bound=total(possible), selected=total(selected))


def select(history, data):
    plan(data)
    original = seed(data["rejected"])
    records = data["records"]
    require(sum(records) == len(history.periods))
    groups, start, index, end = [], 0, 0, None
    for size in records:
        times = history.periods[index:index + size]
        require(end is None or min(t[0] for t in times) > end, "overlapping repair periods")
        end = max(t[1] for t in times)
        stop = times[-1][2]
        groups.append(history.rows[start:stop])
        index, start = index + size, stop
    weighted = data["format"] == WEIGHTED
    path, progress, comparisons = (), [], []
    options = set()
    for j, step in enumerate(data["rounds"]):
        lab = Repair(history.policy, original, groups[:j + 1])
        fixed = dict(data["rounds"][0], observations=step["observations"])
        reference, _ = lab.advance(path, fixed, weighted=weighted)
        previous = path
        path, record = lab.advance(previous, step, weighted=weighted)
        if weighted:
            options.update(b for b, _ in lab.options((), step))
            record["training_change"] = contrast(path, reference, lab.rows)
            comparisons.append((path, reference))
        else:
            record["ranking"] = lab.score_report(previous, step)
        record["different"] = path != reference
        progress.append(record)
    review, targets = candidates(history.policy, groups[-1], original)
    kept, checks = confirm(path, review)
    policy = None
    state = "no_confirmed_gain"
    if not lab.grades[1]:
        state = "no_confirmed_error"
    elif not any(r.verdict == 0 for r in review):
        state = "missing_normal_controls"
    if kept:
        parts = [dict(features=bits, cells=sorted(cells)) for bits, cells in history.policy.rules]
        cut = len(history.policy.parent.rules)
        repairs = [r.export() for r in kept]
        RefinedPolicy(parts[:cut], parts[cut:], data["rejected"], repairs)
        policy = dict(format="di.corroboration.v7", fields=list(history.policy.fields),
                      missing_action=history.missing, stages=parts[:cut], extensions=parts[cut:],
                      rejected=data["rejected"], repairs=repairs)
        state = "independent_validation_required"
    result = dict(mode="offline_refinement", state=state, parent=history.template, records=sum(records),
                  eligible=len(history.rows), pending=history.pending, metrics=list(METRICS),
                  rounds=progress, control=counts(review), confirmation=checks, policy=policy)
    if weighted:
        # Report only after training. Never use these comparisons to reselect a branch.
        result["confirmation_reach"] = reachability(lab.survivors(options), review, targets, kept)
        result["same_parent"] = [
            dict(draft=contrast(a, b, review), confirmed=contrast(confirm(a, review)[0], confirm(b, review)[0], review))
            for a, b in comparisons
        ]
    return result
