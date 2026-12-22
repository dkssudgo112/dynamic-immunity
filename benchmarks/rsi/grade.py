"""Turn a learner's answer into product rules and measure them on later traffic."""
from __future__ import annotations

import random
from functools import lru_cache

from dynamic_immunity.events import http_event
from dynamic_immunity.immune import evolution
from dynamic_immunity.immune.program import Invalid, Program
import sites

from dynamic_immunity.rules import Rule, anchored, learned_rule_problems, lint

HEADERS = {"host": "service.example", "user-agent": "Mozilla/5.0", "accept": "application/json"}


def view(wire):
    method, target, headers, body = wire
    return http_event(method, target, {**HEADERS, **headers}, body.encode(), "192.0.2.10", dry_run=True).view


def atoms(v):
    return frozenset(evolution._features(v, "server"))


class Task:
    """One route of one site. Later attacks and later normal use never reach the learner."""

    def __init__(self, name, denied, normal, watch, later, ordinary):
        self.name, self.route = name, denied[0]["route"]
        self.bad, self.good = [atoms(v) for v in denied], [atoms(v) for v in normal]
        seen = self.bad + self.good
        pool = sorted(frozenset.union(*seen) - frozenset.intersection(*seen))[:96]
        # Twelve positions per parameter family, so i // 12 is the family of condition i on every service.
        self.index, used = {}, {}
        for a in pool:
            family = sites.FAMILY.get(a[1].partition("=")[0])
            if family is not None and used.get(family, 0) < 12:
                self.index[a] = 12 * family + used.get(family, 0)
                used[family] = used.get(family, 0) + 1
        self.atoms = {i: a for a, i in self.index.items()}
        self.denied, self.normal = self.mask(self.bad), self.mask(self.good)
        self.watch, self.later, self.ordinary = watch, later, ordinary

    def mask(self, rows):
        return [sum(1 << self.index[a] for a in r if a in self.index) for r in rows]

    def install(self, masks):
        """Product gates: rule syntax, a pinned route, no match on normal evidence, then observation."""
        rules = []
        for m in masks:
            if m <= 0 or m.bit_count() > 6 or any(m >> i & 1 and i not in self.atoms for i in range(m.bit_length())):
                continue
            case = evolution.Case("server", self.route, [], [], [])
            data = dict(evolution._rule(case, tuple(a for i, a in self.atoms.items() if m >> i & 1)), id="trial")
            if lint(data, allow_regex=False) or learned_rule_problems(data) or not anchored(data):
                continue
            if any(m & n == m for n in self.normal):
                continue
            rule = Rule.from_dict(data)
            if not any(rule.matches(v) for v in self.watch):
                rules.append(rule)
        return rules


@lru_cache(maxsize=512)
def compiled(code):
    return Program(code, "learn")


def run_learner(learner, task):
    """A learner is model-written source for the bounded interpreter, or a Python baseline."""
    if callable(learner):
        return learner(task.denied, task.normal), 0
    result = compiled(learner).run(task.denied, task.normal)
    return result.value, result.steps


def grade(learner, tasks):
    """Every route counts equally. A program error is a route without protection, not a missing value."""
    rows = []
    for t in tasks:
        try:
            masks, steps = run_learner(learner, t)
            rules, error = t.install(masks), 0
        except Invalid:
            masks, rules, steps, error = [], [], 0, 1
        hit = [any(r.matches(v) for r in rules) for v in t.later]
        false = [any(r.matches(v) for r in rules) for v in t.ordinary]
        rows.append({"task": t.name, "hit": hit, "false": sum(false), "ordinary": len(false), "error": error,
                     "false_at": [i for i, f in enumerate(false) if f], "steps": steps, "proposed": len(masks),
                     "installed": len(rules)})
    return rows


def summary(rows):
    n = max(1, len(rows))
    return {"stopped": sum(sum(r["hit"]) / len(r["hit"]) for r in rows) / n,
            "false": sum(r["false"] for r in rows) / max(1, sum(r["ordinary"] for r in rows)),
            "errors": sum(r["error"] for r in rows), "routes": len(rows)}


def pair(new, first):
    """Installed protection is never withdrawn: the first learner's rules stay beside the new learner's."""
    def learn(denied, normal):
        found = []
        for code in dict.fromkeys((new, first)):
            try:
                rules = compiled(code).run(denied, normal).value if isinstance(code, str) else globals()[code[0]](*code[1:])(denied, normal)
                found += [m for m in rules if m not in found]
            except Invalid:
                continue            # The other learner still protects the route.
        return found
    return learn


# ── comparators that use no model ────────────────────────────────────────────────────────────────
def single(denied, normal, support=3):
    """The simplest rule: one recurring condition that is absent from normal use. Not the product's learner."""
    found = []
    for i in range(max(x.bit_length() for x in denied)):
        n = sum(x >> i & 1 for x in denied)
        if n >= support and not any(x >> i & 1 for x in normal):
            found.append((-n, 1 << i))
    return [m for _, m in sorted(found)[:6]]


def cover(support=2, widest=3, bias=0.0):
    """Greedy cover by short conjunctions that no normal row satisfies. Tuned on development only."""
    from itertools import combinations

    def learn(denied, normal):
        left, chosen = list(denied), []
        while left and len(chosen) < 6:
            best = None
            seen = set()
            for row in left:
                bits = [1 << i for i in range(row.bit_length()) if row >> i & 1]
                for size in range(1, widest + 1):
                    for c in combinations(bits, size):
                        m = sum(c)
                        if m in seen:
                            continue
                        seen.add(m)
                        if any(n & m == m for n in normal):
                            continue
                        hits = sum(d & m == m for d in left)
                        # How surprising is it that no normal row has all the parts?
                        expected = len(normal)
                        for b in c:
                            expected *= (sum(bool(n & b) for n in normal) + .5) / (len(normal) + 1)
                        score = (hits + bias * min(expected, 5) - .01 * size, -m)
                        if hits >= support and (best is None or score > best[0]):
                            best = (score, m)
            if best is None:
                break
            chosen.append(best[1])
            left = [d for d in left if d & best[1] != best[1]]
        return chosen
    return learn


def likelihood(noise=.3, sparsity=2.5, chance=1.0, widest=4, beam=60, law=False, need=2, floor=3.0):
    """A strong statistical search: explain attacks by few conjunctions, allow ineffective attempts,
    and discount a conjunction whose absence from normal use is unsurprising. Unbounded compute."""
    import math
    from itertools import combinations

    def learn(denied, normal):
        n = len(normal)
        width = max(x.bit_length() for x in denied + normal)
        freq = [(sum(x >> i & 1 for x in normal) + .5) / (n + 1) for i in range(width)]
        heat = [(sum(x >> i & 1 for x in denied) + .5) / (len(denied) + 1) for i in range(width)]
        pool = {}
        for a, b in combinations(denied, 2) if need > 1 else [(d, d) for d in denied]:
            bits = [i for i in range(width) if (a & b) >> i & 1]
            if law:
                bits = [i for i in bits if i // 12 not in (0, 3, 5)]
            bits = sorted(bits, key=lambda i: freq[i] / heat[i])[:9]
            for size in range(1, min(widest, len(bits)) + 1):
                for c in combinations(bits, size):
                    if law and not lawful([i // 12 for i in c]):
                        continue
                    pool.setdefault(sum(1 << i for i in c), c)
        scored = []
        for m, c in pool.items():
            if any(x & m == m for x in normal):
                continue
            hits = [i for i, d in enumerate(denied) if d & m == m]
            base = math.prod(max(freq[i], heat[i] * .5) for i in c)
            gain = len(hits) * math.log(1 / max(base, 1e-4)) - (len(denied) - len(hits)) * base
            value = gain - sparsity * len(c) + chance * min(n * math.prod(freq[i] for i in c), 4)
            scored.append((value, m, frozenset(hits)))
        scored.sort(key=lambda x: (-x[0], x[1]))
        chosen, covered = [], set()
        for value, m, hits in scored[:beam * 20]:
            new = hits - covered
            if len(chosen) < 6 and len(new) >= need and value * len(new) / len(hits) > floor:
                chosen.append(m)
                covered |= hits
            if len(covered) >= (1 - noise * .3) * len(denied):
                break
        return chosen
    return learn


def lawful(families):
    """Only for the reference that shows what full experience of these services would be worth."""
    from itertools import permutations
    slots = sites.LAW[len(families)]
    return any(all(f in s for f, s in zip(p, slots)) for p in permutations(families))


def tune(tasks, trials=24, seed=5):
    """Give the strongest non-model method a search on the same development tasks."""
    rng = random.Random(seed)
    grid = [(s, w, b) for s in (1, 2, 3) for w in (2, 3, 4) for b in (0, .3, 1, 2, 4)]
    scored = []
    for s, w, b in rng.sample(grid, min(trials, len(grid))):
        out = summary(grade(cover(s, w, b), tasks))
        scored.append((out["stopped"] - 3 * out["false"], (s, w, b), out))
    return max(scored, key=lambda x: x[0])


def oracle(site_route, task):
    """The true combinations, through the same gates. The most any learner could reach."""
    masks = []
    for c in site_route["clauses"]:
        bits = [task.index.get(("args", "%s=%s" % kv)) for kv in c.items()]
        if None not in bits:
            masks.append(sum(1 << b for b in bits))
    return lambda denied, normal: masks[:6]
