"""Draft. How much could earlier cases help on a new service? The same idea as house_method.py in plain Python, and its upper bound.

    python3 benchmarks/rsi/house_plain.py        about ten seconds, no model
"""
import math
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from itertools import combinations

import house as h

def atoms(args): return frozenset(args.items())

def candidates(denied, widest=3, support=2):
    pool = {}
    rows = [atoms(d) for d in denied]
    for i, r in enumerate(rows):
        items = sorted(r)
        for size in range(1, widest + 1):
            for c in combinations(items, size):
                pool.setdefault(frozenset(c), set()).add(i)
    return {c: hits for c, hits in pool.items() if len(hits) >= support}

def learn(page, denied, normal, prior=None, weight=1.0, support=2, floor=0.0, bias=1.0, narrow=.5):
    """Greedy cover: how surprising is it that no ordinary request has the whole, and how likely is a cause of this kind?"""
    known = [atoms(n) for n in normal]
    pool = {c: hits for c, hits in candidates(denied, support=support).items() if not any(c <= n for n in known)}
    freq = Counter(a for n in known for a in n)
    heat = Counter(a for d in denied for a in atoms(d))
    n, m = len(known), len(denied)
    score = {}
    for c, hits in pool.items():
        expected = n * math.prod((freq[a] + .5) / (n + 1) for a in c)          # ordinary requests that should have had it
        chance = m * math.prod((heat[a] + .5) / (m + 1) for a in c)            # attack requests that would have it anyway
        s = bias * min(expected, 5) - narrow * len(c)
        if prior is not None:
            s += weight * prior(frozenset(page["role"][k] for k, _ in c))
        score[c] = (s, chance)
    left, chosen = set(range(m)), []
    while left and len(chosen) < 6:
        best = max(((len(hits & left) + score[c][0], sorted(c), c) for c, hits in pool.items() if len(hits & left) >= support), default=None, key=lambda x: (x[0], x[1]))
        if best is None or best[0] < floor:
            break
        chosen.append(best[2]); left -= pool[best[2]]
    return chosen

def install(case, chosen):
    watch = [atoms(a) for a in case["watch"]]
    return [c for c in chosen if not any(c <= w for w in watch)]

def grade(case, rules):
    hit = sum(any(c <= atoms(a) for c in rules) for a in case["later"]) / len(case["later"])
    false = sum(any(c <= atoms(a) for c in rules) for a in case["ordinary"]) / len(case["ordinary"])
    return hit, false

def hindsight(case):
    """The explanation once everything the intruder did later is known as well."""
    more = case["denied"] + case["later"]
    return learn(case["page"], more, case["normal"] + case["watch"], support=4)

def experience(cases):
    """Log odds of a set of roles being a cause, from hindsight explanations. Smoothed towards the size of the set."""
    seen, sizes = Counter(), Counter()
    for c in cases:
        for roles in {frozenset(c["page"]["role"][k] for k, _ in rule) for rule in hindsight(c)}:
            seen[roles] += 1; sizes[len(roles)] += 1
    chances = Counter()
    for c in cases:
        for size in (1, 2, 3):
            for roles in combinations(sorted(set(c["page"]["role"].values())), size): chances[frozenset(roles)] += 1
    total = sum(sizes.values()) or 1
    def prior(roles):
        size = len(roles)
        base = (sizes[size] + 1) / (total + 3) / math.comb(len(h.ROLES), size) * 4
        return math.log((seen[roles] + base) / (chances[roles] + 1))
    return prior

def oracle(case):
    law = set(h.law(case["company"]))
    return lambda roles: 6.0 if roles in law else -6.0

def one(company):
    out = {}
    sites = [[dict(h.case(company, n, i, p), company=company) for i, p in enumerate(h.service(company, n))] for n in range(14)]
    train, test = sites[:10], [c for s in sites[10:] for c in s]
    def score(name, fn):
        got = [grade(c, install(c, fn(c))) for c in test]
        out[name] = (sum(a for a, _ in got) / len(got), sum(b for _, b in got) / len(got))
    score("no experience", lambda c: learn(c["page"], c["denied"], c["normal"]))
    for k in (1, 2, 4, 7, 10):
        for w in (.5, 1, 2):
            prior = experience([c for s in train[:k] for c in s])
            score("own %2d x%s" % (k, w), lambda c: learn(c["page"], c["denied"], c["normal"], prior, w, support=1 if w > 1 else 2))
    other = experience([dict(h.case(company + "-x", n, i, p), company=company) for n in range(10) for i, p in enumerate(h.service(company + "-x", n))])
    score("foreign 10 x1", lambda c: learn(c["page"], c["denied"], c["normal"], other, 1))
    score("law known", lambda c: learn(c["page"], c["denied"], c["normal"], oracle(c), 1, support=1))
    score("true clauses", lambda c: [atoms(x) for x in c["page"]["clauses"]])
    return out

if __name__ == "__main__":
    with ProcessPoolExecutor(48) as pool:
        rows = list(pool.map(one, ["c%d" % i for i in range(48)]))
    for name in rows[0]:
        a = [r[name][0] for r in rows]; b = [r[name][1] for r in rows]
        print("%-16s stopped %.1f%%  ordinary refused %.2f%%" % (name, 100 * sum(a) / len(a), 100 * sum(b) / len(b)))
