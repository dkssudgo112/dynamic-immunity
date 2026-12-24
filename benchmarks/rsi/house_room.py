"""Draft. What the first method gains from the cases of 1 to 10 services, on four services it has not met, for 48 companies.

    python3 benchmarks/rsi/house_room.py         about three minutes on 48 processes, no model
"""
import random
import sys
import time
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parents[2] / "src")]
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

import house as h
import house_method as method0

from dynamic_immunity.immune.program import Program

def code(case):
    """Role times twelve plus a place: what ordinary use has first, most frequent first, then what only the intruder sent."""
    page, freq = case["page"], Counter()
    for a in case["normal"]: freq.update(a.items())
    extra = [x for a in case["denied"] + case["later"] for x in a.items()]
    used, index = Counter(), {}
    for item in [x for x, _ in sorted(freq.items(), key=lambda t: (-t[1], t[0]))] + sorted(set(extra)):
        role = h.ROLES.index(page["role"][item[0]])
        if item not in index and used[role] < 12:
            index[item] = 12 * role + used[role]; used[role] += 1
    mask = lambda rows: [sum(1 << index[x] for x in a.items() if x in index) for a in rows]
    return {"denied": mask(case["denied"]), "normal": mask(case["normal"]), "later": mask(case["later"]), "seen": mask(case["seen"]), "watch": mask(case["watch"]), "ordinary": mask(case["ordinary"])}

def grade(c, rules):
    rules = [m for m in rules if m > 0 and not any(w & m == m for w in c["normal"] + c["watch"])]
    f = lambda rows: sum(any(r & m == m for m in rules) for r in rows) / len(rows)
    return f(c["later"]), f(c["ordinary"])

def lessons(program, cases):
    total = None
    for c in cases:
        v = program.run(c["denied"], c["normal"], c["seen"][:40], c["seen"][40:]).value
        total = v if total is None else [a + b for a, b in zip(total, v)]
    return total

def company_cases(company, services, start=0):
    out = []
    for n in range(start, start + services):
        made = []
        for i, p in enumerate(h.service(company, n)):
            c = h.case(company, n, i, p)
            rng = random.Random("seen-%s-%s-%s" % (company, n, i))
            c["seen"] = h.attack(p, rng, 45, [1] * len(p["clauses"])) + h.probe(p, rng, 15, [1] * len(p["clauses"]))
            rng.shuffle(c["seen"])
            made.append(code(c))
        out.append(made)
    return out

def one(company, method=(method0.REFLECT, method0.RECALL), counts=(1, 2, 4, 7, 10)):
    reflect, recall = Program(method[0], "reflect"), Program(method[1], "recall")
    sites, test = company_cases(company, 10), [c for s in company_cases(company, 4, 10) for c in s]
    out, steps = {}, 0
    def score(name, learned, also=None):
        nonlocal steps
        got = []
        for c in test:
            r = recall.run(c["denied"], c["normal"], learned); steps = max(steps, r.steps)
            got.append(grade(c, r.value + (recall.run(c["denied"], c["normal"], also).value if also is not None else [])))
        out[name] = tuple(sum(x) / len(x) for x in zip(*got))
    score("no experience", [])
    for k in counts:
        t = lessons(reflect, [c for s in sites[:k] for c in s])
        score("own %d" % k, t)
        score("own %d + none" % k, t, [])
    foreign = lessons(reflect, [c for s in company_cases(company + "-x", 10) for c in s])
    score("foreign 10", foreign); score("foreign 10 + none", foreign, [])
    out["steps"] = (steps, 0)
    return out

if __name__ == "__main__":
    t = time.time()
    with ProcessPoolExecutor(48) as pool:
        rows = list(pool.map(one, ["c%d" % i for i in range(48)]))
    for name in rows[0]:
        a = [r[name][0] for r in rows]; b = [r[name][1] for r in rows]
        print("%-18s stopped %.1f%%  ordinary refused %.2f%%" % (name, 100 * sum(a) / len(a), 100 * sum(b) / len(b)) if name != "steps" else "most steps %d, %.0f s" % (max(a), time.time() - t))
