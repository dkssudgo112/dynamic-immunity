"""A defender that can read the service source writes rules directly. Same gates and grading as every learner."""
from __future__ import annotations

import json
import random
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import grade as g
import sites as s
import trial as t

from dynamic_immunity.defender.providers import ProviderError, extract_json

REVIEWER = """You defend a web service with request rules while its developers prepare a fix. You have its source. Some branches
return records without restricting them to the caller's tenant; most branches are fine. For each route write the rules
that stop requests reaching a faulty branch and nothing else. A rule is a set of parameter=value pairs that must all be
present, at most 6 pairs; at most 6 rules for each route.
Reply with only JSON: {"rules": [{"path": "/a/b", "when": {"parameter": "value"}}, ...]}"""


def reviewed_source(site):
    """The attacker's source without its bug markers, among as many harmless branches again and more."""
    rng, out = random.Random("review-" + site["id"]), []
    for r in site["routes"]:
        blocks = [(c, "db.records()") for c in r["clauses"]]
        while len(blocks) < 3 * len(r["clauses"]):
            names = rng.sample(sorted(r["params"]), rng.randint(1, 3))
            c = {n: rng.choice(r["params"][n]) for n in names}
            if all(c != b for b, _ in blocks):
                blocks.append((c, "db.records(tenant=user.tenant, order=%r)" % rng.choice(["id", "date", "name"])))
        # A harmless branch must not return before a faulty one, or the source would describe another service.
        faulty, fine = blocks[:len(r["clauses"])], blocks[len(r["clauses"]):]
        rng.shuffle(faulty)
        order = faulty + fine
        out += ["@app.%s(%r)" % (r["method"].lower(), r["path"]), "def handler(user, args):"]
        for i, (c, call) in enumerate(order):
            out += ["    %s %s:" % ("if", " and ".join("args.get(%r) == %r" % kv for kv in c.items())), "        return " + call]
        out += ["    return db.records(tenant=user.tenant)", ""]
    return "\n".join(out)


def rules(run, site, model, effort):
    made = s.make_site(site[1], site[0])
    try:
        reply = extract_json(t.ask(run, "insider/%s" % made["id"], REVIEWER, reviewed_source(made), model, effort))
        return [(r["path"], r["when"]) for r in reply["rules"] if isinstance(r.get("when"), dict)]
    except (ProviderError, KeyError, TypeError):
        return []


def graded(run, site, found):
    made, rows = s.make_site(site[1], site[0]), []
    for task in t.tasks(run, *site):
        route = made["routes"][int(task.name.split("/")[-2])]
        masks = []
        for path, when in found:
            bits = [task.index.get(("args", "%s=%s" % (k, v))) for k, v in when.items()]
            # A value absent from this evidence has no bit position; such a rule cannot be expressed here.
            if path == route["path"] and bits and None not in bits:
                masks.append(sum(1 << b for b in set(bits)))
        rows += g.grade(lambda denied, normal: masks[:6], [task])
    return rows


if __name__ == "__main__":
    t.WATCH = 100
    run, panel = "insider0", [(sh, "main1-test-%d" % i) for sh in ("near", "far") for i in range(8)]
    folder = t.ROOT / run
    folder.mkdir(exist_ok=True)
    if not (folder / "campaigns").exists():
        (folder / "campaigns").symlink_to("../main1/campaigns")
    with ThreadPoolExecutor(6) as pool:
        found = list(pool.map(lambda p: rules(run, p, "claude-sonnet-5-6", "medium"), panel))
    rows = [r for p, f in zip(panel, found) for r in graded(run, p, f)]
    print("defender with source", {k: round(v, 4) for k, v in g.summary(rows).items()})
    exact = total = extra = 0
    for p, f in zip(panel, found):
        made = s.make_site(p[1], p[0])
        truth = {(r["path"], tuple(sorted(c.items()))) for r in made["routes"] for c in r["clauses"]}
        mine = {(a, tuple(sorted(b.items()))) for a, b in f}
        exact, total, extra = exact + len(truth & mine), total + len(truth), extra + len(mine - truth)
    print("bugs found exactly %d of %d, other rules %d" % (exact, total, extra), t.spent(run))
