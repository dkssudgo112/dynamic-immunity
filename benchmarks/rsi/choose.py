"""Third design: a new learning method replaces the old one only after it has taught better.

`method.py` replaces the study every generation without asking whether the new one helps. Here four answers are written
every generation from the same parent and evidence, and the best accepted learner survives, in every arm:
chosen   two answers use the kept method, two its proposed successor; the successor must win to be kept
revised  all use the newest method, which is always replaced
frozen   all use the first method, for good
Every arm therefore has the same number of calls, evidence, corrections and acceptance rules.
"""
from __future__ import annotations

import json
import random
import statistics
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import grade as g
import method as m
import trial as t

ARMS = ("chosen", "revised", "frozen")
DRAWS = 2                   # Answers per method and generation.
EMPTY = "def learn(denied, normal):\n    return []\n"


def by_service(rows):
    out = {}
    for r in rows:
        out.setdefault(r["task"].rsplit("/", 2)[0], []).append(r)
    return {k: t.score(v) for k, v in out.items()}


def better(old, new, unseen):
    """Does the new method teach reliably better? old, new: graded rows of each answer written with that method.

    Answers to one prompt differ, so one answer each says little about a method: here the worst new answer must beat
    the best old one, which equal methods with two answers each do one time in six. The mean gain must also exceed one
    standard error across services and hold on services no author had seen. Otherwise the old method stays.
    """
    a, b = [by_service(x) for x in old], [by_service(x) for x in new]
    d = {k: statistics.mean(x[k] for x in b) - statistics.mean(x[k] for x in a) for k in a[0]}
    fresh = statistics.mean(d[k] for k in d if k in unseen)
    mean, error = statistics.mean(d.values()), statistics.stdev(d.values()) / len(d) ** .5
    apart = min(map(t.score, new)) > max(map(t.score, old))
    return {"mean": round(mean, 4), "error": round(error, 4), "unseen": round(fresh, 4), "every_answer_better": apart,
            "replaced": apart and fresh > 0 and mean > error}


def lineage(cfg, block, arm):
    run, batch = cfg["run"], m.plan(cfg, block)
    learner, study, procedure, error = m.first(cfg, block)
    usable = bool(learner and study)
    start = champion = learner or EMPTY
    kept = {"study": study or m.ORIGINAL, "procedure": (procedure if study else "") or m.MEANING + t.START}
    rival, history, trials = None, [], []
    guard = lambda code: ("pair", code, start)
    steps = [{"generation": 1, "learner": champion, "accepted": usable, "error": "" if usable else error or "unusable", "method": kept}]
    for n in range(2, cfg["batches"] + 1):
        fresh, known, seen = batch[n - 2], [s for b in batch[:n] for s in b], [s for b in batch[:n - 1] for s in b]
        unseen = {"%s-%s" % s for s in batch[n - 1]}
        before, base = t.measure(run, guard(champion), known), g.summary(t.measure(run, start, known))
        rows = {r["task"]: r for r in before}
        old = [r for r in before if r["task"].rsplit("/", 2)[0] not in unseen]
        pool = [x for site in fresh for x in t.tasks(run, *site)]
        loss = lambda x: -sum(not h for h in rows[x.name]["hit"]) / len(rows[x.name]["hit"]) - 3 * rows[x.name]["false"] / 100
        shared = {"goal": "Improve the parent learner, and the study that the next generation will learn from.", "parent": champion,
                  "first_learner_still_installed": start, "history": list(history),
                  "evidence": [t.example(x, rows[x.name], champion) for x in sorted(pool, key=lambda x: (loss(x), x.name))[:4]],
                  "parent_on_known_services": {k: round(v, 4) for k, v in g.summary(old).items()}}
        if arm == "chosen":
            shared["earlier_methods_compared"] = list(trials)

        def attempt(job):
            i, used = job
            totals = m.measured(run, used["study"], seen, old)
            body = {**shared, "procedure": used["procedure"], "study": {"source": used["study"], "routes": len(old),
                    "totals": totals if totals is not None else "the study failed on a later route"}}
            candidate, probe, proposed, error = m.write(cfg, "author/%d/%s/%d-%d" % (block, arm, n, i), body, pool)
            after = t.measure(run, guard(candidate), known) if candidate else None
            reasons = [error or "unusable"]
            if after:
                a, b = g.summary(after), g.summary(before)
                reasons = [w for w, bad in (("score did not rise", t.score(after) <= t.score(before)),
                           ("too many legitimate requests stopped", a["false"] > base["false"] + m.FALSE_RISE and a["false"] > b["false"])) if bad]
            following = {"study": probe, "procedure": proposed or used["procedure"]} if probe else None
            return {"candidate": candidate, "after": after, "reasons": reasons, "next": following, "error": error, "totals": totals}

        with ThreadPoolExecutor(2 * DRAWS) as four:
            tried = list(four.map(attempt, enumerate([kept] * DRAWS + [rival or kept] * DRAWS)))
        good = [x for x in tried if not x["reasons"]]
        best = max(good, key=lambda x: t.score(x["after"])) if good else None
        # The answer whose learner did better also proposes the next method.
        lead = max(tried, key=lambda x: t.score(x["after"]) if x["after"] else float("-inf"))
        duel, used = None, [kept, rival or kept]
        if arm == "chosen":
            if rival:
                # An unusable answer leaves the parent in place, so that is what it is worth.
                duel = better(*([x["after"] or before for x in part] for part in (tried[:DRAWS], tried[DRAWS:])), unseen)
                trials.append({"generation": n, **duel})
                kept = rival if duel["replaced"] else kept
            rival = lead["next"]
        elif arm == "revised":
            kept = lead["next"] or kept
        gain = t.score(best["after"]) - t.score(before) if best else None
        champion = best["candidate"] if best else champion
        history.append({"generation": n, "accepted": bool(best), "why_not": [] if best else sorted({r for x in tried for r in x["reasons"]}),
                        "change_in_score": None if gain is None else round(gain, 4)})
        steps.append({"generation": n, "learner": champion, "accepted": bool(best), "gain": gain, "methods": used, "duel": duel,
                      "tried": [{k: x[k] for k in ("candidate", "reasons", "error", "totals")} for x in tried],
                      "development": g.summary(best["after"] if best else before)})
    return {"block": block, "arm": arm, "steps": steps}


def stored(cfg, block, arm):
    path = t.ROOT / cfg["run"] / "lineages" / ("%d-%s.json" % (block, arm))
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        partial = path.with_suffix(".part")
        partial.write_text(json.dumps(lineage(cfg, block, arm)))
        partial.replace(path)
    return json.loads(path.read_text())


def lineages(cfg):
    t.warm()
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda b: m.first(cfg, b), range(cfg["blocks"])))
        return list(pool.map(lambda j: stored(cfg, *j), [(b, a) for b in range(cfg["blocks"]) for a in cfg.get("arms", ARMS)]))
