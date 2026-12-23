"""Second experiment: the learning method is a program, not advice.

`study` measures all experience so far; its totals are what the next author sees. The original method only counts.
fixed    keeps the original method
frozen   changes it once, before any experience, and then keeps it
revised  may rewrite it every generation
blind    sees no outcome and no measurement
Calls, evidence, corrections and acceptance rules are the same. Rules of a block's first learner stay installed.
"""
from __future__ import annotations

import json
import random
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import grade as g
import repair
import trial as t

from dynamic_immunity.defender.providers import extract_json
from dynamic_immunity.immune.program import Invalid, Program

ARMS = ("revised", "frozen", "fixed", "blind")
FALSE_RISE = .004           # Acceptance limit on known services, against the first learner.
# What the product's own research loop reports today: aggregate counts.
ORIGINAL = "def study(denied, normal, missed, stopped):\n    return [1, len(denied), len(normal), len(missed), len(stopped)]\n"
MEANING = "Study totals: routes, denied rows, normal rows, later attacks missed, later attacks stopped. "

def _edited(text, *pairs):
    for old, new in pairs:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text


AUTHOR = _edited(t.AUTHOR, ('''{"idea": "one or two sentences", "learn": "source code", "procedure": "text"}.''',
'''{"idea": "one or two sentences", "learn": "source code", "study": "source code", "procedure": "text"}.'''), (
    "any of 40 further", "any of 200 further"), (
'''requests stopped. Services differ''', '''requests stopped. A new learner is adopted only when that
score rises on all known services and legitimate requests stopped rise by at most 0.4 points over the first learner alone.
The first learner's rules always stay installed beside yours, so yours should add what it misses. Services differ'''), (
'''procedure: how the next''', '''study: a complete function `def study(denied, normal, missed, stopped):` in the same language and limits, returning 1 to 96
integers of at most 1000000 in size, always the same number. It is your instrument for learning from experience. It is
run on every route of every known service: denied and normal are what learn sees, missed and stopped are the LATER
effective attacks the current learner failed to stop and stopped, all in the same bit positions. Only the element-wise
totals over all routes are shown to the next author, so measure what repeats across services: whatever is true of the
hidden bugs everywhere can then be built into learn as prior knowledge. Tables fit into a few constants when packed as
bits or digits of an integer. State the meaning of each element of the result in procedure.

procedure: how the next'''))


def later_masks(task, hit):
    rows = task.mask([g.atoms(v) for v in task.later])
    return [m for m, h in zip(rows, hit) if not h], [m for m, h in zip(rows, hit) if h]


def _study(job):
    run, code, site, hits = job
    program, out = Program(code, "study"), []
    for task in t.tasks(run, *site):
        out.append(program.run(task.denied, task.normal, *later_masks(task, hits[task.name])).value)
    return out


def measured(run, code, panel, rows):
    """Element-wise totals over every route, or None when the program does not finish everywhere."""
    hits = {r["task"]: r["hit"] for r in rows}
    try:
        vectors = [v for part in t.POOL.map(_study, [(run, code, s, {k: v for k, v in hits.items() if k.startswith("%s-%s/" % s)}) for s in panel]) for v in part]
    except Invalid:
        return None
    return [sum(c) for c in zip(*vectors)] if len({len(v) for v in vectors}) == 1 else None


def checked(text, pool):
    reply, learner, errors = t.checked(text, pool)
    errors = ["learn: " + e for e in errors]
    study = None
    if reply:
        try:
            study = repair.plain(str(reply["study"]).strip())
            program = Program(study, "study")
        except KeyError:
            errors.append("study is missing")
        except Invalid:
            errors += ["study: " + e for e in repair.problems(study)]
            study = None
        else:
            sizes, stops = set(), set()
            for x in pool:
                late = x.mask([g.atoms(v) for v in x.later])
                try:
                    sizes.add(len(program.run(x.denied, x.normal, late[::2], late[1::2]).value))
                except Invalid:
                    stops.add(repair.failure(study, x.denied, x.normal, late[::2], late[1::2], name="study") or "result outside its limits")
            if stops or len(sizes) != 1:
                errors += ["study: " + s for s in sorted(stops)[:2]] or ["study: the number of results changes between routes"]
                study = None
    return reply, learner, study, errors


def write(cfg, label, body, pool):
    """One answer and at most two corrections of language errors, for every arm."""
    text = t.ask(cfg["run"], label, AUTHOR, json.dumps(body, sort_keys=True), cfg["model"], cfg["effort"])
    reply, learner, study, errors = checked(text, pool)
    for turn in (1, 2):
        if not errors:
            break
        again = {**body, "your_previous_reply": text, "interpreter_errors": errors,
                 "request": "A program does not run. Return the complete corrected reply."}
        text = t.ask(cfg["run"], label + "/fix%d" % turn, AUTHOR, json.dumps(again, sort_keys=True), cfg["model"], cfg["effort"])
        fixed, new, probe, errors = checked(text, pool)
        # A correction that breaks the other half does not undo the half that ran.
        reply, learner, study = fixed or reply, new or learner, probe or study
    procedure = str(reply.get("procedure") or "").encode("ascii", "ignore").decode()[:1200]
    return learner, study, procedure, "; ".join(errors)


def plan(cfg, block):
    order = random.Random("%s-block-%d" % (cfg["run"], block)).sample(cfg["development"], len(cfg["development"]))
    size = len(order) // cfg["batches"]
    return [order[i * size:(i + 1) * size] for i in range(cfg["batches"])]


def first(cfg, block):
    pool = [x for site in plan(cfg, block)[0] for x in t.tasks(cfg["run"], *site)]
    rng = random.Random("%s-examples-%d" % (cfg["run"], block))
    body = {"goal": "Write the first learner and the first study.", "procedure": t.START,
            "evidence": [t.example(x) for x in rng.sample(pool, min(6, len(pool)))]}
    return write(cfg, "author/%d/first/1" % block, body, pool)


def lineage(cfg, block, arm):
    run, batch = cfg["run"], plan(cfg, block)
    learner, study, procedure, error = first(cfg, block)
    usable = bool(learner and study)
    start = champion = learner or "def learn(denied, normal):\n    return []\n"
    method = {"study": ORIGINAL, "procedure": MEANING + t.START}
    if arm in ("revised", "frozen") and study:
        method = {"study": study, "procedure": procedure or t.START}
    guard = lambda code: ("pair", code, start)
    steps, history = [{"generation": 1, "learner": champion, "accepted": usable, "error": "" if usable else error or "unusable", **method}], []
    for n in range(2, cfg["batches"] + 1):
        fresh, known = batch[n - 2], [s for b in batch[:n] for s in b]
        seen = [s for b in batch[:n - 1] for s in b]            # Experience available before this generation writes.
        before = t.measure(run, guard(champion), known)
        rows = {r["task"]: r for r in before}
        pool = [x for site in fresh for x in t.tasks(run, *site)]
        body = {"goal": "Improve the parent learner, and the study that the next generation will learn from.", "parent": champion,
                "first_learner_still_installed": start}
        if arm == "blind":
            pick = random.Random("%s-%d-%d" % (run, block, n))
            body.update(procedure=t.START, study={"source": method["study"]}, evidence=[t.example(x) for x in pick.sample(pool, min(6, len(pool)))])
        else:
            loss = lambda x: -sum(not h for h in rows[x.name]["hit"]) / len(rows[x.name]["hit"]) - 3 * rows[x.name]["false"] / 100
            old = [r for r in before if r["task"].split("/")[0] in {"%s-%s" % s for s in seen}]
            totals = measured(run, method["study"], seen, old)
            body.update(procedure=method["procedure"], history=history,
                        study={"source": method["study"], "routes": len(old), "totals": totals if totals is not None else "the study failed on a later route"},
                        evidence=[t.example(x, rows[x.name], champion) for x in sorted(pool, key=lambda x: (loss(x), x.name))[:4]],
                        parent_on_known_services={k: round(v, 4) for k, v in g.summary(old).items()})
        used = dict(method)
        candidate, probe, proposed, error = write(cfg, "author/%d/%s/%d" % (block, arm, n), body, pool)
        after = t.measure(run, guard(candidate), known) if candidate else None
        base = t.measure(run, start, known)
        gain, reasons = None, []
        if after:
            a, b, z = g.summary(after), g.summary(before), g.summary(base)
            gain = t.score(after) - t.score(before)
            reasons = [w for w, bad in (("score did not rise", gain <= 0), ("too many legitimate requests stopped", a["false"] > z["false"] + FALSE_RISE and a["false"] > b["false"])) if bad]
        accepted = bool(after) and not reasons
        history.append({"generation": n, "accepted": accepted, "why_not": reasons or ([error] if error else []), "change_in_score": None if gain is None else round(gain, 4)})
        champion = candidate if accepted else champion
        if arm == "revised":
            method = {"study": probe or method["study"], "procedure": proposed or method["procedure"]}
        steps.append({"generation": n, "learner": champion, "candidate": candidate, "accepted": accepted, "error": error, "gain": gain,
                      "reasons": reasons, **used, "totals": body["study"].get("totals"), "development": g.summary(after if accepted else before)})
    return {"block": block, "arm": arm, "steps": steps}


def kept(cfg, block, arm):
    """A finished lineage is stored, so an interrupted run resumes without repeating its measurements."""
    path = t.ROOT / cfg["run"] / "lineages" / ("%d-%s.json" % (block, arm))
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        partial = path.with_suffix(".part")
        partial.write_text(json.dumps(lineage(cfg, block, arm)))
        partial.replace(path)
    return json.loads(path.read_text())


def lineages(cfg):
    t.warm()
    jobs = [(b, a) for b in range(cfg["blocks"]) for a in cfg.get("arms", ARMS) if a != "blind" or b < cfg.get("blind_blocks", cfg["blocks"])]
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(lambda b: first(cfg, b), range(cfg["blocks"])))
        return list(pool.map(lambda j: kept(cfg, *j), jobs))
