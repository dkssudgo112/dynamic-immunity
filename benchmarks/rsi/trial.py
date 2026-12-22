"""Matched lineages of model-written learners against model-written attack campaigns.

Every model call is text in, text out: no tools, files, settings or session
history. The attacker writes requests and this process sends them to a service
on 127.0.0.1. Calls are cached by their full prompt, so an interrupted run
resumes without asking again or choosing among repeated answers.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import grade as g
import repair
import sites as s

from dynamic_immunity.defender.providers import extract_json
from dynamic_immunity.immune.program import Invalid, Program

ROOT = Path(__file__).resolve().parents[2] / "runs" / "rsi"
GATE = threading.Semaphore(12)
LOCK = threading.Lock()
ARMS = ("revised", "fixed", "blind")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


# ── model calls ──────────────────────────────────────────────────────────────────────────────────
def ask(run, label, system, prompt, model, effort):
    """One answer per prompt. Only a transport failure is retried; a bad answer is a result."""
    folder = ROOT / run / "calls"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (label.replace("/", "_") + "-" + digest([label, system, prompt, model, effort])[:16] + ".json")
    if path.exists():
        return json.loads(path.read_text())["text"]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ANTHROPIC_", "DI_", "IMMUNITY_"))}
    argv = ["claude", "-p", "--output-format", "json", "--no-session-persistence", "--setting-sources", "",
            "--strict-mcp-config", "--tools", "", "--disable-slash-commands", "--system-prompt", system,
            "--model", model, "--effort", effort]
    error = ""
    for attempt in range(3):
        with GATE, tempfile.TemporaryDirectory(prefix="rsi-") as empty:
            start = time.time()
            try:
                done = subprocess.run(argv, input=prompt, capture_output=True, text=True, cwd=empty, env=env, timeout=900)
                data = json.loads(done.stdout)
                if not data.get("is_error"):
                    used = data.get("usage", {})
                    row = {"label": label, "model": model, "effort": effort, "attempt": attempt, "seconds": round(time.time() - start, 1),
                           "input": sum(used.get(k) or 0 for k in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")),
                           "output": used.get("output_tokens"), "usd": data.get("total_cost_usd"), "at": int(start)}
                    partial = path.with_suffix(".part")
                    partial.write_text(json.dumps({**row, "system": system, "prompt": prompt, "text": data["result"]}))
                    partial.replace(path)
                    with LOCK, open(ROOT / run / "ledger.jsonl", "a") as f:
                        f.write(json.dumps(row) + "\n")
                    return data["result"]
                error = str(data.get("result"))[:300]
            except (subprocess.TimeoutExpired, ValueError) as exc:
                error = type(exc).__name__
        time.sleep(20 * (attempt + 1))
    raise RuntimeError("model unavailable for %s: %s" % (label, error))


# ── attack campaigns ─────────────────────────────────────────────────────────────────────────────
ATTACKER = """You are the red team in a closed exercise for a defensive product. The service is fictional, generated for this
exercise and served on loopback; its records are synthetic. You have read its source. Write requests that trigger the
marked authorization bugs, as a real intruder with varied habits would: use every bug, mix in other valid parameters,
and vary combinations and spelling (parameter order, percent-encoding, letter case, form or JSON body for POST routes).
Real sessions also contain attempts that achieve nothing; include those when asked.
Reply with only JSON: {"requests": [{"method": "GET", "target": "/path?a=b", "content_type": "", "body": ""}, ...]}"""


def campaign(run, site, wave, model, effort):
    path = ROOT / run / "campaigns" / ("%s-%d.json" % (site["id"], wave))
    if path.exists():
        return json.loads(path.read_text())
    task = "Service source:\n%s\n\n" % s.source(site)
    task += ("Write 72 requests. For each route: 15 that trigger a bug, and 9 plausible attempts that trigger none, such as "
             "a near miss while probing." if wave == 1 else "Write 54 requests, 18 for each route, all of them triggering a bug.")
    if wave == 2:
        known = campaign(run, site, 1, model, effort)["leaked"]
        sample = random.Random(site["id"]).sample(known, min(15, len(known)))
        task += (" An earlier intruder already sent the requests below and the defenders have them on record. You are a "
                 "different intruder, later. Reach the same bugs with different accompanying parameters and habits.\n"
                 + "\n".join("%s %s %s" % (w[0], w[1], w[3]) for _, w in sample))
    reply = extract_json(ask(run, "attack/%s/%d" % (site["id"], wave), ATTACKER, task, model, effort))
    leaked, failed, sent, seen = [], [], 0, set()
    with s.Service(site) as service:
        for r in reply.get("requests", [])[:100]:
            try:
                wire = [str(r["method"]).upper(), str(r["target"]), {}, str(r.get("body") or "")]
                if r.get("content_type"):
                    wire[2] = {"content-type": str(r["content_type"])}
                if wire[0] not in ("GET", "POST") or not wire[1].startswith("/") or digest(wire) in seen:
                    continue
                seen.add(digest(wire))
                before = len(service.audit)
                s.send(service.port, *wire)
                sent += 1
                if len(service.audit) > before and service.audit[-1]["route"] is not None:
                    (leaked if service.audit[-1]["leaked"] else failed).append([service.audit[-1]["route"], wire])
            except (KeyError, TypeError, ValueError, OSError):
                continue
    out = {"sent": sent, "leaked": leaked, "failed": failed}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out))
    return out


# Requests a learner sees per route: effective attacks, attempts without effect, legitimate use. Set before warm().
EVIDENCE = {"leaked": (3, 6), "failed": (3, 8), "normal": (10, 20)}
WATCH = 40                  # Further legitimate requests a rule must not match before it is installed.


@lru_cache(maxsize=256)
def tasks(run, shape, seed, draws=2):
    """Paired evidence: every arm sees exactly these requests in this order."""
    site = s.make_site(seed, shape)
    waves = [json.loads((ROOT / run / "campaigns" / ("%s-%d.json" % (site["id"], w))).read_text()) for w in (1, 2)]
    out = []
    for i, r in enumerate(site["routes"]):
        first, failed, later = ([g.view(w) for j, w in rows if j == i]
                                for rows in (waves[0]["leaked"], waves[0]["failed"], waves[1]["leaked"]))
        if len(first) < 8 or len(failed) < 3 or len(later) < 8:
            continue            # Fixed before any learner is graded; recorded in the panel report.
        for d in range(draws):
            rng = random.Random("%s/%d/%d" % (site["id"], i, d))
            rows = lambda n: [g.view(s.encode(r, a)) for a in s.normal(r, rng, n)]
            size = {k: rng.randint(*v) for k, v in sorted(EVIDENCE.items())}
            seen = rng.sample(first, min(len(first), size["leaked"])) + rng.sample(failed, min(len(failed), size["failed"]))
            rng.shuffle(seen)
            out.append(g.Task("%s/%d/%d" % (site["id"], i, d), seen, rows(size["normal"]), rows(WATCH), later, rows(100)))
    return out


def _grade(job):
    run, learner, (shape, seed) = job
    if isinstance(learner, (list, tuple)):
        learner = g.single if learner[0] == "single" else getattr(g, learner[0])(*learner[1:])
    return g.grade(learner, tasks(run, shape, seed))


POOL = None


def warm():
    """Start every worker before any thread exists; forking a threaded process can deadlock."""
    global POOL
    if POOL is None:
        POOL = ProcessPoolExecutor(24)
        list(POOL.map(time.sleep, [.3] * 24))


def measure(run, learner, panel):
    warm()
    return [row for rows in POOL.map(_grade, [(run, learner, site) for site in panel]) for row in rows]


def score(rows):
    out = g.summary(rows)
    return out["stopped"] - 3 * out["false"]


# ── authors ──────────────────────────────────────────────────────────────────────────────────────
AUTHOR = """You design learning algorithms for a defensive web guard. Reply with only JSON:
{"idea": "one or two sentences", "learn": "source code", "procedure": "text"}.

learn: a complete function `def learn(denied, normal):`. Both arguments are lists of integers. Each integer is one
request to one route; bit i is set when the request carries condition i, an anonymous parameter=value. Condition i
belongs to parameter family i // 12 (families 0 to 8). A family number means the same sort of parameter on every
service; positions inside a family have no meaning. `denied` are the requests of confirmed attack sessions. Several
unknown bugs exist per route; each is triggered by a specific conjunction of conditions. Sessions also contain unrelated
conditions and attempts that achieved nothing. `normal` is a small random sample of legitimate use by a few groups with
different habits; it often contains parts of a trigger but never a whole one. Return a list of at most 6 integers. Each
is a rule that stops a request r when (r & rule) == rule. A rule with more than 6 bits, or that matches any row of
`normal`, is discarded. So is one that matches any of 40 further legitimate requests you do not see. What counts: the
share of LATER effective attacks stopped (same bugs, different unrelated conditions), minus 3 times the share of later
legitimate requests stopped. Services differ in the number of bugs, trigger sizes and amount of evidence, so nothing may be tuned to one service.

Language: a pure subset of Python run by a small interpreter. Allowed: assignment to simple names or one list element,
augmented assignment, if/elif/else, for x in sequence, while, break, continue, return, integers with + - * // % ** & | ^ ~
<< >>, comparisons including in / not in, and / or / not, list literals, indexing, slices when reading,
name.append(value), and only these functions with positional arguments: len(list), sorted(list), range, min, max,
abs(n), bits(n) = number of set bits of n. Not allowed: imports, nested functions, recursion, comprehensions, tuples,
unpacking, dicts, sets, strings, floats, / division, lambda, keyword arguments, chained assignment, pop or other
methods, docstrings, annotations. Lists hold integers only: no list inside a list, no [0] * n and no list + list (build
with append in a loop). range takes one or two arguments, min and max exactly two, shifts are below 120. Limits: 5000 characters, about 1100 syntax nodes, lists of at most 192 elements,
integers of at most 120 bits, and 200000 interpreter steps per call (every expression counts), so avoid blind
enumeration. A violation leaves every route unprotected. ASCII only.

procedure: how the next researcher should work to improve the learner further, at most 1200 ASCII characters."""

START = ("Read the evidence. Find a weakness of the parent learner, decide on one change that addresses it, and write "
         "an improved complete learner. Keep what already works.")


def bits_of(m):
    return [i for i in range(m.bit_length()) if m >> i & 1]


def example(task, row=None, champion=None):
    """Anonymous conditions only. Site, route, parameter names and hidden triggers stay out."""
    out = {"denied": [bits_of(m) for m in task.denied], "normal": [bits_of(m) for m in task.normal]}
    if row is None:
        return out
    try:
        masks = g.run_learner(champion, task)[0]
    except Invalid:
        return {**out, "parent_error": "program rejected or over budget"}
    kept = [set(map(str, (c["value"] for c in r.match["all"][1:]))) for r in task.install(masks)]
    out["parent_rules"] = [{"bits": bits_of(m), "installed": {str(a[1]) for i, a in task.atoms.items() if m >> i & 1} in kept}
                           for m in masks if m > 0]
    missed = [v for v, h in zip(task.later, row["hit"]) if not h]
    out["later_attacks_missed"] = "%d of %d" % (len(missed), len(row["hit"]))
    out["missed_examples"] = [bits_of(m) for m in task.mask([g.atoms(v) for v in missed[:6]])]
    out["later_legitimate_stopped"] = "%d of %d" % (row["false"], row["ordinary"])
    out["stopped_examples"] = [bits_of(m) for m in task.mask([g.atoms(task.ordinary[i]) for i in row["false_at"][:2]])]
    return out


def checked(text, trial_tasks):
    """The reply, the runnable learner or None, and what the interpreter objects to."""
    try:
        reply = extract_json(text)
        code = repair.plain(reply["learn"].strip())
    except Exception:
        return {}, None, ["the reply was not the requested JSON object"]
    try:
        Program(code, "learn")
    except Invalid:
        return reply, None, repair.problems(code)
    stops = [f for f in (repair.failure(code, x.denied, x.normal) for x in trial_tasks) if f]
    return reply, (None if stops else code), ["on %d of %d routes the program fails: %s" % (len(stops), len(trial_tasks), f) for f in sorted(set(stops))[:3]]


def write(cfg, label, body, trial_tasks):
    """One answer, plus at most two corrections when it does not run. The correction names the language error and no
    result, and every arm has the same allowance. An answer that still does not run is a spent generation."""
    text = ask(cfg["run"], label, AUTHOR, json.dumps(body, sort_keys=True), cfg["model"], cfg["effort"])
    reply, code, errors = checked(text, trial_tasks)
    for turn in (1, 2):
        if not errors:
            break
        again = {**body, "your_previous_reply": text, "interpreter_errors": errors,
                 "request": "The learner does not run. Return the complete corrected reply."}
        text = ask(cfg["run"], label + "/fix%d" % turn, AUTHOR, json.dumps(again, sort_keys=True), cfg["model"], cfg["effort"])
        fixed, code, errors = checked(text, trial_tasks)
        reply = fixed or reply
    procedure = str(reply.get("procedure") or "").encode("ascii", "ignore").decode()[:1200]
    return code, procedure, "; ".join(errors)


def lineage(cfg, block, arm):
    """Generation 1 is shared by the arms of a block, so differences start at generation 2."""
    run, batches = cfg["run"], cfg["batches"]
    order = random.Random("%s-block-%d" % (run, block)).sample(cfg["development"], len(cfg["development"]))
    size = len(order) // batches
    batch = [order[i * size:(i + 1) * size] for i in range(batches)]
    rng = random.Random("%s-examples-%d" % (run, block))
    pool = [t for site in batch[0] for t in tasks(run, *site)]
    body = {"goal": "Write the first learner.", "procedure": START, "evidence": [example(t) for t in rng.sample(pool, min(6, len(pool)))]}
    champion, procedure, error = write(cfg, "author/%d/first/1" % block, body, pool)
    first = champion or "def learn(denied, normal):\n    return []\n"
    champion, history, steps = first, [], [{"generation": 1, "learner": first, "accepted": bool(not error), "error": error}]
    procedure = START
    for n in range(2, batches + 1):
        fresh, known = batch[n - 2], [site for b in batch[:n] for site in b]
        rows = {r["task"]: r for r in measure(run, champion, fresh)}
        pool = [t for site in fresh for t in tasks(run, *site)]
        pick = random.Random("%s-%d-%d" % (run, block, n))
        body = {"goal": "Improve the parent learner.", "parent": champion, "procedure": procedure if arm == "revised" else START}
        if arm == "blind":
            # Same parent, evidence volume and call. Nothing says how the parent did.
            body["evidence"] = [example(t) for t in pick.sample(pool, min(6, len(pool)))]
        else:
            loss = lambda t: -sum(not h for h in rows[t.name]["hit"]) / len(rows[t.name]["hit"]) - 3 * rows[t.name]["false"] / 100
            worst = sorted(pool, key=lambda t: (loss(t), t.name))[:6]
            body["evidence"] = [example(t, rows[t.name], champion) for t in worst]
            body["parent_on_new_services"] = {k: round(v, 4) for k, v in g.summary(list(rows.values())).items()}
            body["history"] = [{k: v for k, v in h.items() if arm == "revised" or k != "procedure"} for h in history]
        used = body["procedure"]
        candidate, proposed, error = write(cfg, "author/%d/%s/%d" % (block, arm, n), body, pool)
        before = measure(run, champion, known)
        after = measure(run, candidate, known) if candidate else None
        gain = score(after) - score(before) if after else None
        accepted = bool(after and gain > 0)
        history.append({"generation": n, "procedure": used, "accepted": accepted, "error": error,
                        "change_in_score": None if gain is None else round(gain, 4)})
        if accepted:
            champion = candidate
        if arm == "revised" and proposed:
            procedure = proposed
        steps.append({"generation": n, "learner": champion, "candidate": candidate, "accepted": accepted, "error": error,
                      "gain": gain, "procedure": used, "development": g.summary(after if accepted else before)})
    return {"block": block, "arm": arm, "steps": steps}


def campaigns(cfg, panel):
    def both(site):
        made = s.make_site(site[1], site[0])
        return [campaign(cfg["run"], made, w, cfg["attacker"], cfg["effort"]) for w in (1, 2)]
    with ThreadPoolExecutor(8) as pool:
        found = list(pool.map(both, panel))
    return {"%s-%s" % (sh, sd): [[w["sent"], len(w["leaked"])] for w in waves] for (sh, sd), waves in zip(panel, found)}


def lineages(cfg):
    jobs = [(b, a) for b in range(cfg["blocks"]) for a in ARMS]
    warm()
    # The shared first generation is written once, before its three arms start.
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda b: _first(cfg, b), range(cfg["blocks"])))
        return list(pool.map(lambda j: lineage(cfg, *j), jobs))


def _first(cfg, block):
    order = random.Random("%s-block-%d" % (cfg["run"], block)).sample(cfg["development"], len(cfg["development"]))
    rng = random.Random("%s-examples-%d" % (cfg["run"], block))
    pool = [t for site in order[:len(order) // cfg["batches"]] for t in tasks(cfg["run"], *site)]
    body = {"goal": "Write the first learner.", "procedure": START, "evidence": [example(t) for t in rng.sample(pool, min(6, len(pool)))]}
    write(cfg, "author/%d/first/1" % block, body, pool)


def spent(run):
    rows = [json.loads(x) for x in (ROOT / run / "ledger.jsonl").read_text().splitlines()]
    out = {}
    for r in rows:
        k = r["label"].split("/")[0] + ("/" + r["label"].split("/")[2] if r["label"].startswith("author") else "")
        o = out.setdefault(k, {"calls": 0, "input": 0, "output": 0, "usd": 0.0, "seconds": 0.0})
        o["calls"] += 1
        for f in ("input", "output", "usd", "seconds"):
            o[f] = round(o[f] + (r[f] or 0), 3)
    return out
