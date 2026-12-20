"""Research-only planner, reusable measurement programs and prospective allocation trials."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .. import memory
from . import observation_trace
from . import observer_model as model
from . import review_choice
from .program import Invalid, Program, check

MAX_CALLS = 6
MAX_JOBS = 12
MAX_UNITS = 24
WIDTH = 3
ARCHIVE = "research_lab"
DEFAULT = """def allocate(state):
    priority = state[0] * 10
    if state[1] == 0:
        return [priority + 240, 2]
    evidence = state[4] // max(1, state[6])
    penalty = 30 * state[3] + 10 * state[1]
    score = max(0, priority + evidence - penalty)
    if state[2] > 0:
        return [score, 4]
    return [score, 1]"""

INSTRUCTIONS = """You direct a bounded defensive research campaign. Identify a concrete problem from
measurement gaps or invent a new question. Reconsider earlier failures. Use one or more complementary
hypotheses in a wave, invent, compose or reuse measurement tools, change which fit examples are studied,
and optionally redesign the planner. Your job is to choose the method, dependencies and stopping rule.
Return a JSON object:
{"problem":"a testable question","tools":{"tool_id":"def observe(counts):\\n    return [counts[0]]"},
 "experiments":[{"name":"identifier","hypothesis":"why this matters","family":"invent_a_family",
 "concepts":["history"],"topic":"context","priority":60,"after":[],"tools":["tool_id"],
 "code":"def observe(counts):\\n    return [counts[25]]","sample":"def sample(row):\\n    return [1]"}],
 "allocator":null,"finish":false}.
Names are lowercase identifiers. Up to 6 experiments per plan. 'after' contains names of experiments
that must yield a valid result before this one starts. Use empty lists for independent work. Each tool
receives the raw counts followed by earlier tool outputs, in the listed order, up to four tools. The
final code sees the augmented vector. Optional sample(row) sees the fit label at 0, four prior stats at
1..4, then your measured features. Return [0..3] to exclude, include or reweight that row.
Optional allocator is source for def allocate(state): returning [priority 0..1000000, effort 1..4].
state = [requested priority 1..100, family attempts, wins, failures, sum of rank improvements x10000,
best gain x10000, spent family units, remaining global units, wave, dependency count, tool count,
number of fit rows, baseline dev false positives, baseline dev misses]. Each unit buys 8 boosting rounds.
The policy competes prospectively on unseen results. Never change scoring or authority. Set finish=true
to freeze after this plan. You may stop with no new experiment when evidence already exists. New rounds
can use the measured development results and reusable tools. Do not ask for independent data."""


def identifier(text):
    check(type(text) is str and re.fullmatch("[a-z][a-z0-9_]{0,47}", text))
    return text


def source(code, kind):
    check(type(code) is str and len(code) <= 1600 and "#" not in code)
    return Program(code, kind)


def initial():
    return {"policy": DEFAULT, "families": {}, "tools": {}, "past": [], "comparisons": 0, "promotions": 0}


def packet(study, bank):
    last_choice = bank.get("last_choice", {})
    return {
        "rounds_remaining": MAX_CALLS - len(study.get("rounds", [])),
        "trials_remaining": MAX_JOBS - len(study["trials"]),
        "units_remaining": MAX_UNITS - study.get("spent", 0),
        "worker_limit": WIDTH,
        "incumbent": bank["policy"],
        "policy_candidate": bank.get("challenge", {}).get("code"),
        "families": dict(list(bank["families"].items())[-10:]),
        "reusable_tools": {k: v["code"] for k, v in list(bank["tools"].items())[-4:]},
        "tool_evidence": {k: v.get("review", "development only") for k, v in list(bank["tools"].items())[-4:]},
        "prior_review_measurements": [
            {"review_code": item["code"], "result": item.get("review", "development only")}
            for item in list(bank.get("review_tools", {}).values())[-4:]
        ],
        "unverified_review_measurements": [
            item["code"] for item in bank.get("unverified_reviews", {}).values()
            if study.get("baseline", {}).get("reviews") and item["study"] != study.get("id")
        ],
        "experience": bank["past"][-8:],
        "prior_choice_experiment": (last_choice.get("summary") if last_choice.get("study") != study.get("id")
                                    and study.get("timing") else None),
        "prior_traces": [
            {"code": item["code"], "calibrate": item["calibrate"], "result": item.get("review", "development only"),
             **{k: item[k] for k in ("window_rank", "cross_category", "contexts", "abstain", "bands",
                                      "confirmations", "confirmation_rank", "directional") if k in item}}
            for item in bank.get("trace_tools", {}).values() if study.get("baseline", {}).get("trace")
        ][-4:],
    }


def normalize(plan):
    # A single offline proposal may also join an open-ended campaign.
    if isinstance(plan, dict) and "code" in plan:
        return {
            "problem": plan.get("hypothesis"),
            "tools": {},
            "experiments": [plan],
            "finish": False,
            "allocator": None,
            "single": True,
        }
    return plan


def parse(plan, study, bank):
    from .observer import validate

    single = isinstance(plan, dict) and "code" in plan
    plan = normalize(plan)
    allowed = {"problem", "tools", "experiments", "finish", "allocator"}
    check(type(plan) is dict and set(plan) == (allowed | {"single"} if single else allowed))
    check(type(plan["problem"]) is str and plan["problem"].isprintable() and 0 < len(plan["problem"]) <= 600)
    check(type(plan["finish"]) is bool)
    tools = {k: v["code"] for k, v in bank["tools"].items()}
    check(type(plan["tools"]) is dict and len(plan["tools"]) <= 6)
    for name, code in plan["tools"].items():
        check(identifier(name) not in tools)
        source(code, "observe")
        tools[name] = code
    if plan["allocator"] is not None:
        source(plan["allocator"], "allocate").run([1] * 14, fuel=model.FUEL)
    rows = plan["experiments"]
    check(type(rows) is list and len(rows) <= min(6, MAX_JOBS - len(study["trials"])))
    check(rows or (plan["finish"] and study["trials"]))
    seen = {r["name"] for r in study["trials"] if "name" in r}
    definitions = {}
    for raw in rows:
        check(type(raw) is dict)
        base = {k: v for k, v in raw.items() if k not in ("tools", "sample", "family", "priority", "after")}
        name = identifier(base["name"])
        check(name not in seen and name not in definitions)
        family = identifier(raw.get("family", name))
        priority = raw.get("priority", 50)
        check(type(priority) is int and 1 <= priority <= 100)
        used = raw.get("tools", [])
        after = raw.get("after", [])
        check(type(used) is list and len(used) <= 4 and all(identifier(k) in tools for k in used))
        check(type(after) is list and len(after) <= 6 and all(identifier(k) != name for k in after))
        pipeline = [tools[k] for k in used]
        if base.get("trace"):
            check(study.get("baseline", {}).get("trace") and raw.get("sample") is None)
        if raw.get("sample") is not None:
            source(raw["sample"], "sample")
        validate(base, pipeline, compile_program=single)
        definitions[name] = {
            "name": name,
            "family": family,
            "priority": priority,
            "after": after,
            "pipeline": pipeline,
            "sample": raw.get("sample"),
            "proposal": base,
        }
    waiting = list(definitions.values())
    while waiting:
        ready = [j for j in waiting if set(j["after"]).issubset(seen)]
        check(ready)
        for j in ready:
            seen.add(j["name"])
            waiting.remove(j)
    return plan, list(definitions.values())


def _state(job, study, bank, wave):
    stats = bank["families"].get(job["family"], {})
    base = study["baseline"]["dev"]["all"]
    return [
        job["priority"],
        *(stats.get(k, 0) for k in ("attempts", "wins", "failures", "gain", "best", "units")),
        MAX_UNITS - study.get("spent", 0),
        wave,
        len(job["after"]),
        len(job["pipeline"]),
        study["sizes"][0],
        base["fp"],
        base["fn"],
    ]


def _order(code, states):
    policy = source(code, "allocate")
    return {name: policy.run(state, fuel=model.FUEL).value for name, state in states.items()}


def _worker(job, study):
    # No inherited DB handle, approval bus, credential, model provider, test split or executable text.
    request = {"fit": study["parts"][0], "dev": study["parts"][1], "baseline": study["baseline"], "job": job}
    if "rank_code" in job["proposal"]:
        check(study.get("timing"))
        request["timing"] = study["timing"][:2]
    payload = json.dumps(request, separators=(",", ":")).encode("ascii")
    check(len(payload) <= 4_194_304)
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
    try:
        with tempfile.TemporaryDirectory() as work:
            process = subprocess.run(
                [sys.executable, "-I", "-B", "-S", str(Path(__file__).with_name("research_worker.py").resolve())],
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=work,
                env=env,
                close_fds=True,
                check=False,
                timeout=45,
            )
        check(process.returncode == 0 and len(process.stdout) <= 2_000_000)
        outcome = json.loads(process.stdout)
        check(type(outcome) is dict and ("rejected" in outcome or "dev" in outcome))
        return outcome
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {"rejected": "worker timeout or invalid result"}


def _identity(job):
    proposal = job["proposal"]
    parts = [proposal["code"], job["pipeline"], job["sample"]]
    if "review_code" in proposal:
        parts.append(proposal["review_code"])
    if "rank_code" in proposal:
        parts.append(proposal["rank_code"])
    if proposal.get("trace"):
        parts.append({"trace": True, "calibrate": proposal.get("calibrate", False)})
        if "window_rank" in proposal:
            parts.append(proposal["window_rank"])
            if proposal.get("cross_category"):
                parts.append({"cross_category": True})
                if "alternatives" in proposal:
                    parts.append(proposal["alternatives"])
                if "contexts" in proposal:
                    parts.append({"contexts": proposal["contexts"]})
                    for option in ("abstain", "bands"):
                        if proposal.get(option):
                            parts.append({option: True})
                    if "confirmations" in proposal:
                        parts.extend((proposal["confirmations"], proposal["confirmation_rank"]))
                        if proposal.get("directional"):
                            parts.append({"directional": True})
    return memory.fingerprint(parts)


def _record(bank, trial, baseline, *, study_id=None):
    family = trial["family"]
    if study_id and "allocation" in trial:
        # Retain just the last development contrast across studies. The
        # evaluator's held-out outcomes never enter the research prompt.
        bank["last_choice"] = {
            "study": study_id,
            "summary": {
                "rank_code": trial["proposal"]["rank_code"],
                "allocation": review_choice.feedback(trial["allocation"]),
            },
        }
    stats = bank["families"].setdefault(family, {"attempts": 0, "wins": 0, "failures": 0, "gain": 0, "best": 0, "units": 0})
    delta = round((model.rank(trial["dev"]) - baseline) * 10000) if "dev" in trial else -10000
    # A better aggregate rank with displaced decisions is not evidence
    # for reusing a tool or rewarding the allocator that selected it.
    if trial.get("repeated_decisions") or ("dev_changes" in trial and not trial["dev_changes"]["passed"]):
        delta = min(0, delta)
    stats["attempts"] += 1
    stats["units"] += trial["units"]
    stats["failures"] += int(delta <= 0)
    stats["wins"] += int(delta > 0)
    stats["gain"] += delta
    stats["best"] = max(stats["best"], delta)
    trial["gain"] = delta
    effect = trial.get("support_changes")
    review = trial.get("proposal", {}).get("review_code")
    unverified = False
    if study_id and review and effect is not None:
        # Fit found a plausible group, but development never exercised it.
        # Carry the hypothesis only. No score, library credit, rows or test
        # labels, and no automatic selection in this or a future study.
        key = memory.fingerprint(review)
        pending = bank.setdefault("unverified_reviews", {})
        pending.pop(key, None)
        unverified = effect["usable_fit"] and not (effect["lost"] or effect["restored"])
        if unverified and key not in bank.get("review_tools", {}):
            pending[key] = {"study": study_id, "code": review}
            bank["unverified_reviews"] = dict(list(pending.items())[-2:])
    result = "improved" if delta > 0 else ("unverified review effect" if unverified else "no gain")
    limits = (effect or {}).get("without_category")
    bank["past"].append(
        {
            "family": family,
            "gain": delta,
            "units": trial["units"],
            "result": trial.get("rejected", result),
            "signature": trial["signature"][:16],
            **({"without_category": review_choice.feedback(limits)} if limits else {}),
            **({"trace_changes": review_choice.feedback(trial["trace_changes"])} if "trace_changes" in trial else {}),
        }
    )
    bank["past"] = bank["past"][-64:]
    if delta > 0 and trial.get("method") == "trace":
        # A temporal input index would have a different meaning in a tool pipeline.
        code = trial["proposal"]["code"]
        if "alternatives" in trial["proposal"]:
            code = trial["model"]["traces"][-1]["code"]
        calibrated = trial["proposal"].get("calibrate", False)
        key = [code, calibrated]
        item = {"code": code, "calibrate": calibrated, "evidence": trial["signature"], "gain": delta}
        if "window_rank" in trial["proposal"]:
            item["window_rank"] = trial["proposal"]["window_rank"]
            key.append(item["window_rank"])
            if trial["proposal"].get("cross_category"):
                item["cross_category"] = True
                key.append({"cross_category": True})
                if "contexts" in trial["proposal"]:
                    item["contexts"] = [trial["model"]["traces"][-1]["context"]]
                    key.append({"contexts": item["contexts"]})
                    for option in ("abstain", "bands"):
                        if trial["proposal"].get(option):
                            item[option] = True
                            key.append({option: True})
                    if "confirmations" in trial["proposal"]:
                        item["confirmations"] = [trial["model"]["traces"][-1]["confirm"]]
                        item["confirmation_rank"] = trial["proposal"]["confirmation_rank"]
                        key.extend((item["confirmations"], item["confirmation_rank"]))
                        if trial["proposal"].get("directional"):
                            item["directional"] = True
                            key.append({"directional": True})
        bank.setdefault("trace_tools", {})[memory.fingerprint(key)] = item
        bank["trace_tools"] = dict(list(bank["trace_tools"].items())[-16:])
    elif delta > 0 and trial.get("method") == "supported" and "review_code" in trial["proposal"]:
        # The ordinary measurement may have been completely bypassed. Never
        # reward it or put a review-aware program into the 25-field tool bank.
        code = trial["proposal"]["review_code"]
        bank.setdefault("review_tools", {})[memory.fingerprint(code)] = {
            "code": code, "evidence": trial["signature"], "gain": delta,
        }
        bank["review_tools"] = dict(list(bank["review_tools"].items())[-16:])
    elif delta > 0:
        # Save complete, self-contained tools only. A tool requiring another tool's output is not standalone.
        tools = trial["job"]["pipeline"]
        code = tools[0] if tools else trial["proposal"]["code"]
        ref = "lib_" + memory.fingerprint(code)[:16]
        bank["tools"][ref] = {"code": code, "evidence": trial["signature"], "gain": delta}
        bank["tools"] = dict(list(bank["tools"].items())[-16:])
    bank["families"] = dict(list(bank["families"].items())[-64:])


def _compare(bank, jobs, champion, rival, plan_id):
    """Record predictions made before the workers ran. No retrospectively chosen policy scores."""
    challenge = bank.get("challenge")
    if not challenge or len(jobs) < 2:
        return None

    def top(prediction):
        return min(jobs, key=lambda k: (-prediction[k][0], k))

    old, new = top(champion), top(rival)
    if old == new:
        return None
    if any(t.get("repeated_decisions") or "dev" not in t for t in (jobs[old], jobs[new])):
        return None
    if jobs[old].get("decision_digest") and jobs[old]["decision_digest"] == jobs[new].get("decision_digest"):
        return None

    def utility(k):
        return round(jobs[k]["gain"] / jobs[k]["units"])

    # A second look at identical programs or one self-authored batch is not independent support.
    signatures = sorted([jobs[new]["signature"], jobs[old]["signature"]])
    if signatures in challenge["seen"]:
        return None
    difference = utility(new) - utility(old)
    challenge["seen"].append(signatures)
    if plan_id not in challenge["plans"]:
        challenge["plans"].append(plan_id)
    bank["comparisons"] += 1
    challenge["pairs"] += 1
    challenge["advantage"] += difference
    result = {"prior": old, "proposed": new, "gain_per_unit_difference": difference, "pairs": challenge["pairs"]}
    if challenge["pairs"] >= 2 and (len(challenge["plans"]) >= 2 or challenge["pairs"] >= 8):
        if challenge["advantage"] > 0 and len(challenge["plans"]) >= 2:
            bank["policy"] = challenge["code"]
            bank["promotions"] += 1
            result["promoted"] = True
        else:
            result["promoted"] = False
        bank.pop("challenge")
    return result


def execute(study, bank, raw, references):
    """Execute a bounded dependency graph in waves. Commit the complete plan with a lease in the parent."""
    plan, waiting = parse(raw, study, bank)
    challenger = plan["allocator"]
    if challenger and challenger != bank["policy"] and not bank.get("challenge"):
        bank["challenge"] = {"code": challenger, "pairs": 0, "advantage": 0, "plans": [], "seen": [], "age": 0}
    if bank.get("challenge"):
        bank["challenge"]["age"] += 1
        if bank["challenge"]["age"] > 8:
            bank.pop("challenge")
    record = {
        "problem": plan["problem"],
        "plan": memory.fingerprint(plan),
        "waves": [],
        "policy": memory.fingerprint(bank["policy"]),
        "references": references,
    }
    completed = {r["name"]: r for r in study["trials"] if "name" in r}
    tried = {r.get("signature") for r in study["trials"]}
    baseline = model.rank(study["baseline"]["dev"])
    while waiting and study.get("spent", 0) < MAX_UNITS:
        wave = len(record["waves"]) + 1
        ready = [job for job in waiting if all("dev" in completed.get(k, {}) for k in job["after"])]
        if not ready:
            break
        states = {j["name"]: _state(j, study, bank, wave) for j in ready}
        try:
            order = _order(bank["policy"], states)
        except Invalid:
            bank["policy"] = DEFAULT
            order = _order(DEFAULT, states)
        try:
            rival = _order(bank["challenge"]["code"], states) if bank.get("challenge") else order
        except Invalid:
            bank.pop("challenge", None)
            rival = order
        picked = []
        remaining = MAX_UNITS - study.get("spent", 0)
        while ready and remaining > 0 and len(picked) < WIDTH:
            # Champion, prospective challenger, then an underexplored family.
            policy = rival if len(picked) == 1 else order

            def rank(job, states=states, picked=picked, policy=policy):
                name = job["name"]
                return (states[name][1] if len(picked) == 2 else 0, -policy[name][0], name)

            job = min(ready, key=rank)
            ready.remove(job)
            waiting.remove(job)
            signature = _identity(job)
            if signature in tried:
                result = {"name": job["name"], "rejected": "duplicate", "units": 0, "signature": signature}
                study["trials"].append(result)
                completed[job["name"]] = result
                continue
            tried.add(signature)
            minimum = observation_trace.units(job["proposal"])
            if remaining < minimum:
                result = {"name": job["name"], "rejected": "resource limit", "units": 0, "signature": signature}
                study["trials"].append(result)
                completed[job["name"]] = result
                continue
            units = min(remaining, max(minimum, policy[job["name"]][1]))
            remaining -= units
            picked.append({**job, "units": units})
        if not picked:
            continue
        # Each worker has its own interpreter, wall clock timeout and fresh private directory.
        with ThreadPoolExecutor(max_workers=len(picked)) as pool:
            tasks = [pool.submit(_worker, job, study) for job in picked]
            outcomes = [task.result() for task in tasks]
        batch = {}
        for job, outcome in zip(picked, outcomes):
            name = job["name"]
            trial = {
                **outcome,
                "name": name,
                "family": job["family"],
                "units": job["units"],
                "job": job,
                "signature": _identity(job),
            }
            if "dev" in trial:
                check(trial["proposal"] == job["proposal"])
                trial["measurement"] = memory.fingerprint(outcome)
                if "decision_digest" in trial:
                    # Only compare within this study, with the same ordered development rows.
                    trial["repeated_decisions"] = any(
                        previous.get("decision_digest") == trial["decision_digest"] for previous in study["trials"]
                    )
            _record(bank, trial, baseline, study_id=study.get("id"))
            study["spent"] = study.get("spent", 0) + trial["units"]
            study["trials"].append(trial)
            completed[name] = batch[name] = trial
        record["waves"].append(
            {
                "jobs": list(batch),
                "priority": order,
                "challenger": rival,
                "comparison": _compare(bank, batch, order, rival, record["plan"]),
            }
        )
    for job in waiting:
        study["trials"].append({"name": job["name"], "rejected": "dependency or resource limit", "units": 0})
    study.setdefault("rounds", []).append(record)
    if plan["finish"] or exhausted(study):
        seal(study)


def exhausted(study):
    return (
        len(study.get("rounds", [])) >= MAX_CALLS
        or len(study["trials"]) >= MAX_JOBS
        or study.get("spent", 0) >= MAX_UNITS
    )


def seal(study):
    check(study["phase"] == "queued")
    candidates = [t for t in study["trials"] if "dev" in t]
    if study["baseline"].get("preserve_development"):
        baseline = model.rank(study["baseline"]["dev"])
        candidates = [t for t in candidates if t["dev_changes"]["passed"] and model.rank(t["dev"]) >= baseline]
    if candidates:
        best = max(candidates, key=lambda t: (model.rank(t["dev"]), -t["units"]))
        study.update(selected=best["name"], selection=memory.fingerprint(best), phase="frozen")
    else:
        study["phase"] = "rejected"
        study.pop("parts")
        study.pop("timing", None)
        study.pop("trace_controls", None)


def record_verdict(bank, trial, test, passed):
    """Only the qualitative failure class crosses into a future independent research cohort."""
    delta = test.get("changes", {})
    if passed:
        result = "eligible for human review"
    elif delta.get("new_context", {}).get("blanket"):
        result = "alerted on every unseen context"
    elif delta.get("lost"):
        result = "missed prior detections"
    elif delta.get("new_false"):
        result = "new false positives"
        conflicts = test.get("trace", {}).get("conflicts", {})
        if conflicts.get("shared_input"):
            result = "new false positives with identical observable inputs"
        elif conflicts.get("shared_score"):
            result = "new false positives with a shared timing score"
            if trial.get("proposal", {}).get("contexts"):
                result = "new false positives with shared timing and context scores"
    elif test.get("trace", {}).get("normal_conflict"):
        result = "conflict with a confirmed normal outside the fit sample"
    elif not test.get("trace", {}).get("recovery", {}).get("passed", True):
        result = "selection failed without its largest recovered category"
    elif not test.get("trace", {}).get("confirmation", {}).get("passed", True):
        result = "confirmation withheld incidents covered by the original proposal"
        if test["trace"]["confirmation"].get("withheld_without_reviews", {}).get("incident"):
            result = "timing alone withheld incidents even with no review history"
    elif "invalid" in test:
        result = "failed on independent inputs"
    else:
        result = "insufficient improvement"
    family = trial["family"]
    item = bank["families"].get(family)
    if item and not passed:
        item["failures"] += 1
        item["gain"] -= max(0, trial.get("gain", 0))
    bank["past"].append({"family": family, "result": result, "signature": trial["signature"][:16]})
    bank["past"] = bank["past"][-64:]
    for shelf in ("tools", "review_tools", "trace_tools"):
        for entry in bank.get(shelf, {}).values():
            if entry["evidence"] == trial["signature"]:
                entry["review"] = result
    return result
