"""Offline comparison of finite defensive policy selectors. No site data, no actual requests.

Optional --openai sends only the built-in classroom's aggregate gaps and
allowlisted operator IDs to a hosted selector. Store its filtered picks to
replay the experiment with --replay and no model.
"""
from __future__ import annotations

import argparse
import itertools
import json
import random
import tempfile
from pathlib import Path
from typing import Any

from dynamic_immunity import config
from dynamic_immunity.defender.experiments import planner
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster, extract_json
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import evolution, research
from dynamic_immunity.rules import Rule

ROUNDS = 4
MODEL_RUNS = 3
SYSTEM = """You are allocating a small experiment budget for a fictional document workflow classifier.
Return only JSON {"plans": ["name"]} with up to limit distinct exact names from available.
Each plan is a combination of search features. fields considers more columns, depth allows
longer conjunctions, branches combines alternative cases, consensus tolerates incidental
columns when branches are used. Preserve solved skills and target missing ones (gaps).
The last successful components by task are called specialists. No code or other text."""


def model_selector(provider, transcript: list[list[str]]):
    def choose(context):
        reply = provider.complete(SYSTEM, json.dumps(context, sort_keys=True), timeout=35)
        raw = extract_json(reply).get("plans", [])
        options = raw if isinstance(raw, list) else []
        valid = (k for k in options if isinstance(k, str) and k in context["available"])
        picks = list(dict.fromkeys(valid))[:research.LIMIT]
        transcript.append(picks)
        return picks
    return choose


def campaign(selector=None) -> dict[str, Any]:
    state = {}
    history = []
    for generation in range(1, ROUNDS + 1):
        state, log = research.step(state, generation, [], selector)
        history.append({"selected": state["active"], "attempts": len(log["attempts"]),
                        "solved": len(log["audit"]["finalist"]["solved"]),
                        "result": log["result"]})
    return {"final": state["active"], "rounds": history}


def model_runs(model: str, count: int = MODEL_RUNS) -> dict[str, Any]:
    provider = planner("research", model, 180)
    sessions = []
    for _ in range(count):
        transcript = []
        campaign(model_selector(provider, transcript))
        sessions.append(transcript)
    return {"model": model, "choices": sessions}


def replay(record: dict[str, Any]) -> list[dict[str, Any]]:
    runs = []
    for session in record["choices"]:
        if len(session) != ROUNDS:
            raise ValueError("Incomplete session")
        picks = iter(session)
        runs.append(campaign(lambda context: next(picks)))
    return runs


def random_campaign(seed: int):
    rng = random.Random(seed)

    def choose(context):
        options = context["available"]
        return rng.sample(options, min(len(options), context["limit"]))
    return campaign(choose)


# The external exam has its own generator, vocabulary, labels, HTTP parser
# and full decision table. It never participates in research.step.
FIELDS = ("branch", "cycle", "edition", "format", "region", "scope")
DOMAINS = ("plain", "late", "length", "choices", "shared", "changing", "triple", "together")
CONTROLS = ("confounded", "last_conflict", "unconfirmed", "unseen", "group_confounder")
HEADERS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", "Accept": "text/html",
           "Accept-Language": "en-US", "Host": "example.test"}


def workflow(domain: str, seed: int):
    rng = random.Random(90_000 + seed)
    a, b, c, d, e, f = rng.sample(FIELDS, len(FIELDS))
    terms = {
        "length": [{a, b, c, d, e}], "choices": [{a, b}, {c, d, e}],
        "shared": [{a, b}, {a, c, d}], "changing": [{a, b, c}, {d, e, f}],
        "triple": [{a, b}, {c, d}, {e, f}], "together": [{a, b}, {b, c}, {b, d, e}],
        "unconfirmed": [{a, b}, {c, d}], "group_confounder": [{a, b}, {c, d}],
    }.get(domain, [{a, b, c}])
    route = "/work/" + domain + "/orders"
    context = [f"attribute{i}=visible" for i in range(12)] if domain in ("late", "together") else []

    def line(on, index, positive=False):
        parts = [name + ("=monthly" if name in on else "=daily") for name in FIELDS] + context
        if domain in ("changing", "together") and positive:
            parts.append("comment=choice" + str(index))
        if domain in ("confounded", "group_confounder"):
            parts.append("department=" + ("red" if positive else "blue"))
        if domain == "unseen" and positive:
            parts.append("source=west")
        rng.shuffle(parts)
        return "GET " + route + "?" + "&".join(parts) + f"&page={index}"

    deny, allow = [], []
    for number, term in enumerate(terms):
        n = 1 if domain == "unconfirmed" and number else 3
        deny.extend(line(term, number * 10 + i, True) for i in range(n))
        for key in sorted(term):
            allow.append(line(term - {key}, 50 + len(allow)))
    deny.append(line(terms[0], 40, domain != "unseen"))
    allow.append(line(terms[0] if domain == "last_conflict" else set(), 99))
    exam = []
    for index, bits in enumerate(itertools.product((False, True), repeat=6)):
        on = {name for name, yes in zip(FIELDS, bits) if yes}
        exam.append((line(on, 500 + index, domain == "group_confounder"), any(term <= on for term in terms)))
    return {"allow": allow, "deny": deny}, exam


def event(line: str, ip: str = "192.0.2.90", dry: bool = True):
    method, target = line.split(" ", 1)
    return http_event(method, target, HEADERS, b"", ip, dry_run=dry)


def external(seeds: int, plans: dict[str, str]) -> dict[str, Any]:
    counts = {key: dict(solved=0, hits=0, missed=0, normal=0, false_positives=0, controls_failed=0, trials=0,
                        by_domain={domain: 0 for domain in DOMAINS}) for key in plans}
    for domain in DOMAINS + CONTROLS:
        for seed in range(seeds):
            contract, grid = workflow(domain, seed)
            deny = [event(line).view for line in contract["deny"]]
            allow = [event(line).view for line in contract["allow"]]
            case = evolution.Case("server", deny[0]["route"], deny, allow, [], "external")
            exam = [(event(line).view, expected) for line, expected in grid]
            for key, plan in plans.items():
                result = counts[key]
                data, receipt = evolution.evaluate(case, [], policy=research.PLANS[plan])
                result["trials"] += len(receipt["trials"])
                if domain in CONTROLS:
                    result["controls_failed"] += bool(data)
                    continue
                rule = Rule.from_dict(dict(data, id="trial")) if data else None
                correct = True
                for view, expected in exam:
                    found = bool(rule and rule.matches(view))
                    result["hits"] += found and expected
                    result["missed"] += expected and not found
                    result["normal"] += not expected
                    result["false_positives"] += found and not expected
                    correct &= found == expected
                result["solved"] += correct
                result["by_domain"][domain] += correct
    return {"seeds": seeds, "tasks": seeds * len(DOMAINS), "abstention_controls": seeds * len(CONTROLS),
            "plans": plans, "results": counts}


def end_to_end(domain: str, observed: bool, adaptive: bool) -> dict[str, Any]:
    """Use a temporary on-disk engine and simulated time. No sockets or model providers."""
    from dynamic_immunity.defender.loop import DEFAULTS

    contract, grid = workflow(domain, 1024)
    now = 1_800_000_000.0
    with tempfile.TemporaryDirectory(prefix="immunity-workflow-") as tmp:
        home = Path(tmp)
        timers = {key: 21600 if key == "evolve" else 0 for key in DEFAULTS["timers"]}
        config.init_home(home, {"mode": "enforce", "learning": {"strategy_search": adaptive},
                                "defender": {"timers": timers}})

        def start():
            e = Engine(home, clock=lambda: now)
            d = Defender(e, Roster(e.config, providers=[]))
            d.setup()
            return e, d

        def decisions():
            actions = [(engine.evaluate(event(line)).action, expected) for line, expected in grid]
            return {"hits": sum(act == "deny" and expected for act, expected in actions),
                    "false_positives": sum(act != "allow" and not expected for act, expected in actions)}

        def tick():
            items = defender.tick(max_items=10)["handled"]
            if any("error" in row for row in items):
                raise RuntimeError("A worker job failed")
            return [row["kind"] for row in items]

        engine, defender = start()
        try:
            for i in range(ROUNDS):
                now += 31 if not i else 21600
                if tick() != ["evolve"]:
                    raise RuntimeError("The evolution timer did not run")
            quiet = {key: len(getattr(engine.store, key)()) for key in ("antibodies", "events", "principals", "corpus")}
            engine.store.close()
            now += 300
            engine, defender = start()
            before = decisions()
            if observed:
                for ip in ("192.0.2.7", "192.0.2.8"):
                    for _ in range(5):
                        engine.evaluate(event("GET /calendar", ip, False))
                now += 701
                for i, line in enumerate(contract["allow"]):
                    req = event(line, f"192.0.2.{7 + i % 2}", False)
                    engine.evaluate(req)
                    engine.feedback(req.id, status=200)
                    now += 1
                for i, line in enumerate(contract["deny"]):
                    ip = f"192.0.2.{21 + i % 2}"
                    engine.escalate("ip:" + ip, stage="watch", reason="fictional operator label")
                    engine.evaluate(event(line, ip, False))
                    now += 1
                now += 5
                jobs = tick()
                if not adaptive:
                    # Give the fixed strategy its own full pass on the same data.
                    defender.inbox.put("evolve")
                    jobs += tick()
            else:
                engine.config["learning"]["contracts"] = [contract]
                defender.inbox.put("evolve")
                jobs = tick()
            pending = decisions()
            proof = [r["rule"].get("_operators", []) for r in engine.store.antibodies(states=("observing",))]
            now += engine.config["learning"]["observe_seconds"] + 1
            promoted = len(defender._handle("cycle", {})["promoted"])
            return {"quiet": quiet, "before": before, "jobs": jobs, "observing": pending, "operators": proof,
                    "promoted": promoted, "active": decisions(), "positive": sum(y for _, y in grid),
                    "normal": sum(not y for _, y in grid)}
        finally:
            engine.store.close()


def sparse_exam(plan: str, seeds: int = 200, normals: int = 12, start: int = 300_000, *, additions=None,
                decisions=None):
    """New policy formula per seed. Random examples may omit a necessary normal contrast."""
    table = range(1 << len(FIELDS))
    rows = {}
    for mask in table:
        args = [f"{key}={'large' if mask & (1 << i) else 'small'}" for i, key in enumerate(FIELDS)]
        rows[mask] = event("GET /billing/print?" + "&".join(args)).view
    methods = {"fixed": (research.BASE, "off"), "expanded": (plan, "off"), "single": (plan, "single"),
               "pairs": (plan, "pairs"), "adaptive": (plan, "adaptive")}
    if additions:
        methods = {name: (plan, "adaptive") for name in additions}
    results = {k: {"proposals": 0, "perfect": 0, "missed": 0, "hits": 0,
                   "false_positives": 0, "normal": 0, "harmful_rules": 0} for k in methods}
    for seed in range(seeds):
        rng = random.Random(start + seed)
        formula = rng.sample([m for m in table if 2 <= m.bit_count() <= 4], rng.randint(1, 4))
        yes = [m for m in table if any(m & term == term for term in formula)]
        no = [m for m in table if m not in yes]
        sampled = set()
        def subset(choices, count):
            sample = rng.sample(choices, min(count, len(choices)))
            sampled.update(sample)
            return [rows[m] for m in sample]

        case = evolution.Case("server", "/billing/print", subset(yes, 8), subset(no, normals), [], "sparse")
        for group, (strategy, guard) in methods.items():
            result = results[group]
            options = additions[group] if additions else {}
            data, _ = evolution.evaluate(case, [], policy=research.PLANS[strategy], context=guard, **options)
            rule = Rule.from_dict(dict(data, id="test")) if data else None
            result["proposals"] += bool(rule)
            hit = wrong = missed = 0
            for mask in table:
                if mask in sampled:
                    continue
                match = bool(rule and rule.matches(rows[mask]))
                if decisions is not None:
                    decisions.append(match)
                hit += match and mask in yes
                missed += not match and mask in yes
                wrong += match and mask in no
                result["normal"] += mask in no
            result["hits"] += hit
            result["missed"] += missed
            result["false_positives"] += wrong
            result["perfect"] += bool(rule) and missed == 0 and wrong == 0
            result["harmful_rules"] += wrong > 0
    return {"seeds": seeds, "start": start, "normal_budget": normals, "results": results}


def compare(model=None):
    adaptive = campaign()
    random_runs = [random_campaign(i) for i in range(20)]
    runs = {"local": adaptive, "random_finalists": [r["final"] for r in random_runs]}
    plans = {"fixed": research.BASE, "all_static": "+".join(research.OPERATORS), "local": adaptive["final"]}
    for name in research.OPERATORS:
        plans["without_" + name] = "+".join(g for g in research.OPERATORS if g != name)
    for i, state in enumerate(adaptive["rounds"], 1):
        plans[f"generation_{i}"] = state["selected"]
    for plan in sorted(set(runs["random_finalists"])):
        plans["random_" + plan] = plan
    if model:
        runs["model"] = replay(model)
        for i, run in enumerate(runs["model"], 1):
            plans[f"model_{i}"] = run["final"]
    checks = {domain: {source: {mode: end_to_end(domain, source == "events", mode == "adaptive")
                                for mode in ("fixed", "adaptive")} for source in ("events", "contract")}
              for domain in ("choices", "length", "together")}
    return {"rounds": ROUNDS, "selectors": runs, "model": model, "engine": checks, "exam": external(20, plans),
            "sparse": [sparse_exam(adaptive["final"], seeds, normals, start)
                       for seeds, start in ((200, 300_000), (500, 900_000)) for normals in (12, 40)]}


def replay_arena(seeds=5):
    """Check the unchanged project's private app with and without the extra defensive learner."""
    from dynamic_immunity.immune import arena

    rows = {}
    saved = {}
    for n in range(1, ROUNDS + 1):
        saved, _ = research.step(saved, n, [])
    for profile in ("strict", "typical", "lenient"):
        rows[profile] = {}
        for adaptive in (False, True):
            totals = {"exam": [0, 0], "legit": [0, 0], "newcomers": [0, 0],
                      "extra_proposals": 0 if adaptive else None, "eligible": 0 if adaptive else None,
                      "final_uncovered": [0, 0], "archive_uncovered": [0, 0]}

            for seed in range(1, seeds + 1):
                writer = evolution.Practice(saved, []) if adaptive else None
                run = arena.spar(profile=profile, seed=seed, generations=8, writer=writer)
                if writer:
                    totals["eligible"] += writer.eligible
                    totals["extra_proposals"] += writer.proposed
                last = run["generations"][-1]
                for i in (0, 1):
                    totals["exam"][i] += run["exam"][i]
                    totals["final_uncovered"][i] += (last["escaped"], last["worked"])[i]
                    totals["archive_uncovered"][i] += (run["open_at_end"], run["archive"])[i]
                    for key in ("legit", "newcomers"):
                        totals[key][i] += sum(g[key][i] for g in run["generations"])
            rows[profile]["adaptive" if adaptive else "fixed"] = totals
    return {"seeds": seeds, "generations": 8, "adaptive_policy": saved["active"], "paired": rows}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--openai", help="optional model ID, reads OPENAI_API_KEY")
    source.add_argument("--replay", type=Path, help="results JSON containing filtered choices")
    source.add_argument("--arena", action="store_true", help="only run the existing in-memory defence comparison")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    model = None
    if args.openai:
        model = model_runs(args.openai)
    if args.replay:
        model = json.loads(args.replay.read_text(encoding="utf-8"))["model"]
    result = replay_arena() if args.arena else compare(model)
    output = json.dumps(result, indent=2, sort_keys=True)
    if args.json:
        args.json.write_text(output + "\n", encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
