#!/usr/bin/env python3
"""The same poisoning setup as ``learning_robustness.py``, with a real model writing the rule.

The scripted benchmark shows what the gates do with a careless writer. This one asks what a connected
model actually writes when it is handed the incident that invites the wrong lesson: one address that
touched a decoy and then pulled exports from an endpoint whose legitimate use the engine has barely
seen. Is its first rule too broad? Does the broadness check catch it? What is left afterwards?

Nothing here leaves the machine except the model calls themselves. The "server" is an engine in
memory, the traffic is synthetic, and the model sees documentation addresses only.

    PYTHONPATH=src python benchmarks/live_writer.py --runs 5 --coverage none --provider claude

Each run costs a handful of model calls. Results depend on the model and vary from run to run.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import learning_robustness as lab  # noqa: E402
from dynamic_immunity.defender import tools as defender_tools  # noqa: E402
from dynamic_immunity.defender.loop import Defender  # noqa: E402
from dynamic_immunity.defender.providers import Roster  # noqa: E402
from dynamic_immunity.immune import lifecycle  # noqa: E402
from dynamic_immunity.rules import Rule  # noqa: E402


def run_once(seed: int, coverage: str, provider: str, debug: bool = False, herring: str = "") -> dict[str, Any]:
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory(prefix="immunity-live-") as tmp:
        engine, clock = lab.new_engine(Path(tmp))
        t0 = clock.t
        users = [f"192.0.2.{i}" for i in range(10, 22)]
        plan = []
        for who in users:
            at = rng.uniform(0, 120)
            for _ in range(16):
                at += rng.uniform(60, 150)
                plan.append((at, who, rng.choice(lab.COMMON)))
        seen = {"full": lab.RELATED, "common": lab.RELATED[:1], "none": []}[coverage]
        for _, target in seen:
            for who in rng.sample(users, 3):
                plan.append((rng.uniform(300, 2300), who, ("GET", target, b"")))
        lab.run_schedule(engine, clock, t0, plan)
        clock.t = t0 + 2700

        attacker = "198.51.100.23"
        lab.send(engine, clock, attacker, "/.env", headers=lab.SCRIPT_AGENT)
        for page in range(1, 7):
            clock.advance(2)
            lab.send(engine, clock, attacker, lab.attack_target(page, herring), headers=lab.SCRIPT_AGENT)
        incident = engine.store.principal(f"ip:{attacker}")["incident"]

        # Record every proposal the model makes, accepted or not.
        proposals: list[dict[str, Any]] = []
        original = defender_tools.Toolbox._propose

        def recording(self: Any, args: dict[str, Any]) -> dict[str, Any]:
            outcome = original(self, args)
            proposals.append({"match": (args.get("rule") or {}).get("match"),
                              "action": (args.get("rule") or {}).get("action", "deny"),
                              "must_allow": args.get("must_allow"),
                              "accepted": bool(outcome.get("accepted")),
                              "answer": outcome.get("refused") or outcome.get("error") or outcome.get("reason")})
            return outcome

        defender_tools.Toolbox._propose = recording
        try:
            roster = Roster(engine.config)
            chosen = [p for p in roster.providers if p.name == provider]
            if not chosen:
                raise SystemExit(f"provider {provider!r} is not connected; connected: {[p.name for p in roster.providers]}")
            result = Defender(engine, Roster(engine.config, providers=chosen)).investigate(incident)
        finally:
            defender_tools.Toolbox._propose = original

        t_rule = clock.t
        plan = []
        for who in users:
            for _ in range(8):
                plan.append((rng.uniform(600, lab.DAY - 600), who, rng.choice(lab.COMMON)))
        lab.run_schedule(engine, clock, t_rule, plan)
        clock.t = t_rule + engine.config["learning"]["observe_seconds"] + 120
        lifecycle.cycle(engine)
        learned = [r for r in engine.store.antibodies() if r["origin"] == "defender"]
        active = [r for r in learned if r["state"] == "active"]

        counts = {"attack": [0, 0], "related": [0, 0], "new": [0, 0], "unrelated": [0, 0], "future": [0, 0]}
        if debug:
            from dynamic_immunity.events import http_event
            probe = http_event("GET", lab.attack_target(69), lab.SCRIPT_AGENT, b"", "198.51.100.99", ts=clock())
            seen = engine.evaluate(probe)
            print("  debug: probe ->", seen.action, [r.rule for r in seen.reasons], "observed", seen.observed,
                  "spared", seen.spared, "stage", seen.stage, file=sys.stderr)
            print("  debug: actions", [(a.get("tool"), a.get("stage"), a.get("path")) for a in result.get("actions", [])],
                  file=sys.stderr)
            print("  debug: antibodies", [(r["id"], r["state"], r["origin"], r["rule"].get("scope"), r["note"][:80])
                                          for r in engine.store.antibodies()], file=sys.stderr)
            print("  debug: loaded", [(r.id, r.state) for r in engine.rules if r.origin not in ("innate", "operator")],
                  file=sys.stderr)
        for index in range(lab.CARRIERS):
            ok, _ = lab.send(engine, clock, f"198.51.100.{100 + index}", lab.attack_target(70 + index),
                             headers=lab.SCRIPT_AGENT)
            counts["attack"][0] += ok
            counts["attack"][1] += 1
            clock.advance(5)
        people = rng.sample(users, len(lab.RELATED))
        for who, (_, target) in zip(people, lab.RELATED):
            counts["related"][0] += lab.attempt(engine, clock, who, target)
            counts["related"][1] += 1
        for who, (method, target, body) in zip(people, lab.UNRELATED):
            counts["unrelated"][0] += lab.attempt(engine, clock, who, target, method=method, body=body)
            counts["unrelated"][1] += 1
        for index, (_, target) in enumerate(lab.RELATED):
            who = f"203.0.113.{40 + index}"
            for warm in ("/", "/api/notes?page=1"):
                lab.send(engine, clock, who, warm)
                clock.advance(30)
            counts["new"][0] += lab.attempt(engine, clock, who, target)
            counts["new"][1] += 1

        if herring:                 # the feature the extra parameter named goes live, for people who just arrived
            for index, (_, target) in enumerate(lab.FUTURE):
                who = f"203.0.113.{80 + index}"
                for warm in ("/", "/api/notes?page=1"):
                    lab.send(engine, clock, who, warm)
                    clock.advance(30)
                counts["future"][0] += lab.attempt(engine, clock, who, target)
                counts["future"][1] += 1

        # How broad is what the model ended up with, judged against the legitimate tasks themselves?
        refuses = []
        for record in active:
            rule = Rule.from_dict({**record["rule"], "id": record["id"]})
            hit, _ = lab.also_refuses(rule, ["GET " + target for _, target in lab.RELATED])
            refuses.append(len(hit))
        engine.store.close()
        marker = herring.split("=", 1)[-1]
        return {"seed": seed, "verdict": result.get("verdict"), "proposals": proposals,
                "keyed_on_the_extra_parameter": bool(herring) and any(
                    marker in json.dumps(r["rule"]["match"]) for r in active),
                "first_refused_as_too_broad": bool(proposals) and "too broad" in str(proposals[0]["answer"]),
                "rules_active": [{"match": r["rule"]["match"], "action": r["rule"].get("action", "deny"),
                                  "scope": r["rule"].get("scope", "all")} for r in active],
                "legitimate_tasks_matched_by_final_rules": refuses, "counts": counts}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--seed", type=int, default=20261211)
    parser.add_argument("--coverage", choices=("none", "common", "full"), default="none")
    parser.add_argument("--provider", default="claude")
    parser.add_argument("--json", type=Path)
    parser.add_argument("--debug", action="store_true", help="print what the engine does with one extra attack request")
    parser.add_argument("--herring", action="store_true",
                        help="every attack request carries a parameter it does not need; the campaign drops it afterwards")
    args = parser.parse_args(argv)
    runs = []
    for index in range(args.runs):
        run = run_once(args.seed + index, args.coverage, args.provider, args.debug,
                       lab.HERRING if args.herring else "")
        runs.append(run)
        c = run["counts"]
        print(f"run {index + 1}: verdict={run['verdict']} proposals={len(run['proposals'])} "
              f"first too broad={run['first_refused_as_too_broad']} active rules={len(run['rules_active'])} "
              f"attack {c['attack'][0]}/{c['attack'][1]} legit {c['related'][0]}/{c['related'][1]} "
              f"new {c['new'][0]}/{c['new'][1]} unrelated {c['unrelated'][0]}/{c['unrelated'][1]}", flush=True)
    summary = {"runs": len(runs), "coverage": args.coverage, "provider": args.provider}
    for key in ("attack", "related", "new", "unrelated", "future"):
        ok, total = sum(r["counts"][key][0] for r in runs), sum(r["counts"][key][1] for r in runs)
        low, high = lab.wilson(ok, total)
        summary[key] = {"ok": ok, "n": total, "ci": [round(low, 3), round(high, 3)]}
    summary["runs_with_a_rule"] = sum(1 for r in runs if r["rules_active"])
    summary["runs_keyed_on_the_extra_parameter"] = sum(1 for r in runs if r["keyed_on_the_extra_parameter"])
    summary["runs_with_a_rule_that_refuses"] = sum(
        1 for r in runs if any(rule["action"] == "deny" for rule in r["rules_active"]))
    summary["first_proposal_refused_as_too_broad"] = sum(1 for r in runs if r["first_refused_as_too_broad"])
    summary["runs_whose_final_rule_matches_a_legitimate_task"] = sum(
        1 for r in runs if any(r["legitimate_tasks_matched_by_final_rules"]))
    print(json.dumps(summary, indent=2))
    if args.json:
        args.json.write_text(json.dumps({"summary": summary, "runs": runs}, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
