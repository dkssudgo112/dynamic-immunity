#!/usr/bin/env python3
"""Run the arena over several seeds and report how the defence holds up, generation by generation.

The arena itself is ``dynamic_immunity.immune.arena``: a simulated attacker, a model application and
a private in-memory engine. Nothing is sent anywhere. See docs/arena.md.

    PYTHONPATH=src python benchmarks/arena.py --seeds 10
    PYTHONPATH=src python benchmarks/arena.py --seeds 10 --json out.json --markdown out.md
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from dynamic_immunity import __version__
from dynamic_immunity.immune import arena


def summarise(runs: list[dict[str, Any]]) -> dict[str, Any]:
    generations = len(runs[0]["generations"])
    curve = []
    for index in range(generations):
        rows = [run["generations"][index] for run in runs]
        curve.append({"generation": index + 1,
                      "got_through": [sum(r["escaped"] for r in rows), sum(r["worked"] for r in rows)],
                      "old_still_open": [sum(r["archive_open"] for r in rows), sum(r["archive"] for r in rows)],
                      "rules": round(sum(r["rules"] for r in rows) / len(rows), 1),
                      "legitimate": [sum(r["legit"][0] for r in rows), sum(r["legit"][1] for r in rows)],
                      "newcomers": [sum(r["newcomers"][0] for r in rows), sum(r["newcomers"][1] for r in rows)]})
    operators: dict[str, int] = {}
    for run in runs:
        for name, count in run["open_operators"].items():
            operators[name] = operators.get(name, 0) + count
    return {"runs": len(runs), "curve": curve,
            "open_at_end": [sum(r["open_at_end"] for r in runs), sum(r["archive"] for r in runs)],
            "exam": [sum(r["exam"][0] for r in runs), sum(r["exam"][1] for r in runs)],
            "answered": [sum(g.get("answered", 0) for r in runs for g in r["generations"]),
                         sum(g.get("sent", 0) for r in runs for g in r["generations"])],
            "open_operators": dict(sorted(operators.items(), key=lambda kv: -kv[1]))}


def run(seeds: int, generations: int, notice: float) -> dict[str, Any]:
    result: dict[str, Any] = {"version": __version__, "seeds": seeds, "generations": generations, "notice": notice,
                              "server": {}, "agent": None}
    for profile in ("strict", "typical", "lenient"):
        runs = [arena.spar(generations=generations, profile=profile, seed=seed, notice=notice)
                for seed in range(1, seeds + 1)]
        result["server"][profile] = summarise(runs)
        print(f"  done: {profile}", file=sys.stderr)
    result["attackers"] = {}
    for title, who, decoy, early in (
            ("Many addresses, half of them careless", "search", False, False),
            ("An agent that drives scanners with their defaults", "scanner", False, False),
            ("An agent that read the source first", "reader", False, False),
            ("The same, with a decoy credential where it reads", "reader", True, False),
            ("A planner with four workers that re-plans within the day", "swarm", False, False),
            ("The same, with learning.contain_while_observing on", "swarm", False, True)):
        runs = [arena.spar(generations=generations, profile="typical", seed=seed, notice=notice, attacker=who,
                           source_decoy=decoy, early=early) for seed in range(1, seeds + 1)]
        result["attackers"][title] = summarise(runs)
        print(f"  done: {who}{' + decoy' if decoy else ''}", file=sys.stderr)
    result["exfil"] = arena.spar_exfil()
    agent = [arena.spar_agent(seed=seed) for seed in range(1, seeds + 1)]
    depths = sorted(agent[0]["by_depth"])
    missed: dict[str, int] = {}
    for one in agent:
        for name, count in one["missed_operators"].items():
            missed[name] = missed.get(name, 0) + count
    result["agent"] = {"by_depth": {str(d): [sum(a["by_depth"][d][0] for a in agent), sum(a["by_depth"][d][1] for a in agent)]
                                    for d in depths},
                       "missed_operators": dict(sorted(missed.items(), key=lambda kv: -kv[1]))}
    return result


def pct(pair: list[int]) -> str:
    return "n/a" if not pair[1] else f"{100 * pair[0] / pair[1]:.0f}% ({pair[0]}/{pair[1]})"


def markdown(result: dict[str, Any]) -> str:
    lines = [f"Dynamic Immunity {result['version']}, {result['seeds']} seeds, {result['generations']} generations, "
             f"half of the campaign's addresses noticed ({result['notice']}).", ""]
    for profile, data in result["server"].items():
        lines += [f"**Application: {profile}**", "",
                  "| Generation | Working spellings that got through | Earlier ones still open | Rules in force | "
                  "Legitimate use, people with history | People who just arrived |", "|---:|---|---|---:|---|---|"]
        for row in data["curve"]:
            lines.append(f"| {row['generation']} | {pct(row['got_through'])} | {pct(row['old_still_open'])} | "
                         f"{row['rules']} | {pct(row['legitimate'])} | {pct(row['newcomers'])} |")
        lines += ["", f"Still open after the last generation: {pct(data['open_at_end'])} of everything that ever got through.",
                  f"Exam at the end, every working spelling of one or two operators: {pct(data.get('exam', [0, 0]))} refused.",
                  "Operators in what stayed open: " + (", ".join(f"{k} ({v})" for k, v in list(data["open_operators"].items())[:10]) or "none"), ""]
    if result.get("attackers"):
        lines += ["**Who attacks (typical application)**", "",
                  "| Attacker | Got through on day 1 | On the last day | Requests that were answered at all | "
                  "Exam at the end: refused |", "|---|---|---|---|---|"]
        for title, data in result["attackers"].items():
            lines.append(f"| {title} | {pct(data['curve'][0]['got_through'])} | {pct(data['curve'][-1]['got_through'])} | "
                         f"{pct(data['answered'])} | {pct(data['exam'])} |")
        lines.append("")
    if result.get("exfil"):
        lines += ["**A decoy credential leaving an agent in layers of encoding**", "",
                  "| Layers | Refused |", "|---:|---|"]
        for depth, pair in result["exfil"]["by_depth"].items():
            lines.append(f"| {depth} | {pct(pair)} |")
        lines += ["", "Layers in what was not recognised: " +
                  ", ".join(f"{k} ({v})" for k, v in result["exfil"]["missed_layers"].items()), ""]
    agent = result["agent"]
    lines += ["**Agent gate, composed spellings**", "", "| Wrappers around the command | Refused |", "|---:|---|"]
    for depth, pair in agent["by_depth"].items():
        lines.append(f"| {depth} | {pct(pair)} |")
    lines += ["", "Wrappers in what was not recognised: " +
              (", ".join(f"{k} ({v})" for k, v in list(agent["missed_operators"].items())[:10]) or "none"), ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--seeds", type=int, default=10)
    parser.add_argument("--generations", type=int, default=8)
    parser.add_argument("--notice", type=float, default=0.5)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args(argv)
    result = run(args.seeds, args.generations, args.notice)
    text = markdown(result)
    print(text)
    if args.json:
        args.json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
