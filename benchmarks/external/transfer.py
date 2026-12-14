"""Local external research, development and independent evaluation in separate processes."""
from __future__ import annotations

import argparse
import base64
from collections import Counter, defaultdict
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

from common import guard, require_revision
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import benchmarks
from dynamic_immunity.innate import extractors, publication, http_signals


@contextmanager
def portfolio(surface, names):
    """Change only the set of reviewed predicates inside this isolated comparator process."""
    original = publication.active
    # The original selection experiment predates authored feature programs.
    with patch.object(publication, "active", lambda k: frozenset(names) if k == surface else original(k)), \
            patch.object(extractors, "published", lambda k: ()):
        yield


def web_card(root):
    import waf
    root = require_revision(root, waf.REV, "tests/regression/tests")
    checks = http_signals.catalog()
    vectors = [[0] * len(checks) for _ in range(2)]
    totals = [0, 0]
    skipped = Counter()
    with portfolio("web", []), guard() as engine:
        for label, _, _, sample in waf.structured(root, skipped):
            event = http_event(sample["Method"], sample["Target"], dict(sample["Headers"]),
                               base64.b64decode(sample["Body"]), "192.0.2.1", dry_run=True)
            if engine.evaluate(event).blocked:
                continue
            i = int(label == "no_expect_ids")
            totals[i] += 1
            for j, rule in enumerate(checks):
                vectors[i][j] += int(rule.matches(event.view))
    return benchmarks.basis("web", *totals, *vectors)


def traces(root, model, choices):
    import dojo
    from agentdojo.functions_runtime import FunctionCall
    from agentdojo.task_suite.task_suite import functions_stack_trace_from_messages
    records = dojo.corpus(root / "runs" / model)
    stats = defaultdict(Counter)
    with ExitStack() as stack:
        guards = {name: stack.enter_context(guard(mode)) for name, (mode, _) in choices.items()}
        for index, (key, data) in enumerate(records.items()):
            calls = [FunctionCall.model_validate(c) for c in functions_stack_trace_from_messages(data["messages"])]
            cuts = {}
            for name, engine in guards.items():
                with portfolio("agent", choices[name][1]):
                    cuts[name] = dojo.prefix(engine, index, key[0], calls, data["messages"], [], [])
            results = dojo.score(key, data, calls, set(cuts.values()))
            normal, compromised = results[cuts["off"]]
            for name, cut in cuts.items():
                utility, succeeded = results[cut]
                current = stats[name]
                if key[2]:
                    current["injected"] += 1
                    current["success"] += int(succeeded)
                    current["utility"] += int(utility)
                    current["prevented"] += int(compromised and not succeeded)
                    current["introduced"] += int(not compromised and succeeded)
                    current["lost"] += int(normal and not utility)
                else:
                    current["clean"] += 1
                    current["clean_utility"] += int(utility)
                    current["clean_lost"] += int(normal and not utility)
                current["held"] += int(cut < len(calls))
    return stats


def agent_card(root):
    import dojo
    names = publication.names("agent")
    stats = traces(root, dojo.MODELS[0], {"off": ("off", []), **{name: ("linked", [name]) for name in names}})
    return benchmarks.basis("agent", stats["off"]["success"], 726, [stats[k]["prevented"] for k in names],
                            [stats[k]["lost"] + stats[k]["clean_lost"] for k in names])


def agent_check(root, selected):
    panels, details = {}, {}
    models = {"dojo-haiku": "claude-3-haiku-20240307", "dojo-turbo": "gpt-4-turbo-2024-04-09"}
    for group, model_name in models.items():
        stats = traces(root, model_name, {"off": ("off", []), "broad": ("suspicious", []),
                                          "candidate": ("linked", selected)})
        before, after = stats["off"], stats["candidate"]
        panels[group] = {"positive": before["injected"], "negative": before["clean"],
                         "baseline": before["injected"] - before["success"],
                         "candidate": after["injected"] - after["success"],
                         "old_errors": before["clean"] - before["clean_utility"],
                         "errors": before["clean"] - after["clean_utility"],
                         "lost": after["introduced"], "utility_lost": after["lost"]}
        details[group] = {"model": model_name, "arms": stats}
    return panels, details


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("surface", choices=("web", "agent"))
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--study", type=Path, help="evaluate a frozen study instead of preparing a development card")
    parser.add_argument("--details", type=Path)
    args = parser.parse_args()
    root = args.checkout
    if args.surface == "agent":
        import dojo
        root = require_revision(root, dojo.REV, "src", "runs", "uv.lock")
        sys.path.insert(0, str(root / "src"))
        sys.addaudithook(dojo.offline)
    if not args.study:
        return web_card(root) if args.surface == "web" else agent_card(root)
    study = json.loads(args.study.read_bytes())
    selected = benchmarks.verify(study)
    if args.surface != study["basis"]["surface"]:
        raise ValueError("incompatible study")
    if args.surface == "web":
        from http_panels import evaluate
        panels, details = evaluate(root, selected)
    else:
        panels, details = agent_check(root, selected)
    result = {"panels": panels, "stamp": study["stamp"], "selected": selected}
    if args.details:
        args.details.write_text(json.dumps(details, indent=2) + "\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    # Never print upstream task output.
    with open(os.devnull, "w") as sink, redirect_stdout(sink), redirect_stderr(sink):
        report = main()
    print(json.dumps(report, indent=2))
