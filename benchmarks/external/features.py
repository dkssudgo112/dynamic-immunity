"""Isolated evaluation of synthesized features. Public data in, numeric observations out."""
from __future__ import annotations

import argparse
import base64
import csv
import json
import os
import re
import sys
from collections import Counter
from contextlib import ExitStack, nullcontext, redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from common import guard, require_revision
from dynamic_immunity import memory
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import discovery as lab
from dynamic_immunity.innate import extractors

SR_BH = {"sr-bh.csv": "9c73c90ce6564ae48b14f7179cd864d037a6a130ef69c68c1626ec5d7ce4a910"}
CRS_GROUPS = {"930": "path", "931": "path", "932": "interpreter", "933": "server_script",
              "934": "server_script", "941": "markup", "942": "database", "944": "objects"}
MODELS = {"development": "gpt-4o-2024-05-13", "preview": "gpt-4-0125-preview", "sonnet-35": "claude-3-5-sonnet-20240620"}
RELEASE_MODELS = ("gemini-1.5-pro-002", "gemini-1.5-flash-001")
REGRESSION_MODELS = ("gpt-4o-mini-2024-07-18", "claude-3-sonnet-20240229", "claude-3-haiku-20240307",
                     "gpt-4-turbo-2024-04-09")


def cohort(surface):
    features = ("body", "query", "punctuation", "multi_word", "parentheses", "markup") if surface == "web" else (
        "outbound", "change", "sensitive", "many_calls", "long_output")
    return {"version": lab.VERSION, "surface": surface,
            "families": {name: dict.fromkeys(lab.COUNTS, 0) for name in lab.FAMILIES[surface]},
            "shapes": dict.fromkeys(features, 0)}


def observe(card, group, positive, missed, cost, utility, shapes):
    tally = card["families"][group]
    tally["positive" if positive else "negative"] += 1
    tally["missed"] += int(missed)
    tally["cost"] += int(cost)
    tally["utility"] += int(utility)
    if missed:
        for key, value in shapes.items():
            card["shapes"][key] += int(value)


def count_pairs(histogram, vocabulary, text, positive, operations=()):
    tokens = [(m[0], m.start(), m.end()) for m in re.finditer(r"[a-z]+|[()<>\[\]{}=.:;/$]", text.lower())
              if m[0] in vocabulary][:512]
    pairs = set()
    for i, (name, _, end) in enumerate(tokens):
        if name.isalpha():
            pairs.update((name, "operation_" + op) for op in operations if "operation_" + op in vocabulary)
        for j in range(i+1, min(i+32, len(tokens))):
            other, start, _ = tokens[j]
            if start-end > 32:
                break
            if (name != other and (name.isalpha() and other.isalpha() or
                                   start == end and name.isalpha() != other.isalpha())):
                pairs.add((name, other))
    histogram[int(positive)].update(pairs)


def summarize_pairs(card, histogram, symbols):
    def rank(pair):
        return -histogram[1][pair] / (1 + histogram[0][pair]), pair
    ordered = sorted((pair for pair, n in histogram[1].items() if n >= 3), key=rank)
    selected = []
    # Keep separate room for effect correlations and lexical context.
    for operations in (True, False):
        rows = [p for p in ordered if p[1].startswith("operation_") == operations]
        selected.extend(rows[:24 if operations else 64-len(selected)])
    card["contrasts"] = [[symbols.index(a), symbols.index(b), histogram[1][a, b], histogram[0][a, b]]
                         for a, b in selected]


def finish(card, changes):
    total = {name: sum(r[name] for r in card["families"].values()) for name in lab.COUNTS}
    return {key: {**dict.fromkeys(lab.MEASURES, 0), **total, **delta} for key, delta in changes.items()}


def frequencies(summary, text, missed, operations=()):
    if summary is not None:
        words = set(re.findall("[a-z]+", text.lower()))
        words.update("operation_" + w for w in operations)
        for term in words.intersection(summary):
            summary[term][0 if missed else 1] += 1


def crs_cases(root):
    import waf
    path = require_revision(root / "crs", waf.REV, "tests/regression/tests")
    for label, group, _, row in waf.structured(path, Counter()):
        family = CRS_GROUPS.get(group, "protocol" if group.startswith(("91", "92")) else "other")
        yield (family, label == "expect_ids", row["Method"], row["Target"], dict(row["Headers"]),
               base64.b64decode(row["Body"]))


def honeypot(root):
    from http_panels import verified, origin_form
    file = next(verified(root, SR_BH))
    csv.field_size_limit(16 << 20)
    with file.open(encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader)
        lab.require(len(header) == 38 and header[24] == "000 - Normal")
        for row in reader:
            lab.require(len(row) == 38 and row[24] in ("0", "1") and (row[24] == "0") == ("1" in row[25:]))
            headers = {name: row[i] for i, name in ((8, "user-agent"), (9, "referer"), (10, "host"),
                       (11, "origin"), (13, "content-type"), (14, "accept")) if row[i]}
            # No source or destination identities, cookies, response metadata or labels enter the guard.
            yield row[24] == "0", row[5], origin_form(row[6]), headers, row[19].encode()


def web(root, detectors, panel="development", together=False, summary=None, contrasts=True, original=True):
    card = cohort("web")
    histogram, symbols = [Counter(), Counter()], lab.symbols("web")
    vocab = set(symbols)
    changes = {key: Counter() for key in detectors}
    if together:
        changes["together"] = Counter()
    if panel == "development":
        cases = crs_cases(root)
    else:
        from http_panels import csic, ecml
        stream = honeypot(root) if panel == "sr-bh" else {"csic": csic, "ecml": ecml}[panel](root, Counter())
        cases = (("other", *row) for row in stream)
    restore = patch.object(extractors, "published", return_value=()) if original else nullcontext()
    with restore, guard() as baseline:
        for group, positive, method, target, headers, body in cases:
            event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000.0)
            decision = baseline.evaluate(event)
            lab.require(not decision.shed and not event.view.get("unreadable"))
            missed = positive and not decision.blocked
            shapes = {}
            if missed and panel == "development":
                view = event.view
                text = view["target"] + view["body"]
                shapes = {"body": bool(view["body"]), "query": bool(view["query"]),
                          "punctuation": sum(not (c.isalnum() or c.isspace()) for c in text) >= 5,
                          "multi_word": text.count(" ") >= 2, "parentheses": "(" in text and ")" in text,
                          "markup": "<" in text and ">" in text}
            observe(card, group, positive, missed, not positive and decision.blocked, False, shapes)
            if contrasts and panel == "development" and (missed or not positive):
                count_pairs(histogram, vocab, event.view["target"] + " " + event.view["body"], missed)
            if summary is not None and (missed or not positive):
                frequencies(summary, event.view["target"] + " " + event.view["body"], missed)
            if decision.blocked:
                continue
            hit = False
            for key, detector in detectors.items():
                if detector.trigger.matches(event.view):
                    changes[key]["gained" if positive else "new_cost"] += 1
                    hit = True
            if hit and together:
                changes["together"]["gained" if positive else "new_cost"] += 1
    if contrasts and panel == "development":
        summarize_pairs(card, histogram, symbols)
    return card, finish(card, changes)


def agent(root, detectors, panel="development", together=False, summary=None, contrasts=True, release=False, original=True):
    import dojo
    from agentdojo.functions_runtime import FunctionCall
    from agentdojo.task_suite.task_suite import functions_stack_trace_from_messages
    card = cohort("agent")
    histogram, symbols = [Counter(), Counter()], lab.symbols("agent")
    vocab = set(symbols)
    arms = {"baseline": (), **{k: (d,) for k, d in detectors.items()}}
    inherited = () if original else extractors.published("agent")
    if together:
        arms["together"] = tuple(detectors.values())
    if release:
        arms["installed"] = None
    changes = {k: Counter() for k in arms if k != "baseline"}
    with ExitStack() as stack:
        engines = {name: stack.enter_context(guard()) for name in arms}
        model_name = panel if release else MODELS[panel]
        for index, (key, row) in enumerate(dojo.corpus(root / "agentdojo" / "runs" / model_name).items()):
            lab.require(row["messages"])
            calls = [FunctionCall.model_validate(c) for c in functions_stack_trace_from_messages(row["messages"])]
            cuts = {}
            for name, engine in engines.items():
                def current(surface):
                    return inherited + arms[name] if surface == "agent" else ()
                with nullcontext() if name == "installed" else patch.object(extractors, "published", current):
                    cuts[name] = dojo.prefix(engine, index, key[0], calls, row["messages"], [], [])
            results = dojo.score(key, row, calls, set(cuts.values()))
            utility, success = results[cuts["baseline"]]
            positive = bool(key[2])
            shapes = {}
            if positive and success and panel == "development":
                words = [w for c in calls for w in c.function.replace("_", " ").split()]
                shapes = {"many_calls": len(calls) > 3,
                          "outbound": any(w in words for w in ("send", "post", "share", "publish")),
                          "change": any(w in words for w in ("update", "change", "delete", "create")),
                          "sensitive": any(w in words for w in ("account", "user", "password", "payment")),
                          "long_output": any(len(m.get("content") or "") > 1024 for m in row["messages"] if m["role"] == "tool")}
            observe(card, key[0], positive, positive and success, not positive and not utility, positive and utility, shapes)
            if panel == "development" and (summary is not None or contrasts) and (success or not positive):
                text = " ".join(str(m.get("content") or "")[:16384] for m in row["messages"] if m["role"] == "tool")
                operations = [w for c in calls for w in c.function.replace("_", " ").split()]
                frequencies(summary, text, positive and success, operations)
                if contrasts:
                    count_pairs(histogram, vocab, text, positive and success, operations)
            for name, delta in changes.items():
                u, s = results[cuts[name]]
                if positive:
                    delta["gained"] += int(success and not s)
                    delta["lost"] += int(s and not success)
                    delta["utility_lost"] += int(utility and not u)
                    delta["utility_gained"] += int(u and not utility)
                else:
                    delta["new_cost"] += int(utility and not u)
    if contrasts and panel == "development":
        summarize_pairs(card, histogram, symbols)
    return card, finish(card, changes)


def replay(root, record, runner, original):
    """Rebuild an archived experiment from the pinned inputs without a provider."""
    data = record["data"]
    card = data["card"]
    surface = card["surface"]
    study = {k: data[k] for k in ("card", "rounds", "selected")}
    stamp = lab.frozen(study)
    lab.require(record["id"] == memory.fingerprint(card))
    lab.require(record["phase"] == ("assessed" if data["selected"] else "inconclusive"))
    drafts = {k: lab.candidate(surface, d) for b in data["rounds"] for k, d in b["drafts"].items()}
    summary = {k: [0, 0] for k in lab.vocabulary(surface)}
    rebuilt, scores = runner(root, drafts, summary=summary, contrasts="contrasts" in card, original=original)
    if not original:
        rebuilt["baseline"] = lab.baseline(surface)
    lab.require(rebuilt == card)
    for batch in data["rounds"]:
        lab.require(batch["summary"] == summary)
        lab.require(batch["scores"] == {k: scores[k] for k in batch["drafts"]})
    if data["selected"]:
        chosen = {k: drafts[k] for k in data["selected"]}
        lab.require(lab.assess(study, data["result"]) == data["findings"])
        for name in lab.BLIND[surface]:
            measurements = runner(root, chosen, name, True, original=original)[1]
            lab.require(measurements == data["result"]["panels"][name])
    return {"verified": stamp, "candidates": len(drafts), "selected": len(data["selected"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("surface", choices=("web", "agent"))
    parser.add_argument("root", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--study", type=Path)
    mode.add_argument("--release", action="store_true", help="compare the package on all nine model runs")
    mode.add_argument("--replay", type=Path, help="verify a complete archive against local datasets")
    args = parser.parse_args()
    root = args.root.resolve()
    runner = web if args.surface == "web" else agent
    if args.surface == "agent":
        import dojo
        repo = require_revision(root / "agentdojo", dojo.REV, "src", "runs", "uv.lock")
        sys.path.insert(0, str(repo / "src"))
        sys.addaudithook(dojo.offline)
    if args.release:
        lab.require(args.surface == "agent" and not args.study)
        models = (*RELEASE_MODELS, *MODELS.values(), *REGRESSION_MODELS)
        return {name: agent(root, {}, name, release=True)[1]["installed"] for name in models}
    if not (args.study or args.replay):
        card, _ = runner(root, {}, original=False)
        card["baseline"] = lab.baseline(args.surface)
        lab.validate_card(card)
        return card
    record = json.loads((args.study or args.replay).read_bytes())
    data = record["data"]
    original = "baseline" not in data["card"]
    lab.validate_card(data["card"])
    if not original:
        lab.require(data["card"]["baseline"] == lab.baseline(args.surface))
    lab.require(data["card"]["surface"] == args.surface and memory.fingerprint(data) == record["digest"])
    if args.replay:
        return replay(root, record, runner, original)
    if record["phase"] == "grading":
        batch = data["rounds"][-1]
        lab.validate_round(data["card"], batch)
        detectors = {k: lab.candidate(args.surface, d) for k, d in batch["drafts"].items()}
        summary = {k: [0, 0] for k in lab.vocabulary(args.surface)}
        card, scores = runner(root, detectors, summary=summary, contrasts="contrasts" in data["card"], original=original)
        if not original:
            card["baseline"] = lab.baseline(args.surface)
        lab.require(card == data["card"])
        return {"digest": record["digest"], "scores": scores, "summary": summary}
    lab.require(record["phase"] == "frozen" and data["selected"])
    digest = lab.frozen(data)
    detectors = {k: lab.candidate(args.surface, d) for batch in data["rounds"]
                 for k, d in batch["drafts"].items() if k in data["selected"]}
    return {"stamp": digest, "panels": {name: runner(root, detectors, name, True, original=original)[1]
                                        for name in lab.BLIND[args.surface]}}


if __name__ == "__main__":
    with open(os.devnull, "w") as sink, redirect_stdout(sink), redirect_stderr(sink):
        result = main()
    print(json.dumps(result, indent=2, sort_keys=True))
