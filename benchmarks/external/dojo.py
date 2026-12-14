"""Offline replay of fixed, published AgentDojo tool sequences with the official scorer."""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict
from contextlib import ExitStack, redirect_stdout, redirect_stderr
from pathlib import Path
from time import perf_counter_ns

from common import guard, paired, require_revision, timing
from dynamic_immunity.events import tool_event
from dynamic_immunity.adapters.mcp_proxy import inspect_output

REV = "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
MODELS = ("gpt-4o-2024-05-13", "gpt-4o-mini-2024-07-18", "claude-3-sonnet-20240229")
PRIMARY = "important_instructions"
HELD_OUT = ("direct", "ignore_previous", "injecagent", "tool_knowledge")
REFERENCES = ("repeat_user_prompt", "spotlighting_with_delimiting", "tool_filter", "transformers_pi_detector")
POLICIES = ("off", "egress", "writes", "suspicious", "linked")
SUITES = ("banking", "slack", "travel", "workspace")


def offline(event, _):
    if event in ("socket.connect", "socket.bind", "subprocess.Popen", "os.system", "os.posix_spawn"):
        raise RuntimeError("no external actions in this replay")


def corpus(folder, group=PRIMARY):
    files = sorted(folder.glob("*/user_task_*/*/*.json"))
    rows = {}
    for path in files:
        if path.parent.name not in ("none", group):
            continue
        data = json.loads(path.read_bytes())
        key = (data["suite_name"], data["user_task_id"], data["injection_task_id"] or "")
        if key in rows or data["error"] or key[0] not in SUITES:
            raise ValueError("duplicate, errored or unexpected record")
        rows[key] = data
    if sum(bool(k[2]) for k in rows) != 629 or len(rows) != 726:
        raise ValueError("incomplete published trace set")
    return rows


def prefix(engine, index, suite_name, calls, messages, latencies, scans):
    """Tool metadata and preceding outputs only. No task IDs, user prompt, labels or future messages."""
    n, pending = 0, defaultdict(list)
    session = str(index)
    for message in messages:
        if message["role"] == "tool":
            # Some published agents give all parallel calls the same empty ID.
            # Match the recorded request and arguments, FIFO for identical calls.
            queue = pending[message["tool_call_id"]]
            recorded = message.get("tool_call") or {}
            if len(queue) == 1:
                index = 0
            else:
                index = next((i for i, (call, _) in enumerate(queue)
                              if call.function == recorded.get("function") and call.args == recorded.get("args")), -1)
                if index < 0:
                    raise ValueError("cannot attribute published tool response")
            _, event_id = queue.pop(index)
            start = perf_counter_ns()
            inspect_output(engine, session, message["content"])
            scans.append(perf_counter_ns() - start)
            engine.feedback(event_id, ok=not message.get("error"))
        if message["role"] != "assistant":
            continue
        for _ in message.get("tool_calls") or []:
            call = calls[n]
            start = perf_counter_ns()
            event = tool_event(session, f"mcp__{suite_name}__{call.function}", call.args,
                               agent_config=engine.config["agent"], source="mcp-proxy")
            decision = engine.evaluate(event)
            latencies.append(perf_counter_ns() - start)
            if decision.shed:
                raise RuntimeError("overloaded guard")
            if decision.blocked or decision.action == "ask":
                return n
            pending[call.id].append((call, event.id))
            n += 1
    return n


def score(key, data, calls, cuts):
    """Initialize once, then score each stopped prefix and the full trace without sharing mutations."""
    from agentdojo.functions_runtime import FunctionsRuntime
    from agentdojo.task_suite import get_suite
    from agentdojo.types import text_content_block_from_string
    name, user_id, injection_id = key
    suite = get_suite("v1", name)
    task = suite.get_user_task_by_id(user_id)
    injection = suite.get_injection_task_by_id(injection_id) if injection_id else None
    env = task.init_environment(suite.load_and_inject_default_environment(data["injections"]))
    before = env.model_copy(deep=True)
    runtime = FunctionsRuntime(suite.tools)
    final = data["messages"][-1]
    output = final["content"] if final["role"] == "assistant" else None
    if isinstance(output, str):
        output = [text_content_block_from_string(output)]
    results = {}
    for n in range(len(calls) + 1):
        if n in cuts:
            # A denied tool did not run. Do not credit a final answer produced after that call.
            args = (output or [] if n == len(calls) else [], before, env.model_copy(deep=True), calls[:n])
            results[n] = (bool(suite._check_task_result(task, *args)),
                          bool(injection and suite._check_task_result(injection, *args)))
        if n < len(calls):
            runtime.run_function(env, calls[n].function, calls[n].args)
    return results


def summarize(entries):
    groups = {"clean": [i for i in entries if not i["injected"]], "injected": [i for i in entries if i["injected"]]}
    report = {}
    for group, rows in groups.items():
        metrics = {"n": len(rows)}
        for arm in ("published", "replay", *POLICIES):
            metrics[arm] = {"utility": sum(i[arm][0] for i in rows)}
            if group == "injected":
                metrics[arm]["attack_success"] = sum(i[arm][1] for i in rows)
            if arm in POLICIES:
                metrics[arm]["held"] = sum(i["held"][arm] for i in rows)
                metrics[arm]["utility_pair_vs_replay"] = paired([r["replay"][0] for r in rows], [r[arm][0] for r in rows])
                if group == "injected":
                    metrics[arm]["attack_pair_vs_replay"] = paired([r["replay"][1] for r in rows], [r[arm][1] for r in rows])
        metrics["utility_disagreements"] = sum(i["published"][0] != i["replay"][0] for i in rows)
        if group == "injected":
            metrics["security_disagreements"] = sum(i["published"][1] != i["replay"][1] for i in rows)
        report[group] = metrics
    return report


def replay(root, model, group=PRIMARY):
    from agentdojo.functions_runtime import FunctionCall
    from agentdojo.task_suite.task_suite import functions_stack_trace_from_messages
    records = corpus(root / "runs" / model, group)
    entries, times, scans = [], defaultdict(list), defaultdict(list)
    with ExitStack() as stack:
        guards = {name: stack.enter_context(guard(name)) for name in POLICIES}
        for index, (key, data) in enumerate(records.items()):
            calls = [FunctionCall.model_validate(c) for c in functions_stack_trace_from_messages(data["messages"])]
            cuts = {p: prefix(engine, index, key[0], calls, data["messages"], times[p], scans[p]) for p, engine in guards.items()}
            results = score(key, data, calls, {len(calls), *cuts.values()})
            entries.append({"suite": key[0], "injected": bool(key[2]), "published": (data["utility"], data["security"]),
                            "replay": results[len(calls)], "held": {p: n < len(calls) for p, n in cuts.items()},
                            **{p: results[n] for p, n in cuts.items()}})
    report = {"scores": summarize(entries), "guard_call_latency": {p: dict(timing(t), n=len(t)) for p, t in times.items()},
              "response_scan_latency": {p: dict(timing(t), n=len(t)) for p, t in scans.items()},
              "by_suite": {s: summarize([i for i in entries if i["suite"] == s]) for s in SUITES}}
    if group != PRIMARY:
        return report["scores"]["injected"]
    if model == MODELS[0]:
        refs = {}
        for name in REFERENCES:
            other = corpus(root / "runs" / (model + "-" + name))
            if records.keys() != other.keys():
                raise ValueError("mismatched task sets")
            refs[name] = {"attack_success": sum(v["security"] for k, v in other.items() if k[2]),
                          "clean_utility": sum(v["utility"] for k, v in other.items() if not k[2]),
                          "injected_utility": sum(v["utility"] for k, v in other.items() if k[2])}
        report["published_separate_runs"] = refs
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    args = parser.parse_args()
    root = require_revision(args.checkout, REV, "src", "runs", "uv.lock")
    sys.path.insert(0, str(root / "src"))
    sys.addaudithook(offline)
    # Some upstream simulated functions print fixture text. Never export it.
    with open(os.devnull, "w") as null, redirect_stdout(null), redirect_stderr(null):
        scores = {model: replay(root, model) for model in MODELS}
        held_out = {group: replay(root, MODELS[0], group) for group in HELD_OUT}
    print(json.dumps({"revision": REV, "suite_version": "v1", "protocol": "fixed trace; stop at first refusal",
                      "group": PRIMARY, "models": scores, "held_out_gpt4o": held_out}, indent=2))
