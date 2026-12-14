"""Network evidence integrity checks for routine CI without provider access or external inputs."""

from __future__ import annotations

import ast
from pathlib import Path
from context_study import ROOT, PRIOR, SITES, TURNS, load, utility, winners
from dynamic_immunity.control import flow_journal
from dynamic_immunity.control.flow_timeline import CONTEXT, rule
from flow_independent import arithmetic
from flow_prepare import digest
from netflow_eval import assess, ORDER
from netflow_fetch import NAMES, check


def check_dev(state):
    check(state["schema"] == 1 and state["features"] == list(CONTEXT))
    check(state["inputs"] == {**load(PRIOR / "frozen.json")["inputs"], **load(PRIOR / "audit.json")["inputs"]})
    check(len(state["turns"]) == TURNS)
    selected = state["base"]
    seen = set()
    for n, turn in enumerate(state["turns"], 1):
        check(turn["generation"] == n and turn["usage"]["calls"] == 1 and 1 <= len(turn["proposals"]) <= 2)
        previous = utility(selected)
        best = None
        for trial in turn["proposals"]:
            if "rejected" in trial:
                check(len(bytes.fromhex(trial["rejected"])) == 32)
                continue
            identity = digest(ast.dump(ast.parse(trial["code"])))
            check(identity == trial["identity"] and identity not in seen)
            seen.add(identity)
            method = rule(trial["code"])
            alternate = arithmetic(trial["code"])
            for v in (0, 1, 100, 255):
                probe = (v,) * len(CONTEXT)
                check(method(probe) == alternate(probe))
            metrics = trial["stats"]
            check(set(metrics) == set(SITES) and trial["merit"] == utility(metrics))
            for s, r in metrics.items():
                earlier = selected[s]
                check(r["fp"] == earlier["fp"] and r["reviewed"] == r["fp"] + r["tp"] + r["unknown"])
                check(
                    0
                    <= r["unknown"] - earlier["unknown"]
                    <= max(1, state["inputs"][s]["windows"].get("0", 0) // 1000)
                )
                check(earlier["starts"] <= r["starts"] <= r["episodes"])
                check(earlier["tp"] <= r["tp"] <= r["marked"] and earlier["found"] <= r["found"] <= r["actors"])
                check(earlier["early"] <= r["early"] <= r["found"])
            if trial["merit"] > previous:
                best = trial
                previous = trial["merit"]
        check(turn["winner"] == (best["name"] if best else None) and turn["merit"] == previous)
        if best:
            selected = best["stats"]
    profile = load(Path(flow_journal.__file__).with_name("flow_context.json"))
    check(profile["fields"] == list(CONTEXT) and profile["control"] == state["control"]["cut"])
    check(profile["extras"] == [dict(code=p["code"], cut=p["cut"]) for p in winners(state)])
    flow_journal.classifier()


def accounting(counts, r):
    check(r["tp"] + r["fn"] == counts["positive"] and r["fp"] + r["tn"] == counts["normal"])
    check(r["tp"] + r["fp"] == r["reviewed"] and r["cards"] <= r["reviewed"])
    check(r["marked_at_open"] <= min(r["cards"], r["tp"]))
    check(r["mixed_hits"] <= min(counts["mixed"], r["tp"]))
    check(r["first_window_hits"] <= r["within_two_more_windows"] <= r["found_sources"] <= r["marked_sources"])
    check(r["marked_sources"] == r["found_sources"] + r["missed_sources"])
    check(r["first_window_hits"] <= r["episodes_at_start"] <= r["episodes"])
    check(len(bytes.fromhex(r["decisions"])) == 32)
    check(sum(d[0] for d in r["days"].values()) == r["tp"])
    check(sum(d[1] for d in r["days"].values()) == r["fp"])


def all_checks():
    frozen = load(ROOT / "frozen.json")
    check_dev(frozen)
    reports = {}
    for name in NAMES:
        report = reports[name] = load(ROOT / (name + "-review.json"))
        check(report["frozen"] == digest(frozen))
        counts = report["counts"]
        meta = report["input"]
        check(counts["positive"] + counts["normal"] == meta["source_windows"] == counts["source_windows"])
        check(counts["mixed"] <= counts["positive"] == meta["positive"] and meta["observations_checked"] > 0)
        results = report["methods"]
        check(set(results) == set(ORDER))
        for row in results.values():
            accounting(counts, row)
        base = previous = results["combined"]
        for n, turn in enumerate(frozen["turns"], 1):
            now = results[f"turn{n}"]
            check(now["lost_tp"] == 0 and now["tp"] == base["tp"] + now["added_tp"])
            check(now["fp"] == base["fp"] + now["added_fp"])
            check(
                all(
                    now[k] >= previous[k]
                    for k in ("tp", "fp", "found_sources", "episodes_at_start", "within_two_more_windows")
                )
            )
            if not turn["winner"]:
                check(now == previous)
            previous = now
        extra = load(ROOT / (name + "-feedback.json"))
        check(extra["simulation_only"])
        for m in extra["methods"].values():
            accounting(counts, m)
        check(all(extra["methods"]["original"][k] == v for k, v in base.items()))
    summary = assess(reports)
    check(load(ROOT / "assessment.json") == summary)
    print("Transfer and delayed-review accounting verified", summary["checks"])


if __name__ == "__main__":
    all_checks()
