"""Replay the authorship and selection first, then open two sealed UWF transfers."""
from __future__ import annotations

import argparse
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.control.selection import coverage
from dynamic_immunity.immune.correction import Policy
from dynamic_immunity.immune.selection import Selection
from corroboration_replay import changes
from correction_sources import cards, develop, transfer as prior
from correction_replay import RESULTS, load, score
from selection_sources import INPUTS, transfer
from selection_study import proposals, run

SEAL = "9783ff93421fe8e02b26ea9aefe323d5cac127937e81bd815a2ca88fdf62ecde"


def frozen():
    bundle = load(RESULTS / "selection-study.json")
    require(bundle["seal"] == SEAL == digest({k: v for k, v in bundle.items() if k != "seal"}))
    require(bundle["inputs"] == digest(load(INPUTS)))
    require(bundle["usage"]["calls"] == len(bundle["answers"]) == bundle["trial"]["calls"] <= 7)
    require(bundle["usage"]["cost_usd"] <= 1.5)
    require((bundle["trial"]["root"], bundle["trial"]["bank"]) == proposals())
    return bundle


def outcome(trial, rows):
    report = score(trial, rows)

    def selected(key):
        model = Policy(trial["root"], trial["policies"][key])
        times = {(r.key, user): t for r in rows for user, t in r.first.items()}
        grades = [set(), set(), set()]
        for record in rows:
            for case in record.cases:
                if model.match(case.values):
                    grades[(1, 0, 2).index(case.verdict)].add((case.source, case.line))
                    if case.verdict == 1:
                        actor = case.source, case.actor
                        times[actor] = min(times.get(actor, case.observed), case.observed)
        return (*grades, times)

    for step, contrast in zip(trial["steps"], report["contrasts"], strict=True):
        keys = step["chosen"]
        current = selected(keys["revised"])
        for k in ("blind", "blind_fixed", "robust"):
            prior = selected(keys[k])
            contrast[k] = dict(changes(current, prior), removed_normal=len(prior[1] - current[1]))
    return report


def diagnose(trial, development, panels):
    """Post hoc only. No choices or recommendations leave this function."""
    lab = Selection(development, trial["root"], trial["bank"])
    base = Policy(trial["root"], [])
    active = {i: Policy(trial["root"], [c.edit()]) for i, c in lab.choices.items() if len(c.sources) >= 2}
    # Every admitted correction reverses its original decision. Overlap can only
    # repeat a change, never undo one. Any harmful member rules out the whole union.
    require(all(bool(lab.choices[i].cell[0]) != bool(lab.choices[i].cell[-1]) for i in active))
    counts, matches = {}, {}
    for key, cases in panels.items():
        values = [r.values for r in cases]
        counts[key] = coverage(lab, values)
        baseline = {i for i, v in enumerate(values) if base.match(v)}

        def difference(model):
            changed = {i for i, v in enumerate(values) if model.match(v)}
            return [sum(cases[i].verdict == y for i in subset)
                    for subset in (changed - baseline, baseline - changed) for y in (1, 0, 2)]

        matches[key] = {i: difference(model) for i, model in active.items()}
        counts[key]["harmful"] = sum(bool(fp + u + loss + unknown)
                                     for _, fp, u, loss, _, unknown in matches[key].values())
        counts[key]["final"] = {arm: difference(Policy(trial["root"], trial["policies"][path]))
                                for arm, path in trial["steps"][-1]["chosen"].items()}
    # Verify the unique host match on every other panel, including the four earlier tests.
    unique, = [i for i, changes in matches["host"].items() if any(changes)]
    safe = {i for i in active if all(not any(changes[i][1:4] + changes[i][5:]) for changes in matches.values())}
    counts["host"]["replications"] = len(lab.choices[unique].sources)
    for key in counts:
        counts[key]["host_overlap"] = matches[key][unique]
        counts[key]["jointly_safe_active"] = sum(any(matches[key][i]) for i in safe)
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("history", "transactions", "ibm", "external", "previous", "scratch"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    bundle = frozen()
    saved = load(RESULTS / "selection-transfer.json")
    require(bundle["seal"] == saved["seal"])
    rows = develop(args.history, args.transactions, args.ibm, args.scratch)
    trial = run((x for t in rows for x in t.cases), lambda key, n, prompt: bundle["answers"][key])
    require(trial == bundle["trial"] and outcome(trial, rows) == saved["development"])
    panels = {}
    for name in ("host", "network"):
        trace, stats = transfer(args.external, name)
        require(stats == saved["inputs"][name] and outcome(trial, trace) == saved["transfer"][name])
        panels[name] = [x for t in trace for x in t.cases]
    old = load(RESULTS / "correction-transfer.json")
    later = list(cards(args.ibm))
    for name in ("ieee", "bgl", "later", "unseen"):
        records = (later[:6] if name == "later" else later[6:] if name == "unseen" else prior(args.previous, name))
        panels[name] = [x for t in records for x in t.cases]
        ref = old["future" if name in old["future"] else "transfer"][name]
        require(score(trial, records)["evidence"] == ref["evidence"])
    require(diagnose(trial, (x for t in rows for x in t.cases), panels) == saved["posthoc"])
    print("Verified common choices, exclusion evidence, decisions, first warnings and false alarms.")


if __name__ == "__main__":
    main()
