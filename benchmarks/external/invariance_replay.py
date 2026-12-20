"""Verify the development transcript first. Confirmation can only remove proposals."""
from __future__ import annotations

import argparse
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.immune.episode_order import OrderPolicy
from dynamic_immunity.immune.invariance import Condition, InvariantPolicy, Study, confirm, counts, separated
from dynamic_immunity.immune.invariance import Path as Track
from dynamic_immunity.immune.rehearsal import eligible
from corroboration_replay import RESULTS, changes, load
from invariance_sources import INPUTS, NAMES, PERIODS, card_panels, panels
from invariance_study import advance, baseline, flatten, run
import rehearsal_sources as previous

SEAL = "5520455acaf115158bdc3d49c0f61ddc09f24b07d3133c66952f335100c3a823"


def frozen():
    bundle = load(RESULTS / "invariance-study.json")
    require(bundle["seal"] == SEAL == digest({k: v for k, v in bundle.items() if k != "seal"}))
    require(bundle["inputs"] == digest(load(INPUTS)))
    require(len(bundle["answers"]) == bundle["trial"]["calls"] == bundle["usage"]["calls"] <= 7)
    require(bundle["usage"]["cost_usd"] <= 1.5)
    return bundle


def replay(domains):
    bundle = frozen()
    replies = bundle["answers"].copy()
    trial = run(domains, lambda tag, *_: replies.pop(tag))
    require(not replies and trial == bundle["trial"])
    return trial


def admissions(trial, index, check):
    rows = eligible(OrderPolicy(*baseline()), flatten(check))
    attempts = []
    for step in trial["steps"]:
        batch = {}
        for name, outcome in step["results"][index].items():
            rules = tuple(Condition(**dict(r, detail=tuple(r["detail"]))) for r in outcome["rules"])
            accepted, reasons = confirm(Track(rules=rules), rows)
            batch[name] = dict(checks=reasons, rules=accepted.export())
        attempts.append(batch)
    return dict(grades=counts(rows), stages=attempts)


def regression(trial, fit, feedback):
    lab = Study(OrderPolicy(*baseline()), flatten(fit), flatten(feedback))
    states, history = {}, []
    for step in trial["steps"]:
        states, report = advance(lab, states, step["methods"][0])
        history.append({k: dict(rules=v["rules"], grades=v["matched"]) for k, v in report.items()})
    return dict(grades=counts(lab.feedback), stages=history)


def score(selection, groups):
    parent = OrderPolicy(*baseline())
    rows = flatten(groups)
    remaining = eligible(parent, rows)
    targets = separated(remaining)
    target_ids = {(r.source, r.line) for r in remaining if r.values in targets}
    normal = {r.values[:32] for r in remaining if not r.verdict}
    primary = [{(g.key, i) for g in groups for i, y in g.warnings.items() if y == v} for v in (1, 0, 2)]
    first = {(g.key, a): t for g in groups for a, t in g.first.items()}
    require(len({g.key for g in groups}) == len(groups))
    require(len({(r.source, r.line) for r in rows}) == len(rows))
    require(not set().union(*primary) & {(r.source, r.line) for r in rows})
    inherited = [r for r in rows if parent.match(r.values)]
    results, states, signatures = {}, {}, {}

    def measure(rules, locked=False):
        key = digest(rules)[:16] if rules else "base"
        if key in states:
            require(signatures[key] == rules)
            return key
        signatures[key] = rules
        model = InvariantPolicy(*baseline(), rules, locked=locked) if rules else parent
        grades = [v.copy() for v in primary]
        times, selected = first.copy(), []
        additions = [r for r in remaining if model.match(r.values)]
        for row in inherited + additions:
            grades[(1, 0, 2).index(row.verdict)].add((row.source, row.line))
            selected.append((row.source, row.line, row.observed))
            if row.verdict == 1:
                who = row.source, row.actor
                times[who] = min(times.get(who, row.observed), row.observed)
        states[key] = (*grades, times)
        delta = changes(states[key], states["base"])
        require(all(a <= b for a, b in zip(states["base"][:3], grades)))
        require(not any(delta[k] for k in ("lost", "lost_actors", "later")))
        require(delta["gain"] == sum(r.verdict == 1 for r in additions))
        results[key] = dict(total=list(map(len, grades)), subjects=len(times), change=delta,
                            separated=len(grades[0] & target_ids), alerts=digest(sorted(selected)),
                            first=digest(sorted(times.items())))
        return key

    previous_key = measure([])
    steps = []
    for choices in selection["stages"]:
        keys = {k: measure(outcome["rules"], k == "locked") for k, outcome in choices.items()}
        current = keys["revised"]
        require(states[previous_key][0] <= states[current][0])
        contrasts = {}
        for k, key in dict(keys, previous=previous_key).items():
            added = states[current][0] - states[key][0]
            lost = states[key][0] - states[current][0]
            contrasts[k] = dict(changes(states[current], states[key]), recovered=len(added & target_ids),
                                missed=len(lost & target_ids))
        steps.append(dict(paths=keys, contrasts=contrasts))
        previous_key = current
    return dict(events=sum(g.events for g in groups), reviews=sum(len(g.picks) for g in groups),
                primary=list(map(len, primary)), opportunities=len(rows), remaining=counts(remaining),
                mixed=sum(r.verdict == 1 and r.values[:32] in normal for r in remaining),
                separated=len(target_ids), results=results, steps=steps,
                dispatch=digest(sorted((g.key, i, t) for g in groups for i, t in g.picks.items())),
                evidence=digest(sorted((r.source, r.line, r.observed, r.verdict, r.values) for r in rows)))


def evaluate(selection, groups):
    require(len(groups) == 16)
    return dict(later=score(selection, groups[:12]), reserved=score(selection, groups[12:]))


def report(selections, tests):
    results = {name: evaluate(choices, tests[name]) for name, choices in selections.items()}
    prior = load(RESULTS / "rehearsal-transfer.json")["transfer"]["kyoto"]
    for k, v in results["regression"].items():
        require(all(v[f] == prior[k][f] for f in ("events", "reviews", "dispatch", "evidence", "separated")))
        require(v["results"]["base"] == prior[k]["results"]["base"])
    return dict(seal=SEAL, selection=selections, transfer=results)


def attribution(trial, index, stages, tests):
    """Post-hoc alternative coverage at each actual parent. No reselection."""
    from dynamic_immunity.immune.invariance import retained, safe
    from dynamic_immunity.immune.episode_order import FIELDS

    parent = OrderPolicy(*baseline())
    lab = Study(parent, *[flatten(g) for g in stages[:2]])
    gate = eligible(parent, flatten(stages[2])) if len(stages) == 3 else None
    cases = eligible(parent, flatten(tests))
    targets = set()
    for sample in (tests[:12], tests[12:]):
        rows = eligible(parent, flatten(sample))
        sep = separated(rows)
        targets.update((r.source, r.line) for r in rows if r.values in sep)

    def ids(rows):
        return {(r.source, r.line) for r in rows if r.verdict == 1}

    reached, passed, clean = set(), set(), set()
    previous = Track()
    history = []
    for step in trial["steps"]:
        method = step["methods"][index]["revised"]
        options = list(lab.options(previous, method))
        current, record = lab.advance(previous, method)
        winners = maximum = count = 0
        for rule, _ in options:
            future = [r for r in cases if rule.matches(r.values)]
            covered = ids(future) & targets
            reached.update(covered)
            if not safe(counts(r for r in lab.feedback if not previous.covers(r) and rule.matches(r.values))):
                continue
            if gate is not None:
                accepted, _ = confirm(Track(rules=previous.rules + (rule,)), gate)
                if rule not in accepted.rules:
                    continue
            passed.update(covered)
            count += 1
            if safe(counts(future)):
                clean.update(covered)
                winners += 1
                maximum = max(maximum, len(covered))
        history.append(dict(options=len(options), accepted=count, safe_hits=winners,
                            best_single=maximum, chosen=record["accepted"]))
        previous = current

    path = previous if gate is None else confirm(previous, gate)[0]
    audit = []
    for i, rule in enumerate(path.rules):
        before = Track(rules=path.rules[:i])
        after = Track(rules=path.rules[i + 1:])
        matches = [r for r in cases if not before.covers(r) and rule.matches(r.values)]
        hits = ids(matches)
        shared = ids([r for r in matches if after.covers(r)])
        errors = [r for r in matches if r.verdict != 1]
        entry = dict(additional=len(hits), separated=len(hits & targets), errors=len(errors), shared=len(shared))
        if errors:
            bad = {r.values for r in errors}
            entry["identical"] = len(ids([r for r in matches if r.values in bad]))
            if len(errors) == 1 and not errors[0].verdict and not after.covers(errors[0]):
                # A later rule can still warn after this one narrows.
                n = errors[0].values
                candidates = []
                for j in range(64):
                    if j in retained(rule.drop) or j in rule.detail:
                        continue
                    retained_hits = shared | ids([r for r in matches if r.values[j] != n[j]])
                    candidates.append((len(retained_hits & targets), len(retained_hits), -j))
                if candidates:
                    total, kept, neg = max(candidates)
                    entry["hindsight"] = dict(field=FIELDS[-neg], kept=kept, separated=total,
                                              lost=len(hits) - kept)
        audit.append(entry)
    return dict(targets=len(targets), reached=len(reached), admitted=len(passed), clean=len(clean),
                all_grades=[sum(g.labels[i] for g in tests) for i in (1, 0, 2)], choices=history, actual=audit)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    root = parser.parse_args().directory
    card = card_panels(root, PERIODS[:3])
    dev = dict(kyoto=[panels(root, "kyoto", k) for k in PERIODS[:3]], card=[card[k] for k in PERIODS[:3]])
    trial = replay([dev[k][:2] for k in NAMES])
    dev["regression"] = [previous.panels(root, "kyoto", k) for k in ("fit", "check")]
    selections = dict(kyoto=admissions(trial, 0, dev["kyoto"][2]),
                      card=admissions(trial, 1, card["check"]),
                      regression=regression(trial, *dev["regression"]))
    expected = load(RESULTS / "invariance-transfer.json")
    require(selections == expected["selection"])
    tests = {d: panels(root, d, "test") for d in NAMES}
    tests["regression"] = previous.panels(root, "kyoto", "test")
    output = report(selections, tests)
    output["attribution"] = {k: attribution(trial, int(k == "card"), dev[k], rows) for k, rows in tests.items()}
    require(output == expected)
    print("Reproduced decisions, validation, temporal transfer and the 65-case regression.")


if __name__ == "__main__":
    main()
