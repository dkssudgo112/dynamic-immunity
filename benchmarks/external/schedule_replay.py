"""Offline reproduction. Re-run development before opening the two external assessments."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
import json
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.immune.schedule import available
from schedule_sources import develop, external, regression
from schedule_study import DELAY, Study, run

BASE = Path(__file__).resolve().parents[1]
RESULTS = BASE / "results"
SEAL = "80075f505c841902c276daea155792637b14a871a9584629f8c4a14dd980ddfa"


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def verify(data):
    require(data["seal"] == SEAL == digest({k: v for k, v in data.items() if k != "seal"}))
    require(data["inputs"] == digest(read(BASE / "external" / "schedule_inputs.json")))
    require(len(data["answers"]) == data["usage"]["calls"] == 7 and data["usage"]["cost_usd"] <= 1.5)


def replay(data, study):
    verify(data)
    answers = data["answers"]
    result = run(study, lambda tag, before, prompt: answers[tag])
    require(result == data["trial"])
    return result


def paths(trial):
    mapping = {"multiscale": "multi", "first": trial["steps"][0]["chosen"]["fixed"]}
    for step in trial["steps"]:
        for name, code in step["chosen"].items():
            mapping[name + str(step["stage"])] = code
    return mapping


def capacity(options):
    """Offline upper bound. Match at most one subject to each eligible review slot."""
    assigned = {}
    for actor in options:
        queue, parent, visited = deque([actor]), {actor: None}, set()
        while queue:
            current = queue.popleft()
            for slot in options[current]:
                if slot in visited:
                    continue
                visited.add(slot)
                if slot not in assigned:
                    while True:
                        assigned[slot] = current
                        if parent[current] is None:
                            break
                        current, slot = parent[current]
                    queue.clear()
                    break
                other = assigned[slot]
                if other not in parent:
                    parent[other] = current, slot
                    queue.append(other)
    return len(assigned)


def reachable(study):
    """Count opportunities with and without competition. Never feed labels to selection."""
    candidates, first = set(), set()
    choices = rows = maximum = 0
    for r in study.records:
        options_by_actor = defaultdict(set)
        for item, reserve in available(r.items, study.burst_budget):
            options = [item.sample] if reserve else item.options.values()
            rows += item.size
            choices += len(options)
            for line in options:
                actor, y = r.truth[line]
                if y == 1:
                    candidates.add((r.key, actor))
                    options_by_actor[actor].add(item.end)
                    if item.end - r.onset[actor] <= 300:
                        first.add((r.key, actor))
        maximum += capacity(options_by_actor)
    return dict(eligible_rows=rows, choices=choices, possible_subjects=len(candidates), possible_first=len(first),
                matching_upper_bound=maximum)


def repeats(study, result):
    """Retrospective attribution only. The deployed queue receives no labels here."""
    repeated = after_delay = 0
    for record in study.records:
        for slot, _ in available(record.items, study.burst_budget):
            line = result.choices[record.key, slot.end]
            actor, label = record.truth[line]
            if label == 1:
                first = result.first[record.key, actor]
                repeated += int(first < slot.end)
                after_delay += int(first + DELAY < slot.end)
    return dict(repeated=repeated, after_delay=after_delay)


def compare(trial, records, restricted=False):
    study = Study(records, restricted)
    aliases = paths(trial)
    rules = {key: trial["rules"][key] for key in sorted(set(aliases.values()))}
    rules.update(sample="sample", burst="burst", native="native")
    scores = {k: study.evaluate(rule) for k, rule in rules.items()}
    reports = {}
    for key, result in scores.items():
        reports[key] = dict(counts=dict(result.counts), vs_multi=result.changes(study.anchor),
                            vs_native=result.changes(scores["native"]),
                            vs_nonai=result.changes(scores[aliases["nonai4"]]),
                            decisions=digest(sorted((key, end, v) for (key, end), v in result.choices.items())))
        if key != "native":
            require(result.counts["reviews"] == study.anchor.counts["reviews"])
    changes = {}
    for step in trial["steps"]:
        selected = step["chosen"]
        proposal = scores[selected["revised"]]
        changes[str(step["stage"])] = {
            "prior": proposal.changes(scores[step["parents"]["revised"]]),
            "fixed": proposal.changes(scores[selected["fixed"]]),
            "same_parent": proposal.changes(scores[selected["same_parent"]]),
        }
    return dict(bounds=reachable(study), results=reports, changes=changes,
                diagnostic=repeats(study, scores[aliases["revised4"]]))


def assess(trial, records):
    outcomes = Counter()
    for r in records:
        outcomes.update(r.counts)
    return dict(records=len(records), events=sum(r.total for r in records),
                labels=[outcomes[i] for i in range(3)], all_slots=compare(trial, records),
                old_budget=compare(trial, records, True))


def evaluate(trial, directory, earlier, scratch):
    results = {k: assess(trial, records) for k, records in external(directory, scratch)}
    results["regression"] = assess(trial, list(regression(earlier, scratch)))
    return dict(seal=SEAL, paths=paths(trial), assessments=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("development", "external", "regression", "scratch"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    data = read(RESULTS / "schedule-study.json")
    trial = replay(data, develop(args.development, args.scratch))
    actual = evaluate(trial, args.external, args.regression, args.scratch)
    require(actual == read(RESULTS / "schedule-transfer.json"))
    print("Verified four generations, both budgets and three assessments.")


if __name__ == "__main__":
    main()
