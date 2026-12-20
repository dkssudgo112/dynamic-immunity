"""Reproduce delayed review policies from sealed aggregate model replies, with no API access."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from event_transfer import ordered
from hourly_sources import INPUTS, check, develop, payments
from hourly_study import Recording, evaluate, run
from incremental_sources import INPUTS as PRIOR, profiles

RESULTS = Path(__file__).resolve().parents[1] / "results"
SEAL = "fcd869a0ee3756563136022f2b6274acaea75917677f94070d536f67b9b1fed9"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def frozen():
    data = load(RESULTS / "hourly-study.json")
    require(SEAL == data["seal"] == digest({k: v for k, v in data.items() if k != "seal"}))
    require(data["inputs"] == digest(load(INPUTS)))
    require(data["usage"]["calls"] == len(data["answers"]) == 7 and data["usage"]["cost_usd"] <= 1.5)
    return data


def score(trial, records):
    mapping = {k + str(d["generation"]): name for d in trial["steps"] for k, name in d["chosen"].items()}
    policies = {**trial["policies"], "anchor": "anchor", "sample": "sample", "rotation": "rotation"}
    results = {k: evaluate(records, v) for k, v in policies.items()}
    base = results["multi"]
    rows = {}
    for k, item in results.items():
        require(results["anchor"].hits <= item.hits and results["anchor"].warning_hits <= item.warning_hits)
        if k != "anchor":
            require(item.counts["reviews"] == base.counts["reviews"])
        rows[k] = dict(item.report(base), vs_anchor=item.changes(results["anchor"]),
                       vs_first=item.changes(results[mapping["fixed1"]]),
                       vs_nonai=item.changes(results[mapping["nonai4"]]),
                       vs_rotation=item.changes(results["rotation"]))
    comparisons = []
    for step in trial["steps"]:
        revised = results[step["chosen"]["revised"]]
        changes = {k: revised.changes(results[step["chosen"][k]])
                   for k in ("fixed", "same_parent", "fixed_split", "fixed_order")}
        changes["prior"] = revised.changes(results[step["parents"]["revised"]])
        comparisons.append(changes)
    return dict(events=sum(len(r.labels) - 1 for r in records), recordings=len(records),
                incidents=sum(r.labels.count(1) for r in records), mapping=mapping, results=rows, stages=comparisons)


def testing(directory):
    rows = sorted(payments(directory, False), key=lambda r: r[0])
    return [Recording("test", rows)]


def regression(directory, scratch):
    for name, items in profiles(directory, load(PRIOR)["tqh"]):
        yield Recording(name, ((x[0], x[1], x[2], x[3], x[-1]) for x in ordered(items, scratch)))


def missing_clock(path):
    """Reject a changed schema rather than silently treating a row index as time."""
    import csv
    from io import TextIOWrapper
    from zipfile import ZipFile

    check(path)
    with ZipFile(path) as archive:
        with TextIOWrapper(archive.open("ALLFLOWMETER_HIKARI2021.csv"), encoding="utf-8-sig") as f:
            fields = next(csv.reader(f))
    require(len(fields) == 88 and fields[:3] == ["", "Unnamed: 0", "uid"])
    require(not any(x.lower() in ("ts", "start", "end") or "time" in x.lower() or "date" in x.lower()
                    for x in fields))
    return "missing_event_timestamps"


def assess(trial, directory, previous, scratch):
    return dict(seal=SEAL, payments=score(trial, testing(directory)),
                regression=score(trial, list(regression(previous, scratch))),
                hikari=missing_clock(directory / "hikari.zip"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("history", "source", "previous", "scratch"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    bundle = frozen()
    records = develop(args.history, args.source, args.scratch)
    trial = run(records, lambda tag, before, prompt: bundle["answers"][tag])
    require(trial == bundle["trial"])
    del records
    result = assess(trial, args.source, args.previous, args.scratch)
    require(result == load(RESULTS / "hourly-transfer.json"))
    print("Verified the hourly policies, future warnings and review changes.")


if __name__ == "__main__":
    main()
