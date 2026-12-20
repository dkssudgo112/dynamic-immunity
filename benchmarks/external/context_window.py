"""Rebuild paired timing/context choices and rescore the original CSV without API calls."""
from __future__ import annotations

import argparse
import json
from functools import lru_cache
from pathlib import Path

from dynamic_immunity.immune import observation_trace as trace, observer
from dynamic_immunity.innate.web_profile import require
from mixed_trace import read, replay, training_rows

RESULT = Path(__file__).resolve().parents[1] / "results" / "context-window.json"
CUT = 5687


def verify_choices(rows, fixture, *, omit=False):
    fit, dev, base, controls, reviewed, normals, incidents = rows
    if omit:
        category, = {r[1] for r in normals + incidents}
        fit = [r for r in fit if r[1] != category]
        base = [flag for r, flag in zip(dev, base, strict=True) if r[1] != category]
        dev = [r for r in dev if r[1] != category]
        require([len(fit), len(dev)] == [7212, 157309])

    @lru_cache(maxsize=96)
    def select(flags, pairs, rank, abstain, legacy, bands):
        codes, contexts = map(list, zip(*pairs, strict=True))
        proposal = dict(name="tie", topic="sequence", hypothesis="Separate timing ties", concepts=["device"],
                        trace=True, calibrate=True, cross_category=True, window_rank=rank, code=codes[0])
        if not legacy:
            proposal["contexts"] = contexts
        if abstain:
            proposal["abstain"] = True
        if bands:
            proposal["bands"] = True
        if len(codes) > 1:
            proposal["alternatives"] = codes[1:]
        observer.validate(proposal)
        before = [(CUT if b else 0,) for b in flags]
        _, rule = trace.select_measurement(fit, dev, before, codes, CUT, rank, {},
                                           contexts=() if legacy else contexts, abstain=abstain, bands=bands)
        if not rule["cells"]:
            return rule, flags
        require(trace.outside_support(fit, rule)["passed"])
        op = trace.detector(rule)
        require(not any(op(r[-1]) for r in fit if not r[3]))
        updated = bytes(b or op(r[-1]) for b, r in zip(flags, dev, strict=True))
        require(not any(b != v and not r[3] for b, v, r in zip(flags, updated, dev, strict=True)))
        return rule, updated

    for tag, study in fixture["studies"].items():
        for name, steps in study["steps"].items():
            expected = study["development"][name]
            if omit and "excluded" not in expected:
                continue
            keys = fixture["paths"][name]
            legacy = name.endswith("_time_only")
            abstain = tag in ("82b", "83") and not (legacy or name.endswith("_allow_zero"))
            bands = tag == "83" and not name.startswith("upper_")
            flags = bytes(base)
            caught, errors = set(), set()
            count = 0
            for step in steps:
                pairs = tuple(tuple(study["programs"][key]) for key in step["pool"])
                rule, flags = select(flags, pairs, step["rank"], abstain, legacy, bands)
                if not rule["cells"]:
                    continue
                hit = trace.detector(rule)
                if not omit:
                    key = keys[count]
                    require(rule == dict(fixture["rules"][key], cut=CUT, cells=[1]))
                    require([sum(hit(x) for x in part) for part in (controls, reviewed)] == fixture["normal_hits"][key])
                count += 1
                caught.update(r[0] for r in incidents if hit(r[-1]))
                errors.update(r[0] for r in normals if hit(r[-1]))
            missing = {r[-1][:31] for r in incidents if r[0] not in caught}
            covered = sum(r[-1][:31] not in missing for r in normals)
            actual = [len(caught), len(errors), covered]
            require(actual == expected["excluded" if omit else "coverage"])
            if not omit:
                require(count == len(keys) and sum(flags) - sum(base) == expected["gain"])
            print("omitted" if omit else "original", name, actual, sum(flags) - sum(base), flush=True)
    select.cache_clear()


def verify_training(records, stream, fixture):
    rows = training_rows(records, stream)
    verify_choices(rows, fixture)
    verify_choices(rows, fixture, omit=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="directory containing sr-bh.csv")
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=3)
    args = parser.parse_args()
    replay(read(args.root, args.workers), json.loads(RESULT.read_text(encoding="utf-8")), verify_training)
