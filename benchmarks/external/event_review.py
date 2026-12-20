"""Offline model selection and individual alert verification. No credentials or remote access."""
from __future__ import annotations

import argparse
from collections import Counter
from functools import lru_cache
import hashlib
import json
from pathlib import Path

from dynamic_immunity.control.flow_review import ARMS
from dynamic_immunity.immune import event_review as learner
from dynamic_immunity.immune.program import Program
from dynamic_immunity.innate.web_profile import require
from event_transfer import load, ordered, past, replay, transfers
from review_direction import RESULT as PRIOR
from review_gate import build_filter

RESULT = PRIOR.with_name("event-review.json")
TRANSFER = PRIOR.with_name("event-transfer.json")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def verify_training(data, observed):
    require(digest(observed) == data["training"])
    study = learner.Study(observed)
    require(len(observed) == 1798 and len(study.base) == 1536)
    policies = data["policies"]
    current = {k: [] for k in ("fixed", "revised", "fixed_own", "revised_own")}
    first = data["first_protocol"]
    require(all(not item["accepted"] for item in first["steps"]) and policies["unstructured"] == [])
    for authors in (first["authors"], data["authors"]):
        require(len(authors) == 7 and sum(r["usage"]["calls"] for r in authors) == 7)
    require(len(data["steps"]) == 4 and policies["confirmed"] == [])
    order = learner.DEFAULT_RANK
    for i, step in enumerate(data["steps"], 1):
        authors = data["authors"][:1] if i == 1 else data["authors"][2 * i - 3:2 * i - 1]
        require(len({a["common"] for a in authors}) == 1 and not any("failure" in a for a in authors))
        require(step["accepted"] and step["generation"] == i and step["rank"] == order)
        require(step["old"] == {k: digest(v) for k, v in current.items()})
        names = [a["name"] + "_" + str(j) for a in authors for j in range(4 if i == 1 else 2)]
        require(set(names) == set(step["offers"]))
        for arm in ("same_parent", *current):
            decision = step["decisions"][arm]
            choices = names if not arm.endswith("_own") or i == 1 else [n for n in names if n[1] == arm[0]]
            require(choices == decision["pool"])
            rank = order if arm.startswith("revised") else learner.DEFAULT_RANK
            policy, pick, reports = study.select([step["offers"][n] for n in choices],
                                                  current["revised" if arm == "same_parent" else arm], rank)
            require(decision["reports"] == reports and policy == decision["policy"])
            require(decision["chosen"] == (choices[pick] if pick is not None else None))
            if arm == "same_parent":
                require(policy == policies["same" + str(i)])
            else:
                current[arm] = policy
        require(step["selected"] == {k: digest(v) for k, v in current.items()})
        require(all(current[k] == policies[k + str(i)] for k in ("fixed", "revised")))
        order = authors[-1]["next_rank"]
    require(all(policies[k] == v for k, v in current.items()) and policies["first_ai"] == policies["fixed1"])
    prior = []
    for i, ref in enumerate(data["controls"], 1):
        require(len(ref["codes"]) == 4)
        prior, pick, reports = study.select(ref["codes"], prior)
        require(prior == ref["model"] == policies["nonai" + str(i)])
        require(pick == ref["choice"] and reports == ref["results"])
    require(prior == policies["nonai"])
    print("verified completed reviews", len(study.cases), "and all four paired choices", flush=True)


@lru_cache(maxsize=64)
def signal(code):
    vm = Program(code, "observe")

    @lru_cache(maxsize=4096)
    def apply(vector):
        value, = vm.run(tuple(vector), fuel=1800).value
        return value

    return apply


def decision(policy, x):
    return int((x[3] and not x[2]) or any(signal(s["code"])(x) in s["cells"] for s in policy))


def verify_capture(name, records, expected, data, prior):
    policies = data["policies"]
    program = build_filter(prior["chosen"][prior["arms"]["revised"]])

    def historical(vector):
        votes, ages = vector[:6], vector[6:30]
        return (program(votes, ages) or (votes[3] > 0 and not votes[2])
                or (not any(votes[2:4]) and program(bytes(6), ages)))

    columns = {k: bytearray() for k in ("sources", "raw", "selected", "first", "completed", *ARMS)}
    names = ("time", "legacy_window", "legacy_event", "revised_window", "revised_masked", *policies)
    flags = {k: bytearray() for k in names}
    observed, ids, reviews = [], [], []
    times = []
    seen = set()
    witness = hashlib.sha256()
    end = size = 0
    for w, actor, y, picked, base, event, size, end in replay(records):
        ids.append(actor)
        times.append(w)
        columns["sources"].append(y)
        columns["selected"].append(picked)
        columns["raw"].append(event[4] if event else 3)
        columns["first"].append(y == 1 and actor not in seen)
        if y == 1:
            seen.add(actor)
        for key, value in zip(ARMS, base, strict=True):
            columns[key].append(value)
        values = {}
        if event:
            _, _, _, index, grade, x, prior_votes = event
            require(len(x) == learner.WIDTH)
            witness.update(w.to_bytes(8, "big") + index.to_bytes(8, "big") + x + prior_votes)
            if not base[-1]:
                broad = prior_votes + x[6:]
                if picked and grade in (0, 1):
                    reviews.append(((w + 1) * 300 + 3600, (name, actor, grade, tuple(x))))
                values = {key: decision(policy, x) for key, policy in policies.items()}
                values.update(time=1, legacy_event=historical(x), legacy_window=historical(broad),
                              revised_masked=decision(policies["revised"], bytes(6) + x[6:]),
                              revised_window=decision(policies["revised"], broad))
        for key in flags:
            flags[key].append(values.get(key, 0))
    observed.extend(r for ready, r in reviews if ready < end)
    require(size == expected["flows"] and witness.hexdigest() == expected["evidence"])
    columns["completed"].extend(p and g < 2 and (w + 1) * 300 + 3600 < end for w, p, g in
                                zip(times, columns["selected"], columns["raw"], strict=True))
    require({k: hashlib.sha256(v).hexdigest() for k, v in columns.items()} == expected["hashes"])

    def count(bits, field="raw"):
        counts = Counter(x for x, b in zip(columns[field], bits, strict=True) if b)
        return [counts[1], counts[0], counts[2]]

    def owners(bits, field):
        return len({i for i, b, y in zip(ids, bits, columns[field], strict=True) if b and y == 1})

    def minus(a, b):
        return count(x and not y for x, y in zip(flags[a], flags[b], strict=True))

    require(count([1] * len(ids), "sources") == expected["rows"])
    require(len(seen) == expected["marked_sources"])
    require(count(columns["selected"]) == expected["reviews"] and count(columns["completed"]) == expected["completed"])
    require(sum(p and y == 1 and g == 0 for p, y, g in zip(columns["selected"], columns["sources"],
                                                          columns["raw"], strict=True)) == expected["mixed"])
    for arm in ARMS:
        require(count(columns[arm], "sources") == expected[arm])
    incumbent = columns["combined"]
    require(owners(incumbent, "sources") == expected["base_sources"])
    require(sum(a and b for a, b in zip(incumbent, columns["first"], strict=True)) == expected["base_first"])
    require(set(expected["arms"]) == set(flags))
    for key, bits in flags.items():
        row = expected["arms"][key]
        final = bytes(a | b for a, b in zip(bits, incumbent, strict=True))
        require(hashlib.sha256(bits).hexdigest() == row["matched"] and hashlib.sha256(final).hexdigest() == row["digest"])
        require(count(bits) == row["events"] and count(bits, "sources") == row["windows"])
        require(sum(bits) == row["alerts"] and owners(final, "sources") == row["sources"])
        require(owners(bits, "raw") == row["event_sources"])
        require(count(b and p for b, p in zip(bits, columns["selected"], strict=True)) == row["reviewed"])
        require(sum(b and p for b, p in zip(final, columns["first"], strict=True)) == row["first"])
        require(count(b and p for b, p in zip(bits, columns["first"], strict=True))[0] == row["event_first"])
        require(minus("legacy_window", key) == row["lost_prior"] and minus("time", key) == row["lost_time"])
    for pair, expected_change in expected["contrasts"].items():
        a, b = pair.split("-")
        require([minus(a, b), minus(b, a)] == expected_change)
    print(name, size, "connections", len(ids), "source windows", len(observed), "prior targets", flush=True)
    return observed


def verify(previous, new, scratch):
    data, fresh, prior = load(RESULT), load(TRANSFER), load(PRIOR)
    require(data["legacy"] == prior["seal"] and fresh["seal"] == data["seal"])
    for collection, expected, train in ((past(previous), data["earlier"], True),
                                        (transfers(new), fresh["records"], False)):
        active, lessons = set(expected), {}
        for name, rows in collection:
            active.remove(name)
            training = verify_capture(name, ordered(rows, scratch), expected[name], data, prior)
            if train:
                lessons[name] = training
        require(not active)
        if train:
            verify_training(data, [r for k in sorted(lessons) for r in lessons[k]])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path, help="previous Zeek and IoT-23 summaries")
    parser.add_argument("new", type=Path, help="two new IoT-23 summaries and 3-scenarios.zip")
    parser.add_argument("--scratch", type=Path, required=True, help="private working folder for the sorted runs")
    args = parser.parse_args()
    verify(args.previous, args.new, args.scratch)
