"""Private, offline review of closed activities. No model calls, activation or dispatch."""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path

from . import flow_review as flow
from .flow_evidence import read_feedback
from .model import HEX, canonical, digest, exact, parse, require
from ..immune.schedule import FIELDS, MULTISCALE, available, scorer, slots, weights


def activities(path, now):
    with Path(path).open("rb") as file:
        while raw := file.readline(1025):
            row = parse(raw, 1024)
            keys = ("closed", "actor", "peer", "action")
            exact(row, keys)
            t, *values = (row[k] for k in keys)
            require(type(t) is int and 0 <= t // flow.SPAN < int(now // flow.SPAN))
            require(all(type(x) is str and HEX.fullmatch(x) for x in values))
            yield (t, *values)


def _verdict(table, key, end):
    if key not in table:
        return "unreviewed"
    reviewed, verdict = table.pop(key)
    require(reviewed >= end)
    return verdict


def _comparison(totals, previous, current):
    shared = previous.keys() & current.keys()
    totals.update(gained=len(current.keys() - previous.keys()), lost=len(previous.keys() - current.keys()),
                  earlier=sum(current[k] < previous[k] for k in shared),
                  later=sum(current[k] > previous[k] for k in shared))
    if totals["lost_lines"]:
        return "confirmed_regression"
    if totals["unreviewed_pairs"]:
        return "incomplete_feedback"
    if totals["lost"] or totals["later"]:
        return "confirmed_regression"
    if totals["extra"]:
        return "increased_budget"
    if not totals["gained"] and not totals["earlier"]:
        return "no_confirmed_improvement"
    return "independent_validation_required"


def review(path, now, *, flows=False, policy=None, burst_budget=False, feedback=None, references=False,
           after=0, compare=None, baseline_feedback=None):
    require(type(after) is int and after >= 0 and (not after or references))
    require(compare in (None, "original", "multiscale", "sample"))
    require(compare is not None or baseline_feedback is None)
    rule = MULTISCALE
    if policy is not None:
        with Path(policy).open("rb") as file:
            obj = parse(file.read(4097), 4096)
        exact(obj, ("fields", "weights"))
        require(obj["fields"] == list(FIELDS))
        rule = weights(obj["weights"])
    version = digest(["review-schedule-v1", flows, burst_budget, FIELDS, rule])
    rank = scorer(rule)
    evidence = read_feedback(feedback, now)
    counts = dict(events=0, windows=0, burst_windows=0, selected=0, reserved=0,
                  incident=0, normal=0, unreviewed=0)
    baseline = read_feedback(baseline_feedback, now)
    prior_rank = scorer(MULTISCALE) if compare == "multiscale" else "sample"
    baseline_version = digest(["review-baseline-v1", flows, burst_budget, compare])
    previous, current = {}, {}
    totals = dict(kept=0, replaced=0, extra=0, lost_lines=0, new_lines=0, unreviewed_pairs=0)
    cards = []
    more = False
    # Keep only the current window plus at most the first line of the next one.
    pending = {}
    chain = sha256()

    def inputs():
        stream = flow.read_rows(path, now) if flows else activities(path, now)
        for i, row in enumerate(stream, 1):
            chain.update(canonical(row) + b"\n")
            pending[i] = row, chain.hexdigest()
            yield row[:4]

    def measured():
        for slot in slots(inputs()):
            counts["events"] += slot.size
            counts["windows"] += 1
            counts["burst_windows"] += int(slot.burst is not None)
            yield slot
            for line in range(slot.start_line, slot.start_line + slot.size):
                del pending[line]

    for slot, reserved in available(measured(), burst_budget):
        line = slot.choose(rank, reserved)
        end_line = slot.start_line + slot.size - 1
        prefix = pending[end_line][1]
        key = digest([version, line, slot.end, prefix])
        counts["selected"] += 1
        counts["reserved"] += int(reserved)
        verdict = _verdict(evidence, key, slot.end)
        counts[verdict] += 1
        ref = {}
        if compare:
            old = slot.burst if compare == "original" else slot.choose(prior_rank, reserved)
            before = "absent"
            if old is not None:
                if compare == "original" and flows:
                    # Accept exactly the historic flow-review --event-review ticket.
                    ticket = digest(["flow-event-v1", old, pending[old][0]])
                else:
                    ticket = digest([baseline_version, old, slot.end, prefix])
                before = _verdict(baseline, ticket, slot.end)
                ref = dict(baseline_line=old, baseline_ticket=ticket, baseline_verdict=before)
                if before == "incident":
                    previous.setdefault(pending[old][0][1], slot.end)
            if verdict == "incident":
                current.setdefault(pending[line][0][1], slot.end)
            totals["unreviewed_pairs"] += int("unreviewed" in (verdict, before))
            if old == line:
                require("unreviewed" in (verdict, before) or verdict == before)
                totals["kept"] += 1
            else:
                totals["extra" if old is None else "replaced"] += 1
                totals["lost_lines"] += int(before == "incident")
                totals["new_lines"] += int(verdict == "incident")
        if references and line > after:
            if len(cards) == flow.MAX_REFERENCES:
                more = True
            else:
                cards.append(dict(line=line, ticket=key, reserved=reserved, verdict=verdict, **ref))
    require(counts["events"] and not evidence and not baseline)
    result = dict(mode="offline_review_only", policy=version, counts=counts)
    if compare:
        state = _comparison(totals, previous, current)
        result["comparison"] = dict(baseline=compare, state=state, counts=totals)
    if references:
        result.update(references=cards, more=more)
    return result
