"""Counterfactual review allocation on dated, locally adjudicated observations.

The proposal sees bounded counts only. Selected outcomes arrive after the
minute closes and never earlier than the recorded review. No workflow here
can label a case, reorder an operator queue, or authorize a lower score.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from functools import lru_cache
from heapq import heappop, heappush
from itertools import groupby

from ..control.observation import FIELDS, HORIZON, LIMIT, VOTE_FIELDS, followup, review_counts
from . import observer_model as model
from .program import Program, check

FIRST = "def rank(counts):\n    return [0]"
# Compare against the same category-level baseline as the external replay.
# Unanswered requests count only for the specific fact being considered.
REPEAT = """def rank(counts):
    ready = counts[6] + counts[5]
    if counts[7] or ready >= 2:
        return [0]
    return [1 + counts[1] + counts[3] + 512 * ready]"""
CHOICE_FIELDS = (
    "category_this_minute", "fact_this_minute", "category_previous_hour", "fact_previous_hour",
    "category_pending", "fact_pending", *VOTE_FIELDS,
)


def ranker(source):
    check(type(source) is str and 0 < len(source) <= 1600 and "#" not in source)
    code = Program(source, "rank")

    @lru_cache(maxsize=8192)
    def score(counts):
        return code.run(counts, fuel=1800).value[0]

    for value in (0, 255):
        score((value,) * len(CHOICE_FIELDS))
    return score


def _stage(votes, pending):
    normal, incident = votes[2:4]
    if incident:
        return "conflicting"
    if normal >= 2:
        return "confirmed"
    if normal + pending >= 2:
        return "enough_in_flight"
    if normal:
        return "one_completed"
    return "one_pending" if pending else "first"


def replay(events, source, *, delay=3600, stages=None, with_followup=False):
    """Yield (event, prior votes, selected) in input order; ties keep the earliest.

    Each event is (time, principal, category, fact, verdict, reviewed_at).
    A missing verdict never supplies a vote. Selection uses no verdict, review
    time, identifier or later minute. A row's evidence is fixed at arrival.
    """
    check(type(delay) is int and delay >= 0)
    score = ranker(source)
    visits, frequencies = deque(), Counter()
    pending, outstanding = [], Counter()
    completed, history = deque(), defaultdict(deque)
    last, sequence = -1, 0
    for minute, group in groupby(events, key=lambda row: row[0] // 60):
        batch = list(group)
        close = (minute + 1) * 60
        volume = Counter()
        for _, _, cat, fact, *_ in batch:
            volume[cat] += 1
            volume[cat, fact] += 1
        start_minute = minute * 60
        while visits and visits[0][0] < start_minute - 3600:
            _, counts = visits.popleft()
            frequencies.subtract(counts)
            for key in counts:
                if not frequencies[key]:
                    del frequencies[key]
        winner, highest, stage = 0, -1, None
        snapshots = []
        for i, (ts, actor, cat, fact, _, _) in enumerate(batch):
            check(type(ts) is int and ts >= last and ts >= 0)
            last = ts
            while pending and pending[0][0] < ts:
                received, seq, start, other, domain, signal, verdict = heappop(pending)
                for key in (domain, (domain, signal)):
                    outstanding[key] -= 1
                    if not outstanding[key]:
                        del outstanding[key]
                if verdict is not None and start >= ts - HORIZON:
                    history[domain].appendleft((other, signal, verdict, received, start))
                    completed.append((received, domain))
            while completed and completed[0][0] < ts - HORIZON:
                _, domain = completed.popleft()
                history[domain].pop()
                if not history[domain]:
                    del history[domain]
            prior = []
            for other, signal, verdict, received, start in history.get(cat, ()):
                if start >= ts - HORIZON and actor != other:
                    prior.append((other, signal, verdict, received, start))
                    if len(prior) == LIMIT:
                        break
            votes = review_counts(ts, fact, (row[:4] for row in prior))
            # Keep the proof out of all author-controlled rankings. In
            # particular it cannot be used to select its own witnesses.
            snapshots.append(votes + (followup(fact, prior),) if with_followup else votes)
            key = (cat, fact)
            features = (volume[cat], volume[key], frequencies[cat], frequencies[key],
                        outstanding[cat], outstanding[key], *votes)
            priority = score(tuple(min(255, n) for n in features))
            if priority > highest:
                winner, highest = i, priority
                if stages is not None:
                    stage = _stage(votes, outstanding[key])
        if stages is not None:
            stages[stage] += 1
        start, actor, cat, fact, verdict, reviewed = batch[winner]
        check(verdict in (0, 1, None))
        # Missing outcomes consume the same slot. Never tell a later
        # selection that a pending judgement will never be returned.
        available = start + HORIZON
        if verdict is not None and reviewed is not None:
            check(reviewed >= start)
            available = min(available, max(close + delay, reviewed))
        heappush(pending, (available, sequence, start, actor, cat, fact, verdict))
        outstanding[cat] += 1
        outstanding[cat, fact] += 1
        sequence += 1
        visits.append((start_minute, volume))
        frequencies.update(volume)
        for i, row in enumerate(batch):
            yield row, snapshots[i], i == winner


def _simulate(parts, timing, source, *, with_followup=False):
    """Replay archived adjudications with independent queues for each method."""
    check(len(parts) in (2, 3) and len(timing) == len(parts))
    dated = []
    for part, clock in zip(parts, timing, strict=True):
        for row, (ts, reviewed) in zip(part, clock, strict=True):
            actor, cat, fact, label, _, _ = row
            check(reviewed >= ts)
            dated.append((ts, actor, cat, fact, label, reviewed))
    stages = Counter()
    stream = replay(dated, source, stages=stages, with_followup=with_followup)
    output, selected = [], set()
    for part in parts:
        rows = []
        for row in part:
            event, votes, picked = next(stream)
            check(event[1] == row[0])
            # Never inherit counts derived from historical reviews the
            # policy would not have requested.
            ages = row[-1][model.WITH_FOLLOWUP:] if with_followup and len(row[-1]) == model.WITH_TRACE else ()
            rows.append((*row[:5], (*row[-1][:len(FIELDS)], *votes, *ages)))
            if picked:
                selected.add(event[1])
        output.append(rows)
    return output[0], output[-1], selected, dict(stages)


def compare(parts, timing, template, cut, review_code, rank_code, *, require_followup=False):
    """Hold both trees and the cut fixed. Archive selection is diagnostic only."""
    check(template.get("anchor", {}).get("code") == model.ZERO)
    selected, decisions, reports = {}, {}, {}
    positives = {row[0] for row in parts[-1] if row[3]}
    for name, code in (("first", FIRST), ("repeat", REPEAT), ("proposed", rank_code)):
        fit, target, picks, stages = _simulate(parts, timing, code, with_followup=require_followup)
        rule = model.normal_support(fit, {"code": review_code, "reviews": True, "followup": require_followup})
        trained = {**template, "support": rule}
        after = list(model.classify(target, trained))
        change = model.support_gate(target, trained, after, cut)
        selected[name] = picks & positives
        decisions[name] = after
        reports[name] = {
            "slots": sum(stages.values()),
            "selected_by_stage": stages,
            "incidents_selected": len(selected[name]),
            "corroborated": sum(model._corroborated(r[-1], followup=require_followup) for r in target),
            **{k: change[k] for k in ("restored", "lost", "covered", "passed")},
        }
    check(len({r["slots"] for r in reports.values()}) == 1)
    improved = reports["proposed"]["passed"]
    for name in ("first", "repeat"):
        delta = model.gate(decisions[name], decisions["proposed"], cut, cut)
        displaced = selected[name] - selected["proposed"]
        # Restoring a normal alert is not credit for dropping a previously
        # investigated incident, even when the total sample size is unchanged.
        improved = improved and delta["passed"] and not displaced
        reports[name]["proposal_delta"] = {
            **{k: delta[k] for k in ("gained", "lost", "new_false", "restored")},
            "displaced": len(displaced),
            "additional": len(selected["proposed"] - selected[name]),
        }
    reports["proposed"]["improved_over_controls"] = improved
    return reports


def feedback(value):
    """Preserve evidence of harm without exporting small cohort sizes."""
    if isinstance(value, dict):
        return {k: feedback(v) for k, v in value.items()}
    if type(value) is int and 0 < value < model.MIN_SUPPORT:
        return "below reporting minimum"
    return value
