"""Fit offline shadow corrections from reviews bound to the exact existing proposal."""
from __future__ import annotations

from pathlib import Path

from ..immune.correction import FIELDS, METRICS, ORDERS, SUPPORT, Policy, Study, limits, projection
from . import episode_order, invariance, refinement, rehearsal, selection
from .corroboration import History
from .model import exact, parse, require


class CorrectionHistory(History):
    def __init__(self):
        super().__init__(timed=True)
        self.stages = None

    def attach(self, audit):
        require(audit is not None and audit.timed and not audit.corrected and not audit.ordered and audit.policy.rules,
                "expected a version two proposal with existing rules")
        require(self.template in (None, audit.version))
        self.template = audit.version
        self.missing = audit.witness.missing
        self.stages = [dict(features=bits, cells=sorted(cells)) for bits, cells in audit.policy.rules]
        audit.sink = self.observe


class RepairHistory(rehearsal.ReplayHistory):
    def finish(self, fingerprint, first, last):
        # A prior v4 alarm is never a repair candidate. Retain all blocked
        # evidence, not just rows with positive verdicts.
        start = len(self.rows)
        super().finish(fingerprint, first, last)
        self.rows[start:] = refinement.eligible(self.policy, self.rows[start:])
        self.periods[-1] = first, last, len(self.rows)


def plan(path):
    with Path(path).open("rb") as stream:
        data = parse(stream.read(16385), 16384)
    if type(data) is dict and data.get("format") in refinement.FORMATS:
        return refinement.plan(data)
    if type(data) is dict and data.get("format") == invariance.FORMAT:
        return invariance.validate(data)
    if type(data) is dict and data.get("format") == rehearsal.FORMAT:
        return rehearsal.validate(data)
    if type(data) is dict and data.get("format") == selection.FORMAT:
        return selection.validate(data)
    if type(data) is dict and data.get("format") == episode_order.FORMAT:
        return episode_order.validate(data)
    exact(data, ("format", "rounds"))
    require(data["format"] == "di.correction-study.v1")
    rounds = data["rounds"]
    require(type(rounds) is list and 1 <= len(rounds) <= 4)
    for step in rounds:
        exact(step, ("features", "order", "support"))
        require(step["order"] in ORDERS and step["support"] in SUPPORT)
        require(type(step["features"]) is list and 1 <= len(step["features"]) <= 4)
        for features in step["features"]:
            projection(features)
    return rounds


def learn(inputs, parent, procedure, now, *, flows=False, check_coverage=None):
    from .hourly_review import Evidence, _run

    rounds = plan(procedure)
    invariant = type(rounds) is dict and rounds["format"] == invariance.FORMAT
    refined = type(rounds) is dict and rounds["format"] in refinement.FORMATS
    if refined:
        require(check_coverage is None and len(inputs) == sum(rounds["records"]))
    elif invariant:
        require(check_coverage is None)
        require(1 <= len(inputs) - rounds["fit_records"] - rounds["feedback_records"] <= 16)
    else:
        require(2 <= len(inputs) <= 32)
    if check_coverage is not None:
        require(type(rounds) is dict and not rounds["rounds"] and 1 <= len(check_coverage) <= 32)
    ordered = type(rounds) is dict and rounds["format"] == episode_order.FORMAT
    replay = type(rounds) is dict and rounds["format"] == rehearsal.FORMAT
    if refined:
        history = RepairHistory()
    elif replay or invariant:
        require(rounds["fit_records"] < len(inputs))
        history = rehearsal.ReplayHistory()
    else:
        history = episode_order.OrderHistory() if ordered else CorrectionHistory()
    for path, feedback, warnings, candidates in inputs:
        _run(path, now, Evidence(), flows=flows, policy=None, feedback=feedback,
             warning_feedback=warnings, references=False, after=0, corroborate=parent,
             candidate_feedback=candidates, training=history)
    if refined:
        return refinement.select(history, rounds)
    if invariant:
        return invariance.select(history, rounds)
    require(replay or ordered or len({r.source for r in history.rows}) >= 2, "insufficient independent recordings")
    if type(rounds) is dict:
        check = None
        if check_coverage is not None:
            check = rehearsal.FutureCoverage(history) if replay else selection.Coverage(history)
            for path, feedback, warnings in check_coverage:
                _run(path, now, Evidence(), flows=flows, policy=None, feedback=feedback,
                     warning_feedback=warnings, references=False, after=0, corroborate=parent, training=check)
        if replay:
            return rehearsal.select(history, rounds, check)
        return (episode_order if ordered else selection).select(history, rounds, check)
    lab = Study(history.rows, history.stages)
    path, outcomes = "seed", []
    for i, step in enumerate(rounds):
        prior = path
        pool = {f"r{i}p{j}": bits for j, bits in enumerate(step["features"])}
        path, audit = lab.choose(prior, pool, step)
        outcomes.append(dict(changed=prior != path, chosen=path, proposals=audit))
    edits = lab.paths[path]
    Policy(history.stages, edits)
    result = dict(format="di.corroboration.v3", fields=list(FIELDS), missing_action=history.missing,
                  stages=history.stages, edits=edits)
    before = limits(history.rows, lab.active)
    after = limits(history.rows, lab.decisions[path])
    unknown = sum(r.verdict == 2 for r in history.rows)
    normal = sum(r.verdict == 0 for r in history.rows)
    state = ("incomplete" if unknown else "no_normal_examples" if not normal else "no_corrections" if not edits
             else "normal_warning" if after["normal"] else "independent_validation_required")
    return dict(mode="offline_correction", state=state, records=len(inputs), rows=len(history.rows),
                pending=history.pending, normal=normal, unknown=unknown, parent=history.template,
                before=before, after=after, rounds=outcomes, metrics=list(METRICS), policy=result)
