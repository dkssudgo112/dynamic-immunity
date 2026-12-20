"""Offline replay from two strictly ordered sets of parent-bound reviews."""
from __future__ import annotations

from ..immune.corroboration import project
from ..immune.episode_order import OrderPolicy
from ..immune.rehearsal import METRICS, OLD, Path, Rehearsal, ReplayPolicy, validate as validate_step
from .corroboration import History
from .model import exact, require
from .selection import Coverage

FORMAT = "di.rehearsal-study.v1"


def validate(data):
    exact(data, ("format", "fit_records", "rounds"))
    require(data["format"] == FORMAT and type(data["fit_records"]) is int and 1 <= data["fit_records"] < 32)
    require(type(data["rounds"]) is list and len(data["rounds"]) <= 4)
    for step in data["rounds"]:
        validate_step(step)
    return data


class ReplayHistory(History):
    def __init__(self):
        super().__init__(timed=True)
        self.periods = []
        self.policy = None

    def attach(self, audit):
        require(audit is not None and type(audit.policy) is OrderPolicy, "expected a version four parent")
        require(self.template in (None, audit.version))
        self.template, self.policy = audit.version, audit.policy
        self.missing = audit.witness.missing
        audit.sink = self.observe

    def finish(self, fingerprint, first, last):
        super().finish(fingerprint, first, last)
        self.periods.append((first, last, len(self.rows)))


class FutureCoverage(Coverage):
    def __init__(self, history):
        super().__init__(history)
        self.cutoff = max(p[1] for p in history.periods)

    def finish(self, fingerprint, first, last):
        require(first > self.cutoff, "coverage must follow development")
        super().finish(fingerprint, first, last)


def reach(lab, values):
    """An upper bound only. Uses no candidate verdicts from the future."""
    prefixes = {key[0] for key in lab.anchors}
    reached = [project(v, OLD) for v in values]
    return dict(eligible=len(reached), training_patterns=len(prefixes),
                matching_patterns=len(prefixes.intersection(reached)),
                upper_bound=sum(k in prefixes for k in reached) if lab.ready else 0)


def select(history, plan, check=None):
    validate(plan)
    n = plan["fit_records"]
    require(n < len(history.periods), "later recordings required")
    require(max(p[1] for p in history.periods[:n]) < min(p[0] for p in history.periods[n:]),
            "fit and check periods overlap")
    split = history.periods[n - 1][2]
    lab = Rehearsal(history.policy, history.rows[:split], history.rows[split:])
    require(check is None or not plan["rounds"])
    diagnostics = dict(later=reach(lab, [r.values for r in lab.check]))
    if check is not None:
        diagnostics["future"] = reach(lab, [v for v in check.values
                                            if (v[16] or v[22]) and not history.policy.match(v)])
    path, reports = Path(), []
    for step in plan["rounds"]:
        fixed = dict(plan["rounds"][0], features=step["features"])
        control, _ = lab.advance(path, fixed)
        path, report = lab.advance(path, step)
        report["different_selection"] = control.tried != path.tried
        report["different_policy"] = control.rules != path.rules
        reports.append(report)
    policy = None
    state = "insufficient_contrasts" if not lab.ready else "no_reproduced_gain" if reports else "preview"
    if check is not None and lab.ready and not diagnostics["future"]["upper_bound"]:
        state = "no_reachable_cases"
    if path.rules:
        old = [dict(features=bits, cells=sorted(cells)) for bits, cells in history.policy.rules]
        cut = len(history.policy.parent.rules)
        ReplayPolicy(old[:cut], old[cut:], path.export())
        policy = dict(format="di.corroboration.v5", fields=list(history.policy.fields),
                      missing_action=history.missing, stages=old[:cut], extensions=old[cut:], replays=path.export())
        state = "independent_validation_required"
    return dict(mode="offline_rehearsal", state=state, parent=history.template, records=len(history.periods),
                pending=history.pending, rows=len(history.rows), support=lab.summary, reach=diagnostics, metrics=list(METRICS),
                rounds=reports, policy=policy)
