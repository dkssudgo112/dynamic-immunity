"""Three disjoint periods. Only the middle period can inform later proposals."""
from __future__ import annotations

from ..immune.invariance import GROUPS, NAMES, InvariantPolicy, Path, Study, confirm, validate as validate_step
from ..immune.rehearsal import eligible
from .model import exact, require
from .rehearsal import ReplayHistory

FORMAT = "di.invariance-study.v1"


def validate(plan):
    exact(plan, ("format", "fit_records", "feedback_records", "rounds"))
    require(plan["format"] == FORMAT)
    for field in ("fit_records", "feedback_records"):
        require(type(plan[field]) is int and 1 <= plan[field] <= 16)
    require(type(plan["rounds"]) is list and len(plan["rounds"]) <= 4)
    for step in plan["rounds"]:
        validate_step(step)
    return plan


def select(history: ReplayHistory, plan):
    validate(plan)
    first = plan["fit_records"]
    last = first + plan["feedback_records"]
    require(1 <= len(history.periods) - last <= 16)
    periods = history.periods[:first], history.periods[first:last], history.periods[last:]
    for a, b in zip(periods, periods[1:]):
        require(max(r[1] for r in a) < min(r[0] for r in b), "recording periods overlap")
    left, right = history.periods[first - 1][2], history.periods[last - 1][2]
    lab = Study(history.policy, history.rows[:left], history.rows[left:right])
    path, progress = Path(), []
    for step in plan["rounds"]:
        fixed = dict(plan["rounds"][0], detail=step["detail"])
        control, _ = lab.advance(path, fixed)
        path, result = lab.advance(path, step)
        result["different_selection"] = control.attempted != path.attempted
        result["different_rule"] = control.rules != path.rules
        progress.append(result)
    tests = eligible(history.policy, history.rows[right:])
    approved, diagnostics = confirm(path, tests)
    policy = None
    state = "preview" if not progress else "no_reproduced_gain"
    if not lab.ready or not any(r.verdict == 0 for r in tests):
        state = "insufficient_contrasts"
    if approved.rules:
        old = [dict(features=bits, cells=sorted(cells)) for bits, cells in history.policy.rules]
        cut = len(history.policy.parent.rules)
        InvariantPolicy(old[:cut], old[cut:], approved.export())
        policy = dict(format="di.corroboration.v6", fields=list(history.policy.fields),
                      missing_action=history.missing, stages=old[:cut], extensions=old[cut:],
                      conditions=approved.export())
        state = "independent_validation_required"
    return dict(mode="offline_invariance", state=state, parent=history.template, records=len(history.periods),
                pending=history.pending, rows=len(history.rows), support=lab.support, metrics=list(NAMES),
                groups={name: 1 << j for j, name in enumerate(GROUPS)}, rounds=progress,
                confirmation=diagnostics, policy=policy)


class ConflictAudit:
    """Post-verdict accounting only. A different matching rule can still warn."""
    def __init__(self, policy: InvariantPolicy):
        self.policy = policy
        self.counts = {}
        for stage in range(policy.original_count + 1, len(policy.rules) + 1):
            used, _ = policy.rules[stage - 1]
            free = {i: [0, 0] for i in range(len(policy.fields)) if i not in used}
            self.counts[stage] = ([0, 0, 0], [0, 0, 0], free)

    def observe(self, stage, values, grade):
        from ..immune.corroboration import project

        if stage not in self.counts:
            return
        total, shared, bits = self.counts[stage]
        total[grade] += 1
        if any(project(values, features) in cells for features, cells in self.policy.rules[stage:]):
            shared[grade] += 1
        elif grade != 2:
            for j, ones in bits.items():
                ones[grade] += values[j]

    def report(self):
        result = []
        for stage, (total, shared, bits) in self.counts.items():
            alternatives = []
            if total[2]:
                state = "incomplete"
            elif not total[0]:
                state = "no_observed_error"
            elif shared[0]:
                state = "overlapping_normal"
            else:
                # Exclude every observed false alarm at this stage. Count only
                # unique detections that would actually disappear from the union.
                for j, (normal, incident) in bits.items():
                    if normal in (0, total[0]):
                        lost = incident if normal else total[1] - shared[1] - incident
                        alternatives.append(dict(field=self.policy.fields[j], lost=lost))
                state = "retrospective_only" if alternatives else "no_single_field"
            result.append(dict(stage=stage, state=state, incident=total[1], normal=total[0],
                               unknown=total[2], shared_incident=shared[1], shared_normal=shared[0],
                               alternatives=alternatives))
        return result
