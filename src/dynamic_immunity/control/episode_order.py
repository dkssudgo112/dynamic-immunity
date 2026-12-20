"""Order-aware offline profiles. Neither a training report nor a preview authorizes deployment."""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from ..immune.corroboration import Contrasts, project
from ..immune.episode_order import FIELDS, METRICS, OrderPolicy, OrderStudy, method, projection
from ..immune.hourly import LIFE
from ..immune.normal_history import FIELDS as BASE, NormalPolicy
from .corroboration import History
from .model import HEX, digest, exact, parse, require

FORMAT = "di.episode-order-study.v1"


def profile(stages, missing, path):
    extensions = [choice.rule() for choice in path]
    OrderPolicy(stages, extensions)
    return dict(format="di.corroboration.v4", fields=list(FIELDS), missing_action=missing,
                stages=stages, extensions=extensions)


def capture(parent):
    with Path(parent).open("rb") as stream:
        data = parse(stream.read(32769), 32768)
    exact(data, ("format", "fields", "missing_action", "stages"))
    require(data["format"] == "di.corroboration.v2" and data["fields"] == list(BASE))
    missing = data["missing_action"]
    require(missing is None or type(missing) is str and HEX.fullmatch(missing))
    return profile(data["stages"], missing, ())


class Diagnostics:
    def __init__(self):
        self.confirmed = self.continued = self.repeated = 0
        self.recent = {}
        self.previous = Contrasts()
        self.order = Contrasts()
        self.intervals = Contrasts()

    def observe(self, witness, t, actor):
        episode = witness.active.get(actor)
        if episode is None or t > episode.ready + LIFE:
            return
        key, first, counted = self.recent.get(actor, (None, None, False))
        if episode.ticket != key:
            self.recent[actor] = episode.ticket, t, False
            self.continued += 1
        elif not counted and t > first:
            self.recent[actor] = key, first, True
            self.repeated += 1

    def add(self, values, verdict):
        self.previous.add(values[:32], verdict)
        self.order.add(values[:60], verdict)
        self.intervals.add(values[:32] + values[60:], verdict)

    def report(self, candidates):
        require(candidates <= self.repeated <= self.continued <= self.confirmed)
        return dict(confirmed=self.confirmed, continued=self.continued, two_seconds=self.repeated,
                    candidates=candidates, previous=self.previous.report(), sequence=self.order.report(),
                    intervals=self.intervals.report())


class OrderHistory(History):
    def __init__(self):
        super().__init__(timed=True)
        self.stages = None
        self.pipeline = []

    def attach(self, audit):
        require(audit is not None and audit.ordered and len(audit.policy.rules) == len(audit.policy.parent.rules))
        require(self.template in (None, audit.version))
        self.template = audit.version
        self.missing = audit.witness.missing
        self.stages = [dict(features=bits, cells=sorted(cells)) for bits, cells in audit.policy.parent.rules]
        self.diagnostics = audit.diagnostics
        audit.sink = self.observe

    def finish(self, fingerprint, first, last):
        self.pipeline.append(self.diagnostics.report(len(self.batch)))
        super().finish(fingerprint, first, last)


def validate(plan):
    exact(plan, ("format", "rounds"))
    require(plan["format"] == FORMAT)
    steps = plan["rounds"]
    require(type(steps) is list and len(steps) <= 4)
    for step in steps:
        exact(step, ("proposals", "selector", "visible"))
        require(type(step["visible"]) is bool)
        choices = step["proposals"]
        require(type(choices) is list and len(choices) <= 2)
        for bits in choices:
            projection(bits)
        selector = step["selector"]
        if type(selector) is dict:
            method(selector)
        else:
            require(selector in ("records", "volume"))
    return plan


def coverage(lab, values):
    """Count changes without ranking conditions or collecting target candidate labels."""
    parent = NormalPolicy(lab.stages)
    rows = [v for v in values if (v[16] or v[22]) and not parent.match(v)]
    cells = defaultdict(set)
    for option in lab.options():
        cells[option.features].add(option.cell)
    touched, signatures = set(), set()
    for bits, allowed in cells.items():
        groups = defaultdict(list)
        for i, v in enumerate(rows):
            cell = project(v, bits)
            if cell in allowed:
                groups[cell].append(i)
        for group in groups.values():
            signatures.add(digest(group))
            touched.update(group)
    return dict(rows=len(values), eligible=len(rows), reachable=len(touched), options=len(signatures))


def select(history, plan, check=None):
    require(check is None or not plan["rounds"])
    require(len(history.rows) <= 5000)
    summary = dict(mode="offline_episode_order", parent=history.template, records=len(history.inputs),
                   rows=len(history.rows), pending=history.pending, observations=history.pipeline,
                   metrics=list(METRICS), rounds=[])
    if not history.rows:
        return dict(summary, state="no_examples")
    lab = OrderStudy(history.rows, history.stages)
    info = lab.capacity()
    normal = sum(r.verdict == 0 for r in lab.pool.values())
    incidents = sum(r.verdict == 1 for r in lab.pool.values())
    unknown = sum(r.verdict == 2 for r in lab.rows)
    summary.update(preflight=info, eligible=len(lab.pool), normal=normal, incidents=incidents, unknown=unknown)
    options = info["options"]
    if check is not None:
        summary["coverage"] = coverage(lab, check.values)
        options = min(options, summary["coverage"]["options"])
    if not normal or not incidents:
        return dict(summary, state="missing_contrasts")
    if options < 2:
        return dict(summary, state="insufficient_choices")
    if not plan["rounds"]:
        return dict(summary, state="preflight_only")
    path, extra = (), []
    for step in plan["rounds"]:
        if lab.capacity(path, extra)["options"] < 2:
            summary["rounds"].append(dict(reason="insufficient_choices"))
            break
        extra.extend(step["proposals"])
        path, audit = lab.choose(path, step["selector"], extra, visible=step["visible"])
        summary["rounds"].append(audit)
    if not path:
        return dict(summary, state="abstained")
    policy = profile(history.stages, history.missing, path)
    fitted = OrderPolicy(policy["stages"], policy["extensions"])
    decisions = {i for i, r in enumerate(lab.rows) if fitted.match(r.values)}
    require(decisions == lab.active.union(*(c.hits for c in path)))
    require(all(lab.rows[i].verdict == 1 for i in decisions - lab.active))
    status = ("incomplete" if unknown else "normal_warning" if any(lab.rows[i].verdict == 0 for i in decisions)
              else "independent_validation_required")
    return dict(summary, state=status, retained=len(lab.active), gained=len(decisions - lab.active), policy=policy)
