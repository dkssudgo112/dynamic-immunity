"""Separate candidate audit for a frozen hourly policy. Never change a scheduled review."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from ..immune.corroboration import Contrasts, Example, FIELDS, METRICS, SUPPORT, Policy, Study, Witness, project
from ..immune.hourly import HOUR
from .flow_evidence import read_feedback
from .model import HEX, digest, exact, parse, require


class Audit:
    def __init__(self, path, feedback, now, schedule):
        with Path(path).open("rb") as stream:
            data = parse(stream.read(32769), 32768)
        exact(data, ("format", "fields", "missing_action", "stages"))
        require(data["format"] == "di.corroboration.v1" and data["fields"] == list(FIELDS))
        missing = data["missing_action"]
        require(missing is None or type(missing) is str and HEX.fullmatch(missing))
        self.witness = Witness(missing)
        self.policy = Policy(data["stages"])
        self.version = digest(["independent-opportunity-v1", schedule, data])
        self.graded = read_feedback(feedback, now)
        self.outcomes = Counter()
        self.projection = Contrasts()
        self.evidence = Contrasts()
        self.all_cases = Contrasts()
        self.sink = None
        self.stats = Counter(dict.fromkeys(("opportunities", "missing_action", "earlier_confirmation",
                                            "added", "added_missing", "added_incident", "added_normal",
                                            "added_unreviewed", "withheld_incident", "withheld_normal",
                                            "withheld_unreviewed"), 0))
        self.stages = [0] * len(self.policy.rules)

    def record(self, i, row, ticket, issued, reviewed, verdict, *, warning=False):
        require(reviewed >= issued and verdict in ("incident", "normal"))
        self.witness.submit(row[1], row[2], row[3], i, ticket, max(issued + HOUR, reviewed),
                            verdict == "incident", warning=warning)

    def inspect(self, i, row, prefix, existing, card):
        t, actor, peer, action = row[:4]
        proof = self.witness.observe(t, actor, peer, action, existing=existing)
        if proof is None:
            return None
        stage = self.policy.match(proof.values)
        token = digest([self.version, i, prefix, proof.ticket, proof.ready, proof.values, proof.confirmed])
        grade = "unreviewed"
        stamp = None
        if token in self.graded:
            stamp, grade = self.graded.pop(token)
            require(stamp >= t and card.get("verdict", "unreviewed") in ("unreviewed", grade))
        if self.sink is not None:
            self.sink(i, actor, t, proof, grade, stamp)
        evidence = project(proof.values, range(len(FIELDS)))
        verdict = ("normal", "incident", "unreviewed").index(grade)
        self.all_cases.add(evidence, verdict)
        if stage:
            features = self.policy.rules[stage - 1][0]
            region = stage, project(proof.values, features)
            self.outcomes[stage, grade] += 1
            self.projection.add(region, verdict)
            self.evidence.add(evidence, verdict)
        self.stats["opportunities"] += 1
        self.stats["missing_action"] += proof.values[4]
        self.stats["earlier_confirmation"] += int(proof.confirmed is not None)
        self.stats[("added_" if stage else "withheld_") + grade] += 1
        if stage:
            self.stats["added"] += 1
            self.stats["added_missing"] += proof.values[4]
            self.stages[stage - 1] += 1
        card.update(candidate_ticket=token, candidate_verdict=grade, stage=stage,
                    risk_ticket=proof.ticket, risk_ready=proof.ready, prior_warning_ready=proof.confirmed,
                    missing_action=bool(proof.values[4]))
        return grade if stage else None

    def report(self):
        require(not self.graded)
        counts = self.stats
        if counts["added_normal"]:
            state = "normal_warning"
        elif counts["added_unreviewed"]:
            state = "unverified_warning"
        elif not counts["opportunities"]:
            state = "no_examples"
        elif not counts["added"]:
            state = "no_additions"
        elif counts["withheld_unreviewed"]:
            state = "incomplete_contrasts"
        elif not counts["withheld_normal"]:
            state = "no_normal_examples"
        else:
            state = "independent_validation_required"
        checks = []
        for stage in range(1, len(self.stages) + 1):
            grades = {name: self.outcomes[stage, name] for name in ("normal", "incident", "unreviewed")}
            mixed = sum(bool(values[0] and values[1])
                        for (k, _), values in self.projection.groups.items() if k == stage)
            checks.append(dict(grades, mixed_cells=mixed))
        return dict(state=state, policy=self.version, counts=dict(counts), fired=self.stages, stages=checks,
                    contrasts=dict(rules=self.projection.report(), full=self.evidence.report(),
                                   all_cases=self.all_cases.report()))


class History:
    """Keep only anonymous training bits and adjudicated outcomes. Nothing is persisted."""
    def __init__(self):
        self.rows = []
        self.pending = 0
        self.inputs = set()
        self.origins = set()
        self.batch = []
        self.template = None
        self.missing = None

    def attach(self, audit):
        require(audit is not None and not audit.policy.rules, "capture opportunities with empty stages")
        require(self.template in (None, audit.version))
        self.template = audit.version
        self.missing = audit.witness.missing
        audit.sink = self.observe

    def observe(self, i, actor, t, proof, grade, stamp):
        require(len(self.rows) + len(self.batch) + self.pending < 50_000)
        require(proof.ticket not in self.origins, "repeated evidence")
        self.origins.add(proof.ticket)
        self.batch.append((i, actor, t, proof, grade, stamp))

    def finish(self, fingerprint, first, last):
        require(fingerprint not in self.inputs, "repeated input")
        self.inputs.add(fingerprint)
        key = str(len(self.inputs))
        for line, actor, t, proof, grade, reviewed in self.batch:
            if t + HOUR >= last:
                self.pending += 1
                continue
            # Never approve a cell using a late or absent outcome. Unknown is a veto.
            y = int(grade == "incident") if reviewed is not None and reviewed < last else 2
            self.rows.append(Example(key, line, actor, t, proof.ready, proof.values, y, t >= (first + last) // 2))
        self.batch.clear()


def proposals(path):
    with Path(path).open("rb") as f:
        obj = parse(f.read(16385), 16384)
    exact(obj, ("format", "rounds"))
    require(obj["format"] == "di.corroboration-study.v1")
    steps = obj["rounds"]
    require(type(steps) is list and 1 <= len(steps) <= 4)
    for step in steps:
        exact(step, ("features", "order", "support"))
        require(step["support"] in SUPPORT)
        order = step["order"]
        if order is not None:
            require(type(order) is list and len(order) == len(METRICS))
            require(all(type(x) is int and -32 <= x <= 32 for x in order))
        pool = step["features"]
        require(type(pool) is list and 1 <= len(pool) <= 4)
        for features in pool:
            require(type(features) is list and 2 <= len(features) <= 8)
            require(all(type(i) is int and 0 <= i < len(FIELDS) for i in features))
            require(features == sorted(set(features)))
    return steps


def learn(inputs, capture, plan, now, *, flows=False):
    from .hourly_review import Evidence, _run

    require(2 <= len(inputs) <= 32)
    steps = proposals(plan)
    history = History()
    for path, feedback, warnings, candidates in inputs:
        _run(path, now, Evidence(), flows=flows, policy=None, feedback=feedback,
             warning_feedback=warnings, references=False, after=0, corroborate=capture,
             candidate_feedback=candidates, training=history)
    require(history.rows and len({r.source for r in history.rows}) >= 2, "insufficient independent recordings")
    lab = Study(history.rows)
    parent, reports = "base", []
    for i, step in enumerate(steps, 1):
        pool = {f"g{i}p{j}": x for j, x in enumerate(step["features"], 1)}
        parent, details = lab.select(parent, pool, step)
        reports.append(dict(selected=parent, proposals=details))
    stages = lab.paths[parent][0]
    profile = dict(format="di.corroboration.v1", fields=list(FIELDS),
                   missing_action=history.missing, stages=stages)
    normal = sum(r.verdict == 0 for r in history.rows)
    status = ("no_supported_gain" if not stages else "no_normal_examples" if not normal
              else "independent_validation_required")
    return dict(mode="offline_corroboration_study", records=len(inputs), rows=len(history.rows), normal=normal,
                unknown=sum(r.verdict == 2 for r in history.rows), pending=history.pending,
                rounds=reports, metrics=list(METRICS), policy=profile,
                state=status)
