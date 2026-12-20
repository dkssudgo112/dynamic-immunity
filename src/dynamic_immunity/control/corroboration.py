"""Separate candidate audit for a frozen hourly policy. Never change a scheduled review."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from ..immune.corroboration import Contrasts, Example, FIELDS, METRICS, SUPPORT, Policy, Study, Witness, project
from ..immune.hourly import HOUR
from ..immune.correction import Policy as CorrectedPolicy
from ..immune.episode_order import OrderPolicy, OrderWitness
from ..immune import normal_history as normal
from .flow_evidence import read_feedback
from .model import HEX, digest, exact, parse, require


class Audit:
    def __init__(self, path, feedback, now, schedule):
        with Path(path).open("rb") as stream:
            data = parse(stream.read(32769), 32768)
        require(isinstance(data, dict))
        self.corrected = data.get("format") == "di.corroboration.v3"
        self.rehearsed = data.get("format") == "di.corroboration.v5"
        self.invariant = data.get("format") == "di.corroboration.v6"
        self.refined = data.get("format") == "di.corroboration.v7"
        self.ordered = self.refined or self.invariant or self.rehearsed or data.get("format") == "di.corroboration.v4"
        keys = ("format", "fields", "missing_action", "stages")
        if self.ordered:
            keys += ("extensions",)
            if self.refined:
                keys += ("rejected", "repairs")
            elif self.rehearsed or self.invariant:
                keys += ("conditions" if self.invariant else "replays",)
        exact(data, (*keys, "edits") if self.corrected else keys)
        require(self.ordered or self.corrected or data["format"] in ("di.corroboration.v1", "di.corroboration.v2"))
        self.timed = data["format"] != "di.corroboration.v1"
        missing = data["missing_action"]
        require(missing is None or type(missing) is str and HEX.fullmatch(missing))
        if self.ordered:
            from .episode_order import Diagnostics
            self.witness = OrderWitness(missing)
            if self.invariant or self.refined:
                from .invariance import ConflictAudit
                if self.refined:
                    from .refinement import RefinedPolicy
                    self.policy = RefinedPolicy(data["stages"], data["extensions"], data["rejected"], data["repairs"])
                else:
                    from ..immune.invariance import InvariantPolicy
                    self.policy = InvariantPolicy(data["stages"], data["extensions"], data["conditions"])
                self.conflicts = ConflictAudit(self.policy)
            elif self.rehearsed:
                from ..immune.rehearsal import ReplayPolicy
                self.policy = ReplayPolicy(data["stages"], data["extensions"], data["replays"])
            else:
                self.policy = OrderPolicy(data["stages"], data["extensions"])
            self.diagnostics = Diagnostics()
        else:
            self.witness = (normal.NormalWitness if self.timed else Witness)(missing)
            policy = normal.NormalPolicy if self.timed else Policy
            self.policy = (CorrectedPolicy(data["stages"], data["edits"]) if self.corrected
                           else policy(data["stages"]))
        require(data["fields"] == list(self.policy.fields))
        self.version = digest(["independent-opportunity-v1", schedule, data])
        self.graded = read_feedback(feedback, now)
        self.outcomes = Counter()
        self.projection = Contrasts()
        self.evidence = Contrasts()
        self.all_cases = Contrasts()
        self.sink = None
        if self.timed:
            self.strata = Counter()
            self.original = Contrasts()
            self.selected_original = Contrasts()
            self.context = Counter(dict.fromkeys(("timed_actor", "timed_peer", "no_interval",
                                                  "added_timed", "added_without_interval"), 0))
        self.stats = Counter(dict.fromkeys(("opportunities", "missing_action", "earlier_confirmation",
                                            "added", "added_missing", "added_incident", "added_normal",
                                            "added_unreviewed", "withheld_incident", "withheld_normal",
                                            "withheld_unreviewed"), 0))
        self.stages = [0] * len(self.policy.rules)

    def record(self, i, row, ticket, issued, reviewed, verdict, *, warning=False):
        require(reviewed >= issued and verdict in ("incident", "normal"))
        if self.ordered and not warning and verdict == "incident":
            self.diagnostics.confirmed += 1
        self.witness.submit(row[1], row[2], row[3], i, ticket, max(issued + HOUR, reviewed),
                            verdict == "incident", warning=warning)

    def inspect(self, i, row, prefix, existing, card):
        t, actor, peer, action = row[:4]
        proof = self.witness.observe(t, actor, peer, action, existing=existing)
        if self.ordered:
            self.diagnostics.observe(self.witness, t, actor)
        if proof is None:
            return None
        if self.corrected:
            stage, edit = self.policy.decision(proof.values)
            origin = self.policy.origin(proof.values)
            card.update(original_stage=origin[0], correction=edit)
        else:
            stage = self.policy.match(proof.values)
        identity = [self.version, i, prefix, proof.ticket, proof.ready, proof.values, proof.confirmed]
        if self.timed:
            # Prefix fixes event contents. Bind the particular subset confirmed normal too.
            observations = self.witness.samples.get(actor, {})
            identity.append(sorted(n for s, (n, _, _) in observations.items() if s >= t - normal.WINDOW))
        token = digest(identity)
        grade = "unreviewed"
        stamp = None
        if token in self.graded:
            stamp, grade = self.graded.pop(token)
            require(stamp >= t and card.get("verdict", "unreviewed") in ("unreviewed", grade))
        if self.sink is not None:
            self.sink(i, actor, t, proof, grade, stamp)
        evidence = project(proof.values, range(len(self.policy.fields)))
        verdict = ("normal", "incident", "unreviewed").index(grade)
        self.all_cases.add(evidence, verdict)
        if self.invariant or self.refined:
            self.conflicts.observe(stage, proof.values, verdict)
        if self.ordered:
            self.diagnostics.add(proof.values, verdict)
            extension = stage
            if self.rehearsed or self.invariant or self.refined:
                key = "repair" if self.refined else "invariant" if self.invariant else "replay"
                card[key] = max(0, stage - self.policy.original_count)
                if card[key]:
                    extension = 0
            card["extension"] = max(0, extension - len(self.policy.parent.rules))
        if self.timed:
            original = proof.values[:len(FIELDS)]
            self.original.add(original, verdict)
            timed = bool(proof.values[22])
            self.strata[timed, bool(proof.values[4]), bool(stage), grade] += 1
            self.context["timed_actor"] += int(timed)
            self.context["timed_peer"] += proof.values[29]
            self.context["no_interval"] += int(not timed)
            if stage:
                self.selected_original.add(original, verdict)
                self.context["added_timed" if timed else "added_without_interval"] += 1
            card.update(normal_interval=timed, normal_peer_interval=bool(proof.values[29]))
        if stage:
            features = self.policy.rules[stage - 1][0]
            region = stage, project(proof.values, features)
            if self.corrected:
                region = stage, (origin, region[1])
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

    def _controls(self):
        groups = []
        for timed, missing in sorted({k[:2] for k in self.strata}):
            counts = [sum(self.strata[timed, missing, active, grade]
                          for grade in ("normal", "incident", "unreviewed")) for active in (False, True)]
            normals = self.strata[timed, missing, False, "normal"]
            groups.append(dict(timed_actor=timed, missing_action=missing, added=counts[1], withheld=counts[0],
                               withheld_normal=normals, without_control=bool(counts[1] and not normals)))
        return groups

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
        contrasts = dict(rules=self.projection.report(), full=self.evidence.report(),
                         all_cases=self.all_cases.report())
        result = dict(state=state, policy=self.version, counts=dict(counts), fired=self.stages,
                      stages=checks, contrasts=contrasts)
        if self.invariant or self.refined:
            result["conflicts"] = self.conflicts.report()
        if self.ordered:
            result["order"] = self.diagnostics.report(counts["opportunities"])
        if self.timed:
            contrasts.update(original=self.selected_original.report(), original_all=self.original.report())
            groups = self._controls()
            if state == "independent_validation_required" and any(g["without_control"] for g in groups):
                result["state"] = "missing_normal_controls"
            result["normal_history"] = dict(self.context, controls=groups)
        return result


class History:
    """Keep only anonymous training bits and adjudicated outcomes. Nothing is persisted."""
    def __init__(self, timed=False):
        self.timed = timed
        self.rows = []
        self.pending = 0
        self.inputs = set()
        self.origins = set()
        self.batch = []
        self.template = None
        self.missing = None

    def attach(self, audit):
        require(audit is not None and not audit.ordered and not audit.policy.rules, "capture opportunities with empty stages")
        require(self.timed == audit.timed and self.template in (None, audit.version))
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
            split = (first + last) // 2
            available = reviewed is not None and max(t + HOUR, reviewed) < split
            self.rows.append(Example(key, line, actor, t, proof.ready, proof.values, y, t >= split,
                                     not self.timed or available))
        self.batch.clear()


def proposals(path):
    with Path(path).open("rb") as f:
        obj = parse(f.read(16385), 16384)
    exact(obj, ("format", "rounds"))
    require(obj["format"] in ("di.corroboration-study.v1", "di.corroboration-study.v2"))
    timed = obj["format"] == "di.corroboration-study.v2"
    fields = normal.FIELDS if timed else FIELDS
    steps = obj["rounds"]
    require(type(steps) is list and 1 <= len(steps) <= 4)
    for step in steps:
        exact(step, ("features", "order", "support"))
        require(step["support"] in (normal.SUPPORT if timed else SUPPORT))
        order = step["order"]
        if order is not None:
            require(type(order) is list and len(order) == len(METRICS))
            require(all(type(x) is int and -32 <= x <= 32 for x in order))
        pool = step["features"]
        require(type(pool) is list and 1 <= len(pool) <= 4)
        for features in pool:
            require(type(features) is list and 2 <= len(features) <= 8)
            require(all(type(i) is int and 0 <= i < len(fields) for i in features))
            require(features == sorted(set(features)))
            require(not timed or normal.valid_projection(features))
    return timed, steps


def learn(inputs, capture, plan, now, *, flows=False):
    from .hourly_review import Evidence, _run

    require(2 <= len(inputs) <= 32)
    timed, steps = proposals(plan)
    history = History(timed)
    for path, feedback, warnings, candidates in inputs:
        _run(path, now, Evidence(), flows=flows, policy=None, feedback=feedback,
             warning_feedback=warnings, references=False, after=0, corroborate=capture,
             candidate_feedback=candidates, training=history)
    require(history.rows and len({r.source for r in history.rows}) >= 2, "insufficient independent recordings")
    lab = (normal.NormalStudy if timed else Study)(history.rows)
    parent, reports = "base", []
    for i, step in enumerate(steps, 1):
        pool = {f"g{i}p{j}": x for j, x in enumerate(step["features"], 1)}
        parent, details = lab.select(parent, pool, step)
        reports.append(dict(selected=parent, proposals=details))
    stages = lab.paths[parent][0]
    profile = dict(format="di.corroboration.v2" if timed else "di.corroboration.v1",
                   fields=list(lab.policy_type.fields),
                   missing_action=history.missing, stages=stages)
    normal_count = sum(r.verdict == 0 for r in history.rows)
    status = ("no_supported_gain" if not stages else "no_normal_examples" if not normal_count
              else "independent_validation_required")
    return dict(mode="offline_corroboration_study", records=len(inputs), rows=len(history.rows), normal=normal_count,
                unknown=sum(r.verdict == 2 for r in history.rows), pending=history.pending,
                rounds=reports, metrics=list(METRICS), policy=profile,
                state=status)


class Replacement:
    """Compare two supplemental policies on the very same primary clock, in one pass."""
    def __init__(self, path, feedback, now, version, current):
        self.baseline = Audit(path, feedback, now, version)
        require(self.baseline.witness.missing == current.witness.missing)
        self.changes = Counter(dict.fromkeys(("retained", "lost", "gained", "retained_normal",
                                              "removed_normal", "new_normal", "unpaired"), 0))
        self.before = {}
        self.after = {}

    def primary(self, actor, t):
        self.before.setdefault(actor, t)
        self.after.setdefault(actor, t)

    def inspect(self, i, row, prefix, existing, current):
        previous = {"verdict": current.get("verdict", "unreviewed")}
        self.baseline.inspect(i, row, prefix, existing, previous)
        require(("stage" in previous) == ("stage" in current))
        if "stage" not in current:
            return
        require(all(previous[key] == current[key] for key in ("risk_ticket", "risk_ready", "prior_warning_ready")))
        for key in ("candidate_ticket", "candidate_verdict", "stage"):
            current["baseline_" + key] = previous[key]
        a, b = previous["candidate_verdict"], current["candidate_verdict"]
        if "unreviewed" in (a, b):
            self.changes["unpaired"] += 1
            return
        require(a == b, "inconsistent outcome for the same opportunity")
        old, new = bool(previous["stage"]), bool(current["stage"])
        if not (old or new):
            return
        if a == "incident":
            t, actor = row[:2]
            if old:
                self.before.setdefault(actor, t)
            if new:
                self.after.setdefault(actor, t)
            key = "retained" if old and new else "lost" if old else "gained"
        else:
            key = "retained_normal" if old and new else "removed_normal" if old else "new_normal"
        self.changes[key] += 1

    def report(self, current, counts):
        baseline = self.baseline.report()
        before, after = self.before, self.after
        shared = before.keys() & after.keys()
        first = dict(lost=len(before.keys() - after.keys()), gained=len(after.keys() - before.keys()),
                     earlier=sum(after[k] < before[k] for k in shared),
                     later=sum(after[k] > before[k] for k in shared))
        if self.changes["unpaired"] or counts["unreviewed"] or counts["warning_unreviewed"]:
            state = "incomplete"
        elif self.changes["lost"] or self.changes["new_normal"] or first["lost"] or first["later"]:
            state = "confirmed_regression"
        elif not self.changes["gained"]:
            state = "no_additional_gain"
        else:
            state = current["state"]
        return dict(state=state, changes=dict(self.changes), first_warning=first, baseline=baseline)
