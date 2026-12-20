"""Offline hourly review. Bind each advisory to a completed, independently reviewed event."""
from __future__ import annotations

from collections import Counter
from hashlib import sha256
from heapq import heappop, heappush
from pathlib import Path

from . import flow_review as flow
from .acquisition import Acquisition, warning_changes
from .corroboration import Audit, Replacement
from .flow_evidence import read_feedback
from .model import canonical, digest, exact, parse, require
from .review_schedule import activities
from ..immune import acquisition
from ..immune.hourly import CONTEXT, FIELDS, HOUR, LIFE, choose, compile_patch, hours


def policy_for(path):
    if path is None:
        return [], []
    with Path(path).open("rb") as stream:
        obj = parse(stream.read(16385), 16384)
    if type(obj) is dict and obj.get("format") == acquisition.FORMAT:
        return acquisition.validate(obj), []
    exact(obj, ("format", "fields", "context", "rules"))
    require(obj["format"] == "di.hourly.v1" and obj["fields"] == list(FIELDS) and obj["context"] == list(CONTEXT))
    require(type(obj["rules"]) is list and len(obj["rules"]) <= 16)
    return obj["rules"], [compile_patch(item) for item in obj["rules"]]


class FollowUp:
    """One subsequent matching event per confirmed incident. Collapse overlapping matches."""
    def __init__(self):
        self.pending = []
        self.active = {}
        self.last = -1

    def submit(self, key, ticket, issued, reviewed):
        require(reviewed >= issued)
        heappush(self.pending, (max(issued + HOUR, reviewed), ticket, key))

    def match(self, key, t):
        require(t >= self.last)
        self.last = t
        while self.pending and self.pending[0][0] < t:
            ready, ticket, pair = heappop(self.pending)
            self.active[pair] = (ready, ticket)
        source = self.active.pop(key, None)
        if source and t <= source[0] + LIFE:
            return source


class Evidence:
    def __init__(self):
        self.verdicts = {}
        self.hits = set()
        self.warnings = set()
        self.false = set()
        self.warning_time = {}
        self.first = {}
        self.fingerprint = None

    def add(self, line, actor, verdict, issued=None, *, observed=None):
        if verdict == "unreviewed":
            return
        require(self.verdicts.setdefault(line, verdict) == verdict)
        if issued is None and verdict == "normal":
            self.false.add(line)
        if verdict == "incident":
            if issued is None:
                self.warnings.add(line)
                if observed is not None:
                    self.warning_time.setdefault(actor, observed)
            else:
                self.hits.add(line)
                self.first.setdefault(actor, issued)

    def changes(self, previous):
        require(self.fingerprint == previous.fingerprint)
        require(all(self.verdicts[i] == previous.verdicts[i]
                    for i in self.verdicts.keys() & previous.verdicts.keys()))
        a, b = self.first, previous.first
        both = a.keys() & b.keys()
        return dict(gain=len(a.keys() - b.keys()), lost=len(b.keys() - a.keys()),
                    earlier=sum(a[k] < b[k] for k in both), later=sum(a[k] > b[k] for k in both),
                    new_lines=len(self.hits - previous.hits), lost_lines=len(previous.hits - self.hits),
                    warning_gain=len(self.warnings - previous.warnings),
                    warning_loss=len(previous.warnings - self.warnings))


def _run(path, now, audit, *, flows, policy, feedback, warning_feedback, references, after,
         corroborate=None, candidate_feedback=None, training=None,
         baseline_corroborate=None, baseline_candidate_feedback=None):
    require(type(after) is int and after >= 0 and (not after or references))
    rules, compiled = policy_for(policy)
    version = digest(["review-hour-v1", flows, FIELDS, CONTEXT, rules])
    adaptive = Acquisition(rules, flows=flows) if type(rules) is dict else None
    base = digest(["review-hour-anchor-v1", flows])
    reviewed = read_feedback(feedback, now)
    graded = read_feedback(warning_feedback, now)
    pending = {}
    chain = sha256()
    follow = FollowUp()
    require(corroborate is not None or candidate_feedback is None)
    extra = Audit(corroborate, candidate_feedback, now, version) if corroborate is not None else None
    replacement = None
    if baseline_corroborate is not None:
        require(extra is not None and training is None)
        replacement = Replacement(baseline_corroborate, baseline_candidate_feedback, now, version, extra)
    else:
        require(baseline_candidate_feedback is None)
    if training is not None:
        training.attach(extra)
    first_t = last_t = None
    counts = Counter(dict.fromkeys(("events", "hours", "protected", "reviews", "normal", "incident",
                                    "unreviewed", "wait_seconds", "before_hour_end", "warnings",
                                    "warning_incident", "warning_normal", "warning_unreviewed"), 0))
    exposure = [dict(matched=0, selected=0, changed_event=0, changed_time=0) for _ in compiled]
    actors, warned = set(), set()
    cards, more = [], False

    def stream():
        nonlocal first_t, last_t
        rows = flow.read_rows(path, now) if flows else activities(path, now)
        for i, row in enumerate(rows, 1):
            require(row[0] // HOUR < int(now // HOUR))
            if first_t is None:
                first_t = row[0]
            last_t = row[0]
            chain.update(canonical(row) + b"\n")
            pending[i] = row, chain.hexdigest()
            yield row[:4]

    for hour in hours(stream(), capture=adaptive.ties.observe if adaptive else None):
        begin = counts["events"] + 1
        end = begin + hour.size
        counts["events"] += hour.size
        counts["hours"] += 1
        selected = [hour.anchor]
        second = choose(hour, compiled)
        if adaptive:
            second = adaptive.choose(hour, second)
        if second is not None:
            selected.append(second)
            matching = [j for j, patch in enumerate(compiled) if patch.applies(hour.context)]
            for j in matching:
                exposure[j]["matched"] += 1
            if matching:
                j = matching[-1]
                prior = choose(hour, compiled[:j])
                exposure[j]["selected"] += 1
                exposure[j]["changed_event"] += int(prior[0] != second[0])
                exposure[j]["changed_time"] += int(prior[1] != second[1])
        require(len(selected) == min(2, hour.size))
        proposals = {}
        last = begin - 1
        for line, issued in selected:
            while last + 1 < end and pending[last + 1][0][0] < issued:
                last += 1
            require(begin <= line <= last and line not in proposals)
            protected = line == hour.anchor[0]
            row = pending[line][0]
            identity = [base if protected else version, line, issued, pending[last][1]]
            if adaptive and not protected:
                identity.append(adaptive.learner.chain.hexdigest())
            ticket = digest(identity)
            counts["protected"] += int(protected)
            counts["reviews"] += 1
            counts["before_hour_end"] += int(issued % HOUR != 0)
            counts["wait_seconds"] += issued - row[0]
            verdict = "unreviewed"
            if ticket in reviewed:
                stamp, verdict = reviewed.pop(ticket)
                require(stamp >= issued)
                if adaptive:
                    adaptive.submit(line, issued, stamp, verdict)
                if extra is not None:
                    extra.record(line, row, ticket, issued, stamp, verdict)
                if replacement is not None:
                    replacement.baseline.record(line, row, ticket, issued, stamp, verdict)
                if verdict == "incident":
                    actors.add(row[1])
                    follow.submit((row[1], row[3]), ticket, issued, stamp)
            audit.add(line, row[1], verdict, issued)
            counts[verdict] += 1
            proposals[line] = dict(ticket=ticket, issued=issued, protected=protected, verdict=verdict)
        for i in range(begin, end):
            row, prefix = pending.pop(i)
            t, actor, _, action = row[:4]
            source = follow.match((actor, action), t)
            card = proposals.get(i, {})
            if source is not None:
                ticket = digest(["follow-up-v1", version, i, prefix, source])
                result = "unreviewed"
                if ticket in graded:
                    stamp, result = graded.pop(ticket)
                    require(stamp >= t)
                    if extra is not None:
                        extra.record(i, row, ticket, t, stamp, result, warning=True)
                    if replacement is not None:
                        replacement.baseline.record(i, row, ticket, t, stamp, result, warning=True)
                        if result == "incident":
                            replacement.primary(actor, t)
                    require(card.get("verdict", "unreviewed") in ("unreviewed", result))
                    if result == "incident":
                        warned.add(actor)
                audit.add(i, actor, result, observed=t)
                counts["warnings"] += 1
                counts["warning_" + result] += 1
                card.update(warning_ticket=ticket, warning_verdict=result, based_on=source[1], ready=source[0])
            if extra is not None:
                additional = extra.inspect(i, row, prefix, source is not None, card)
                if replacement is not None:
                    replacement.inspect(i, row, prefix, source is not None, card)
                if additional is not None:
                    audit.add(i, actor, additional)
                    counts["warnings"] += 1
                    counts["warning_" + additional] += 1
                    if additional == "incident":
                        warned.add(actor)
            if card and references and i > after:
                if len(cards) < flow.MAX_REFERENCES:
                    cards.append(dict(line=i, **card))
                else:
                    more = True
    require(counts["events"] and not pending and not reviewed and not graded)
    audit.fingerprint = chain.digest()
    if training is not None:
        training.finish(audit.fingerprint, first_t, last_t)
    counts.update(subjects=len(actors), warned_subjects=len(warned))
    state = ("normal_warning" if counts["warning_normal"] else
             "incomplete" if counts["unreviewed"] or counts["warning_unreviewed"] else
             "no_confirmed_warning" if not counts["warning_incident"] else "independent_validation_required")
    report = dict(mode="offline_hourly_review", policy=version, counts=dict(counts), state=state)
    for row in exposure:
        row["status"] = ("no_examples" if not row["matched"] else
                         "superseded" if not row["selected"] else
                         "no_change" if not row["changed_event"] and not row["changed_time"] else "changed")
    report["rules"] = exposure
    if adaptive:
        report["acquisition"] = adaptive.report()
    if extra is not None:
        report["corroboration"] = extra.report()
        if replacement is not None:
            report["replacement"] = replacement.report(report["corroboration"], counts)
    if references:
        report.update(references=cards, more=more)
    return report


def review(path, now, *, flows=False, policy=None, feedback=None, warning_feedback=None, references=False,
           after=0, compare=None, baseline_feedback=None, baseline_warning_feedback=None,
           corroborate=None, candidate_feedback=None, baseline_corroborate=None, baseline_candidate_feedback=None):
    require(compare in (None, "multiscale"))
    require(compare or (baseline_feedback is None and baseline_warning_feedback is None))
    require(compare is None or baseline_corroborate is None)
    audit = Evidence()
    outcome = _run(path, now, audit, flows=flows, policy=policy, feedback=feedback,
                   warning_feedback=warning_feedback, references=references, after=after,
                   corroborate=corroborate, candidate_feedback=candidate_feedback,
                   baseline_corroborate=baseline_corroborate, baseline_candidate_feedback=baseline_candidate_feedback)
    if not compare:
        return outcome
    previous = Evidence()
    baseline = _run(path, now, previous, flows=flows, policy=None, feedback=baseline_feedback,
                    warning_feedback=baseline_warning_feedback, references=references, after=after)
    current, prior = outcome["counts"], baseline["counts"]
    require(current["reviews"] == prior["reviews"])
    delta = audit.changes(previous)
    guard = warning_changes(audit, previous) if "acquisition" in outcome else {}
    incomplete = any(data["unreviewed"] or data["warning_unreviewed"] for data in (current, prior))
    if incomplete:
        state = "incomplete"
    elif (any(guard.get(k) for k in ("new_normal", "lost", "later"))
          or any(delta[k] for k in ("lost", "lost_lines", "later", "warning_loss"))
          or current["normal"] > prior["normal"] or current["warning_normal"] > prior["warning_normal"]):
        state = "confirmed_regression"
    elif not delta["gain"] or not delta["warning_gain"]:
        state = "no_joint_improvement"
    else:
        state = "independent_validation_required"
    outcome.update(baseline=baseline, comparison=dict(changes=delta, state=state))
    if guard:
        outcome["comparison"]["warnings"] = guard
    return outcome
