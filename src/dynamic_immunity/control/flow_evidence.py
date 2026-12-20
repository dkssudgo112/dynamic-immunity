"""Attribute a delayed operator verdict to one connection, never a whole source window."""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
import heapq
from itertools import groupby
from operator import itemgetter
from pathlib import Path

from . import flow_aggregate, flow_review as flow
from .model import HEX, digest, exact, parse, require

HORIZON = 14 * 86400
DEPTH = 12
BURST = 120
MAX_PENDING = flow.MAX_LABELS


@dataclass(frozen=True)
class Trigger:
    line: int
    closed: int
    category: tuple
    shape: tuple
    counts: tuple
    ticket: str
    picked: bool


class Evidence:
    """One isolated replay. Schedule by completion time, including out-of-order responses."""

    def __init__(self):
        self.pending = []
        self.earlier = defaultdict(lambda: deque(maxlen=64))
        self.last = -1
        self.completed = 0

    def submit(self, event, reviewed, verdict):
        require(event.picked and verdict in ("incident", "normal"))
        require(type(reviewed) is int and reviewed >= (event.closed // flow.SPAN + 1) * flow.SPAN)
        require(len(self.pending) < MAX_PENDING)
        heapq.heappush(self.pending, (reviewed, event.line, event.closed, event.category, event.shape,
                                      int(verdict == "incident")))

    def votes(self, t, category, shape):
        require(t >= self.last)
        self.last = t
        while self.pending and self.pending[0][0] < t:
            ready, _, at, key, pattern, y = heapq.heappop(self.pending)
            self.completed += 1
            if at >= t - HORIZON:
                require(key in self.earlier or len(self.earlier) < flow.MAX_LABELS)
                self.earlier[key].appendleft((ready, at, pattern, y))
        votes = [0] * 6
        times = []
        for ready, at, pattern, y in self.earlier.get(category, ()):
            if at < t - HORIZON:
                continue
            times.append(ready)
            votes[y] += 1
            if pattern == shape:
                votes[2 + y] += 1
        if times:
            votes[4:6] = (t - times[0]).bit_length(), (times[0] - times[-1]).bit_length()
        return tuple(votes)


def _ages(seq, t):
    ages = [min(255, t - row[0]) for row in seq if t - row[0] <= HORIZON]
    return tuple(ages + [0] * (DEPTH - len(ages)))


class Timeline:
    """Stream one source-window at a time. Tied timestamps never inform each other."""

    def __init__(self):
        self.history = Evidence()
        self.lines = 0
        self.last = -1
        self.actors = defaultdict(lambda: deque(maxlen=DEPTH))
        self.shapes = defaultdict(lambda: deque(maxlen=DEPTH))

    def _scan(self, items, triggers, feedback):
        for t, batch in groupby(items, key=itemgetter(0)):
            require(t > self.last)
            self.last = t
            actors = defaultdict(lambda: deque(maxlen=DEPTH))
            shapes = defaultdict(lambda: deque(maxlen=DEPTH))
            for data in batch:
                self.lines += 1
                require(self.lines <= flow.MAX_ROWS)
                _, src, dst, service, proto, packets, size, sent, ms = data
                category = src, proto
                shape = service, packets.bit_length(), int(size > sent)
                history = self.actors.get(src, ())
                if src not in triggers and len(history) == DEPTH and t - history[-1][0] <= BURST:
                    votes = self.history.votes(t, category, shape)
                    recent = self.shapes.get((category, shape), ())
                    context = (packets.bit_length(), size.bit_length(), ms.bit_length(), int(size > sent),
                               len({v[1] for v in history}), len({v[2] for v in history}),
                               sum(v[3] for v in history), sum(v[4] for v in history))
                    counts = votes + _ages(history, t) + _ages(recent, t) + context
                    picked = not triggers
                    ticket = digest(["flow-event-v1", self.lines, data])
                    event = Trigger(self.lines, t, category, shape, counts, ticket, picked)
                    triggers[src] = event
                    if picked and feedback is not None:
                        answer = feedback(event)
                        if answer is not None:
                            self.history.submit(event, *answer)
                actors[src].append((t, dst, service, int(size > sent), int(packets == 1)))
                shapes[category, shape].append((t,))
                require(len(actors) + len(shapes) <= flow.MAX_HISTORY)
                yield (*data, 1)
            for target, additions in ((self.actors, actors), (self.shapes, shapes)):
                for key, values in additions.items():
                    require(key in target or len(target) < flow.MAX_HISTORY)
                    target[key].extendleft(values)

    def windows(self, rows, feedback=None):
        recent = deque()
        for window, group in groupby(rows, key=lambda row: row[0] // flow.SPAN):
            triggers = {}
            stream = self._scan(group, triggers, feedback)
            (_, features), = flow_aggregate.windows([(window, stream)], recent)
            yield window, features, triggers


def read_feedback(path, now):
    """A review file must name the selected ticket. Never accept a source label here."""
    outcomes = {}
    if path is None:
        return outcomes
    with Path(path).open("rb") as f:
        while raw := f.readline(513):
            r = parse(raw, 512)
            exact(r, ("ticket", "reviewed_at", "verdict"))
            key, stamp, verdict = r["ticket"], r["reviewed_at"], r["verdict"]
            require(type(key) is str and HEX.fullmatch(key) and key not in outcomes)
            require(type(stamp) is int and 0 <= stamp <= now and verdict in ("incident", "normal"))
            require(len(outcomes) < flow.MAX_LABELS)
            outcomes[key] = stamp, verdict
    return outcomes


def review(path, now, *, labels=None, feedback=None, policy=None, references=False, after=0,
           audit=False, audit_feedback=None):
    """Score closed observations locally. Labels for whole windows are evaluator-only."""
    from ..immune.event_review import Policy, confirmed

    require(type(after) is int and after >= 0 and (not after or references))
    require((not audit or policy is not None) and (audit or audit_feedback is None))
    stages = []
    if policy is not None:
        with Path(policy).open("rb") as file:
            stages = parse(file.read(32769), 32768)
    additions = Policy(stages)
    proposal = digest(stages)
    base = flow.study()
    answers = read_feedback(feedback, now)
    separate = read_feedback(audit_feedback, now)
    checked = Counter(selected=0, outside=0, incident=0, normal=0, unknown=0)
    reused = checked.copy()
    window_labels = flow._labels(labels)
    timeline = Timeline()
    requested = []
    stats = Counter(windows=0, review_slots=0, reviewed_events=0, mixed=0, opportunities=0, incumbent=0)
    flags = {name: Counter(alerts=0, incident=0, normal=0, unknown=0, window_incident=0,
                           window_normal=0, window_unknown=0)
             for name in ("time", "confirmed", "candidate")}

    def resolve(trigger):
        return answers.get(trigger.ticket)

    def reference(hit, ticket, basis=None):
        if references and hit.line > after:
            # A source may appear early but trigger late in its window.
            # Keep the lowest line numbers even if sources arrive out of order.
            record = dict(line=hit.line, closed=hit.closed, window=hit.closed // flow.SPAN, ticket=ticket)
            if basis:
                record["basis"] = basis
            heapq.heappush(requested, (-hit.line, record))
            if len(requested) > flow.MAX_REFERENCES:
                heapq.heappop(requested)
                stats["truncated"] += 1

    for w, features, hits in timeline.windows(flow.read_rows(path, now), resolve):
        for actor, values in features.items():
            stats["windows"] += 1
            verdict = window_labels.pop((w, actor), "unknown")
            incumbent = base(values)[-1]
            stats["incumbent"] += incumbent
            if actor not in hits:
                continue
            hit = hits[actor]
            outcome = "unknown"
            if hit.picked:
                stats["review_slots"] += 1
                response = answers.pop(hit.ticket, None)
                if response:
                    outcome = response[1]
                    stats["reviewed_events"] += 1
                    stats["mixed"] += int(outcome == "normal" and verdict == "incident")
                if not audit:
                    reference(hit, hit.ticket)
            if incumbent:
                continue
            stats["opportunities"] += 1
            existing, proposed = confirmed(hit.counts), additions(hit.counts)
            if audit and proposed:
                # A matching history can also be wrong. Keep these reviews
                # separate from new signal gains and from the training stream.
                basis = "history" if existing else "proposal"
                group = reused if existing else checked
                group["selected" if hit.picked else "outside"] += 1
                observed = outcome
                if not hit.picked:
                    ticket = digest(["flow-audit-v1", proposal, basis, hit.ticket])
                    reference(hit, ticket, basis)
                    independent = separate.pop(ticket, None)
                    if independent:
                        require(independent[0] >= (w + 1) * flow.SPAN)
                        observed = independent[1]
                group[observed] += 1
            for name, keep in (("time", True), ("confirmed", existing), ("candidate", proposed)):
                if keep:
                    flags[name]["alerts"] += 1
                    flags[name][outcome] += 1
                    flags[name]["window_" + verdict] += 1
    require(stats["windows"] and not answers and not window_labels and not separate)
    report = dict(mode="offline_event_review", policy_changed=False, incumbent_profile=flow.TRIAL_SHA256,
                  proposal=proposal, connections=timeline.lines, counts=dict(stats), additions=flags)
    if audit:
        for key, group in (("audit", checked), ("history_audit", reused)):
            state = ("normal_alert" if group["normal"] else "unreviewed" if group["unknown"]
                     else "independent_validation_required" if group["incident"] else "no_new_alerts")
            report[key] = dict(group, state=state)
    if references:
        report.update(references=[r for _, r in sorted(requested, reverse=True)],
                      references_truncated=bool(stats["truncated"]))
    return report
