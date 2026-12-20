"""Same-budget replay of a selection policy. Labels only enter the offline evaluator."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from functools import cached_property
import json

from dynamic_immunity.control.model import require
from dynamic_immunity.immune.schedule import MULTISCALE, available, scorer, slots

DELAY = 3600
METRICS = ("subjects", "first_window", "incidents", "normal", "unknown", "records",
           "nonburst", "before_end", "gained", "lost", "earlier", "later", "lost_lines", "new_lines")
GROUPS = ("lost", "late", "normal", "unknown", "missed_first", "duplicate", "recovered")


@dataclass
class Recording:
    key: str
    end: int
    total: int
    items: list
    truth: dict
    onset: dict
    counts: Counter
    patterns: dict


def recording(key, rows, *, train=False):
    """Keep full truth only on the evaluator side, apart from candidate features."""
    labels, onset, patterns = {}, {}, {}
    counts = Counter()
    items = []
    end = total = 0
    pending = {}

    def inputs():
        nonlocal end, total
        for row in rows:
            end, actor, peer, action, y = row
            require(type(y) is int and y in (0, 1, 2))
            total += 1
            pending[total] = (actor, y, end)
            yield end, actor, peer, action

    for item in slots(inputs()):
        # Ground truth is joined only after candidate construction.
        for bits, line in item.options.items():
            patterns[line] = bits
        wanted = set(item.options.values()) | {item.sample}
        for line in range(item.start_line, item.start_line + item.size):
            actor, y, t = pending.pop(line)
            counts[y] += 1
            if y == 1:
                onset.setdefault(actor, t)
            if line in wanted:
                labels[line] = actor, y
        items.append(item)
    require(items and not pending)
    if train:
        items = [x for x in items if x.end + DELAY < end]
        cutoff = items[-1].end if items else 0
        onset = {a: t for a, t in onset.items() if t < cutoff}
    return Recording(key, end, total, items, labels, onset, counts, patterns)


@dataclass
class Result:
    first: dict
    hits: set
    counts: Counter
    choices: dict
    modes: Counter

    def changes(self, parent):
        old, new = parent.first, self.first
        shared = new.keys() & old.keys()
        return dict(gained=len(new.keys() - old.keys()), lost=len(old.keys() - new.keys()),
                    earlier=sum(new[k] < old[k] for k in shared), later=sum(new[k] > old[k] for k in shared),
                    lost_lines=len(parent.hits - self.hits), new_lines=len(self.hits - parent.hits))

    def report(self, parent):
        return {**self.counts, **self.changes(parent)}


class Study:
    def __init__(self, recordings, burst_budget=False):
        self.records = list(recordings)
        require(self.records and len({x.key for x in self.records}) == len(self.records))
        self.burst_budget = burst_budget

    def evaluate(self, rule):
        native = rule == "native"
        rank = scorer("burst" if native else rule)
        keys = (*METRICS[:8], "reserved", "seconds", "reviews", "pending", "opportunities")
        first, hits, choices, counts, modes = {}, set(), {}, Counter(dict.fromkeys(keys, 0)), Counter()
        for record in self.records:
            found = False
            for item, reserve in available(record.items, self.burst_budget or native):
                reserved = reserve and not native
                line = item.choose(rank, reserved)
                actor, y = record.truth[line]
                slot = (record.key, item.end)
                choices[slot] = line
                counts["reviews"] += 1
                counts["reserved"] += int(reserved)
                counts["pending"] += int(item.end + DELAY >= record.end)
                subject = record.key, actor
                counts[("normal", "incidents", "unknown")[y]] += 1
                if y != 1:
                    continue
                counts["nonburst"] += int(item.burst is None)
                hits.add((record.key, line))
                if subject not in first:
                    first[subject] = item.end
                    found = True
                    counts["seconds"] += item.end - record.onset[actor]
                    counts["before_end"] += int(item.end + DELAY < record.end)
                    counts["first_window"] += int(item.end - record.onset[actor] <= 300)
                    modes["initial"] += 1
                else:
                    modes["repeat"] += 1
            counts["opportunities"] += len(record.onset)
            counts["records"] += int(found)
        counts["subjects"] = len(first)
        return Result(first, hits, counts, choices, modes)

    @cached_property
    def anchor(self):
        return self.evaluate(MULTISCALE)

    def summary(self, current):
        """Only aggregate past, known outcomes. Profiles never include identifiers."""
        bags = {name: [] for name in GROUPS}
        for record in self.records:
            for item, reserve in available(record.items, self.burst_budget):
                if reserve:
                    continue
                slot = record.key, item.end
                line = current.choices[slot]
                actor, y = record.truth[line]
                key = record.key, actor
                if not y:
                    bags["normal"].append(record.patterns[line])
                elif y == 2:
                    bags["unknown"].append(record.patterns[line])
                elif current.first[key] < item.end:
                    bags["duplicate"].append(record.patterns[line])
                elif key not in self.anchor.first:
                    bags["recovered"].append(record.patterns[line])
                for bits, candidate in item.options.items():
                    who, label = record.truth[candidate]
                    target = record.key, who
                    if label != 1 or (target in current.first and current.first[target] <= item.end):
                        continue
                    if target in self.anchor.first and target not in current.first:
                        bags["lost"].append(bits)
                    if target in current.first:
                        bags["late"].append(bits)
                    if item.end - record.onset[who] <= 300:
                        bags["missed_first"].append(bits)
        return {k: [] if len(v) < 5 else [len(v)] + [
            100 * sum((bits >> i) & 1 for bits in v) // len(v) for i in range(len(MULTISCALE))
        ] for k, v in bags.items()}


def fixed(report):
    return report["subjects"], report["first_window"], report["incidents"], -report["unknown"]


def select(parent, candidates, order=None):
    """Parent first, so an exact tie retains it. Scores use only the development corpus."""
    if order is not None:
        require(type(order) is list and len(order) == len(METRICS))
        require(all(type(w) is int and -64 <= w <= 64 for w in order))

    def value(pair):
        report = pair[1].report(parent)
        if order is None:
            return fixed(report)
        return sum(w * report[m] for w, m in zip(order, METRICS, strict=True))

    return max(candidates.items(), key=value)[0]


def controls():
    """Fourteen predetermined candidates with the same pool sizes as the AI study."""
    for i in range(14):
        yield [int(j == i) for j in range(16)]


SYSTEM = """Design integer priorities only for an offline defensive human review queue.
No external actions or tools. Input contains only aggregate development metrics.
We used to examine just the first burst in each five-minute period. Sparse and early
incidents were invisible. Rank every event in each completed period by a dot product.
One slot only. Ties take the earliest event. Every fifth slot is a shared random draw.
Find MORE distinct affected subjects EARLY, preserve previously captured subjects
and events, avoid unnecessary normal and unconfirmed reviews. Similar repeated
incidents within one subject do not establish breadth. Few affected subjects exist.
Generate TWO distinct new 16-integer weight vectors, not the parent. All inputs binary:
cold <12 earlier events of this actor, burst 12 within 120s, slow 12 but wider,
quiet no previous event or gap >120s, regular last two gaps similar,
new_peer, new_action, familiar_pair >=3 matches, many_peers >=4, many_actions >=4,
single_peer and single_action each need >=3 past events, first_in_window means no
strictly earlier event of actor this period, returning active in >=2 of the preceding
12 periods, long_history oldest prior >1h ago, new_pair. Peer and action flags use
last 12 earlier events of actor. Prefer robust combinations. Early events are important.
Profiles [count,16 percentages] or [] for fewer than five examples: lost missed
events of a subject lost relative to multiscale; late earlier opportunities of a
subject eventually found; normal/unknown selected; missed_first available positive
choices in missed first risk periods; duplicate repeated hits after discovery;
recovered newly found subjects. Only learn from the given development history.
Both paths see identical measurements. Use the requested lesson and parent to
propose the next two rules. Also design HOW to learn next round. Pick which failure
profile to emphasize next (lesson), and 14 integer weights (order) for the next
selection algorithm. It maximizes the weighted sum of these raw metrics:
subjects detected, subjects in first positive period, true reviews, normal reviews,
unknown reviews, distinct successful recordings, true reviews in no-burst periods,
subjects confirmed before recording ended, new subjects vs parent, lost subjects,
earlier and later subjects vs parent, lost and new individual positive reviews.
Counts of events can vastly exceed subjects. Use signs carefully; zero is allowed.
First generation uses fixed lexicographic order: subjects, first period, true reviews,
fewer unknowns. In later generations parent wins ties. All integers -64..64."""


def schema():
    def vector(n):
        return dict(type="array", minItems=n, maxItems=n, items=dict(type="integer", minimum=-64, maximum=64))

    props = dict(left=vector(16), right=vector(16), order=vector(14), lesson=dict(type="string", enum=list(GROUPS)))
    body = dict(type="object", properties=props, required=list(props), additionalProperties=False)
    return {"format": dict(type="json_schema", name="review_scheduler", strict=True, schema=body)}


def run(study, author):
    from dynamic_immunity.control.model import digest, exact
    from dynamic_immunity.immune.schedule import weights

    rules = {"multi": list(MULTISCALE)}
    scores = {"multi": study.anchor}
    arms = ("fixed", "revised", "fixed_own", "revised_own", "nonai")
    parents = dict.fromkeys(arms, "multi")
    history = []
    steps = []
    order, lesson = None, "missed_first"
    grid = iter(controls())
    calls = 0
    for stage in range(1, 5):
        sides = ["seed"] if stage == 1 else (["fixed", "revised"] if stage % 2 == 0 else ["revised", "fixed"])
        profiles = {k: study.summary(scores[parents[k]]) for k in ("fixed", "revised")}
        shared = dict(stage=stage, profiles=profiles, history=history, parents=parents,
                      baseline=[list(MULTISCALE), study.anchor.counts])
        replies = {}
        for side in sides:
            adaptive = side == "revised"
            focus = lesson if adaptive else "missed_first"
            source = parents["revised" if adaptive else "fixed"]
            message = dict(shared, priority=order if adaptive else None, lesson=focus, source=source)
            prompt = json.dumps(message, sort_keys=True, separators=(",", ":"))
            require(len(SYSTEM.encode()) + len(prompt.encode()) <= 19500)
            tag = str(stage) + side[0]
            raw = author(tag, calls, prompt)
            require(raw["request"] == digest(prompt) and raw["usage"]["calls"] == 1)
            calls += 1
            try:
                reply = raw["output"]
                exact(reply, ("left", "right", "order", "lesson"))
                require(reply["lesson"] in GROUPS)
                require(weights(reply["left"]) != weights(reply["right"]))
                select(study.anchor, {"multi": study.anchor}, reply["order"])
                replies[side] = reply
            except (TypeError, KeyError, ValueError):
                pass
        accepted = len(replies) == len(sides)
        pool, manual = [], []
        if accepted:
            for side in sorted(sides):
                for i, name in enumerate(("left", "right")):
                    key = str(stage) + side[0] + str(i)
                    rules[key] = replies[side][name]
                    pool.append(key)
                    other = key[0] + "c" + str(len(manual))
                    rules[other] = next(grid)
                    manual.append(other)
            for k in pool + manual:
                scores[k] = study.evaluate(rules[k])
                report = scores[k].report(study.anchor)
                history.append([k, rules[k], [report[m] for m in METRICS]])
        picks = {}
        for arm in (*arms, "same_parent"):
            old = parents["revised" if arm == "same_parent" else arm]
            offers = manual if arm == "nonai" else pool
            if stage > 1 and arm.endswith("_own"):
                offers = [k for k in offers if k[1] == arm[0]]
            candidates = ([] if stage == 1 and accepted else [old]) + offers
            method = order if arm.startswith("revised") else None
            picks[arm] = select(scores[old], {k: scores[k] for k in candidates}, method)
        steps.append(dict(stage=stage, accepted=accepted, shared=digest(shared), parents=parents,
                          chosen=picks, lesson=lesson, order=order, offers=pool, controls=manual))
        parents = {arm: picks[arm] for arm in arms}
        if accepted:
            update = replies["seed" if stage == 1 else "revised"]
            order, lesson = update["order"], update["lesson"]
    return dict(rules=rules, steps=steps, calls=calls, metrics=list(METRICS), system=digest(SYSTEM),
                development={k: v.report(study.anchor) for k, v in scores.items()})
