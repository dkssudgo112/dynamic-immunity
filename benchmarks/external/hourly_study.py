"""Frozen development comparison. Search and scoring use no raw identifiers or external executable code."""
from __future__ import annotations

from array import array
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
from itertools import product
import json

from dynamic_immunity.control.model import digest, exact, require
from dynamic_immunity.immune.hourly import CONTEXT, DEFAULT, FIELDS, HOUR, LIFE, choose, compile_patch, hours


class Recording:
    """Keep a separate event index for checking subsequent warnings and exact losses."""
    def __init__(self, key, events, train=False):
        self.key = key
        self.actor, self.pair = array("I", [0]), array("I", [0])
        self.stamp, self.labels = array("Q", [0]), bytearray([2])
        self.by_pair = defaultdict(list)
        self.onset = {}
        actors, pairs = {}, {}

        def stream():
            for i, (t, a, b, c, y) in enumerate(events, 1):
                require(type(y) is int and y in (0, 1, 2))
                actor = actors.setdefault(a, len(actors))
                pair = pairs.setdefault((actor, c), len(pairs))
                self.actor.append(actor)
                self.pair.append(pair)
                self.by_pair[pair].append(i)
                self.labels.append(y)
                self.stamp.append(t)
                if y == 1:
                    self.onset.setdefault(actor, t)
                yield t, actor, b, c

        self.blocks = list(hours(stream()))
        require(self.blocks)
        if train:
            self.blocks = [h for h in self.blocks if h.start + 2 * HOUR < self.stamp[-1]]
            cutoff = self.blocks[-1].start + HOUR if self.blocks else 0
            self.onset = {k: t for k, t in self.onset.items() if t < cutoff}
        self.start = {h.start: h for h in self.blocks}

    def following(self, line, ready):
        positions = self.by_pair[self.pair[line]]
        idx = bisect_right(positions, ready, key=self.stamp.__getitem__)
        if idx < len(positions) and self.stamp[positions[idx]] <= ready + LIFE:
            return positions[idx]

    def control(self, kind):
        recent = {}
        begin = 1
        for h in self.blocks:
            anchor = h.anchor[0]
            end = begin + h.size
            if h.size > 1:
                if kind == "sample":
                    seed = f"di-hourly-v1/{h.start}/{begin}/{h.size}".encode()
                    i = begin + int(sha256(seed).hexdigest(), 16) % (h.size - 1)
                    line = i + int(i >= anchor)
                else:
                    require(kind == "rotation")
                    recent[self.actor[anchor]] = h.start
                    line = min((i for i in range(begin, end) if i != anchor),
                               key=lambda j: recent.get(self.actor[j], -1))
                    recent[self.actor[line]] = h.start
                yield line, h.start + HOUR
            begin = end


class Outcome:
    def __init__(self):
        self.first = {}
        self.hits, self.warning_hits = set(), set()
        self.picks, self.alerts = {}, set()
        self.counts = Counter(dict.fromkeys((
            "reviews", "normal", "unknown", "incidents", "subjects", "initial", "before_end",
            "warning_tp", "warning_fp", "warning_unknown", "possible", "wait", "first_seconds",
            "warning_subjects", "early", "records", "due_in_time",
        ), 0))

    def add(self, record, picks):
        k, c = record.key, self.counts
        c["possible"] += len(record.onset)
        first = {}
        warned = set()
        for line, at in sorted(picks, key=lambda pair: pair[1]):
            require((k, line) not in self.picks and record.stamp[line] < at)
            self.picks[k, line] = at
            c["reviews"] += 1
            c["wait"] += at - record.stamp[line]
            c["early"] += int(at % HOUR != 0)
            c["due_in_time"] += int(at + HOUR < record.stamp[-1])
            verdict = record.labels[line]
            c[("normal", "incidents", "unknown")[verdict]] += 1
            if verdict != 1:
                continue
            self.hits.add((k, line))
            actor = record.actor[line]
            if actor not in first:
                first[actor] = at
                self.first[k, actor] = at
                c["subjects"] += 1
                c["first_seconds"] += at - record.onset[actor]
                c["initial"] += int(at - record.onset[actor] <= 300)
                c["before_end"] += int(at + HOUR < record.stamp[-1])
            j = record.following(line, at + HOUR)
            if j is not None and (k, j) not in self.alerts:
                self.alerts.add((k, j))
                y = record.labels[j]
                c[("warning_fp", "warning_tp", "warning_unknown")[y]] += 1
                if y == 1:
                    self.warning_hits.add((k, j))
                    warned.add(record.actor[j])
        c["warning_subjects"] += len(warned)
        c["records"] += int(bool(first))

    def changes(self, previous):
        a, b = self.first, previous.first
        shared = a.keys() & b.keys()
        common = self.picks.keys() & previous.picks.keys()
        return dict(gain=len(a.keys() - b.keys()), lost=len(b.keys() - a.keys()),
                    earlier=sum(a[k] < b[k] for k in shared), later=sum(a[k] > b[k] for k in shared),
                    lost_lines=len(previous.hits - self.hits), new_lines=len(self.hits - previous.hits),
                    warning_gain=len(self.warning_hits - previous.warning_hits),
                    warning_loss=len(previous.warning_hits - self.warning_hits),
                    replaced=len(self.picks.keys() - previous.picks.keys()),
                    retimed=sum(self.picks[k] != previous.picks[k] for k in common))

    def report(self, parent):
        return dict(counts=dict(self.counts), changes=self.changes(parent),
                    picks=digest(sorted((k, i, at) for (k, i), at in self.picks.items())),
                    warnings=digest(sorted(self.alerts)))


def evaluate(records, policy):
    result = Outcome()
    for r in records:
        selections = [h.anchor for h in r.blocks]
        if policy in ("rotation", "sample"):
            selections.extend(r.control(policy))
        elif policy != "anchor":
            valid = tuple(compile_patch(x) for x in policy)
            selections.extend(pair for h in r.blocks if (pair := choose(h, valid)) is not None)
        if policy != "anchor":
            require(len(selections) == sum(min(h.size, 2) for h in r.blocks))
        result.add(r, selections)
    return result

# All these deltas are relative to the same parent. Safety checks precede ranking.
METRICS = ("gain", "earlier", "initial", "new_lines", "warning_gain", "warning_subjects",
           "fewer_unknown", "fewer_normal", "fewer_false", "earlier_total", "earlier_dispatch",
           "replaced", "retimed", "records")
FOCUS = ("missed", "fast", "wasted", "wrong_warning", "repeated")
FIXED_SPLIT = (0, 1)


def compare(outcome, parent):
    a, b = outcome.counts, parent.counts
    require(a["reviews"] == b["reviews"])
    delta = outcome.changes(parent)
    losses = [delta[m] for m in ("lost", "lost_lines", "later", "warning_loss")]
    losses.extend(max(0, a[m] - b[m]) for m in ("normal", "unknown", "warning_fp", "warning_unknown"))
    common = parent.first.keys() & outcome.first.keys()
    seconds = sum(parent.first[k] - outcome.first[k] for k in common)
    detail = dict(delta, initial=a["initial"] - b["initial"], records=a["records"] - b["records"],
                  warning_subjects=a["warning_subjects"] - b["warning_subjects"],
                  fewer_unknown=b["unknown"] - a["unknown"], fewer_normal=b["normal"] - a["normal"],
                  fewer_false=b["warning_fp"] - a["warning_fp"], earlier_total=seconds // 300,
                  earlier_dispatch=(b["wait"] - a["wait"]) // 300)
    return [detail[k] for k in METRICS], losses


def score(metrics, order):
    if order is None:
        return tuple(metrics[i] for i in (0, 1, 2, 3, 4, 6, 7, 8))
    return sum(w * x for w, x in zip(order, metrics, strict=True))


def context_parts(patch, split):
    for left, right in product((0, 1), repeat=2):
        gate = [-1] * len(CONTEXT)
        gate[split[0]], gate[split[1]] = left, right
        yield dict(patch, gate=gate)


def rule(values, until, threshold):
    return dict(weights=values, until=until, threshold=threshold)


def controls():
    for i in range(14):
        # Purely numeric indicators. Same two-way partition and proposal budget.
        yield rule([int(j == i) for j in range(len(FIELDS))], [3, 6, 9, 12][i % 4], 1)


class Training:
    def __init__(self, records):
        self.records = records
        self.baseline = evaluate(records, [])
        self.policies = {"multi": []}
        self.parents = {"multi": self.baseline}
        self.choices = {}

    def candidates(self, old, pool, split):
        parent = self.parents[old]
        for key, patch in pool.items():
            for i, option in enumerate(context_parts(patch, split)):
                name = f"{old}.{key}.{split[0]}{split[1]}{i}"
                if name not in self.choices:
                    policy = [*self.policies[old], option]
                    metrics, losses = compare(evaluate(self.records, policy), parent)
                    self.choices[name] = metrics, losses, policy
                yield name, self.choices[name]

    def select(self, old, pool, split, order, first=False):
        best, high = old, None if first else score([0] * len(METRICS), order)
        audit = []
        for name, (metrics, losses, policy) in self.candidates(old, pool, split):
            value = score(metrics, order)
            audit.append([name, metrics, losses])
            if not first and any(losses):
                continue
            if high is None or value > high:
                best, high = name, value
        if best not in self.policies:
            policy = self.choices[best][2]
            self.policies[best] = policy
            self.parents[best] = evaluate(self.records, policy)
        return best, audit

    def patterns(self, parent):
        # Retrospective positive cases not chosen are known only in the development corpus.
        result = self.parents[parent]
        bags = {k: [] for k in FOCUS}
        for r in self.records:
            for h in r.blocks:
                for end, options in h.frames:
                    for bits, i in options.items():
                        pick = result.picks.get((r.key, i))
                        y = r.labels[i]
                        if y == 2:
                            continue
                        if not y:
                            if pick:
                                bags["wasted"].append((h.context, bits, end - h.start))
                            continue
                        target = r.key, r.actor[i]
                        if target not in result.first:
                            bags["missed"].append((h.context, bits, end - h.start))
                        elif end < result.first[target]:
                            bags["fast"].append((h.context, bits, end - h.start))
                        if pick:
                            if result.first[target] < pick:
                                bags["repeated"].append((h.context, bits, end - h.start))
                            j = r.following(i, pick + HOUR)
                            if j is not None and r.labels[j] == 0:
                                bags["wrong_warning"].append((h.context, bits, end - h.start))
        summary = {}
        for group, cases in bags.items():
            n = len(cases)
            if n < 5:
                summary[group] = []
                continue
            context = [sum(c[j] for c, _, _ in cases) * 100 // n for j in range(6)]
            flags = [sum((v >> j) & 1 for _, v, _ in cases) * 100 // n for j in range(20)]
            times = Counter((offset - 1) // 900 for _, _, offset in cases)
            summary[group] = [n, context, flags, [times[i] * 100 // n for i in range(4)]]
        return summary


SYSTEM = """Work only on an offline defensive human review policy. No identifiers, text logs, external tools, actions or code. Design two distinct numeric priority rules and how the next generation learns. One common review is fixed at the close of the first populated five minutes of each hour. The other may use any remaining event in that hour once its five minutes close. There is no lookahead. Each new rule changes only one learned subset of hours. Higher dot product wins, ties go to earlier events. Every five minutes issue immediately if the best score reaches threshold, otherwise keep waiting until the chosen deadline 'until' (1..12 five-minute steps since the start of the clock hour). At deadline take the best available or the first future opportunity. A delayed positive judgement enables ONE offline warning on the next matching actor/action strictly more than one hour after dispatch, valid for 24h. A warning on a normal event is a false positive.
Weights are signed integers -32..32 on 20 binary features. In order:
cold fewer than 12 prior events of actor, burst 12 within 120s, slow 12 but wider, quiet no prior or gap >120s, regular last gaps similar, new_peer, new_action, familiar_pair >=3 repeats, many_peers >=4, many_actions >=4, single_peer, single_action, first_in_window, returning active in >=2 preceding five-minute windows in last hour, long_history oldest prior >1h, new_pair, actor different from locked review, fresh actor within hour, actor >=3 events this five minutes, action differs from locked review. Peer and action features use last 12 strictly earlier events.
Each rule is tried in four disjoint subsets separately. Return two different context indices in split to choose how NEXT generation splits hours. Context index 0 first populated frame contains burst, 1 four or more actors, 2 twelve or more events, 3 that frame after minute 30, 4 locked event cold, 5 locked action new. These are known before either decision. Most past losses came from changing good choices across many contexts. Find a split that isolates useful changes. Choose next focus. It prioritizes missed actors, opportunities earlier than actual detection (fast), wasted normal reviews, confirmed false future warnings or unnecessary repeated hits. Profiles for each group contain [count,6 context percentages,20 feature percentages,4 time quarter percentages], [] below five.
Use the given focus, split and history to design the rules. Need distinct newly found affected actors early, preserve EACH previous true event and first discovery time. Favor generalization to different activity rates. Past strategies chose the same dominant activity repeatedly. After the initial choice we refuse ANY loss of a subject or true review, later first discovery, loss of a correct follow-up warning, increased normal or unknown reviews or more normal or unknown warnings. Your changes must work locally without these regressions. Try one minimal change and one different approach. Include a timing change when useful.
Return also 14 signed integer order weights -32..32 maximizing the NEXT round's score on raw development changes. Metrics in order: additional affected actors, earlier actors, change in first-five-minute hits, added true reviews, new true warnings, change in warned actors, fewer unknown reviews, fewer normal reviews, fewer false warnings, total five minutes saved on shared actors, total five minutes less dispatch waiting, replaced reviews, retimed retained reviews, change in number of successful recordings. Do not let bulk wait times dominate or reward change for itself. Zero or negative score keeps parent. Fixed order prefers subjects, earlier actors, initial, true reviews, true warnings, fewer unknown, normal, false. History is prior proposals with changes measured against their parent on fixed and revised paths. Each panel shows strongest raw change followed by losses [actors, true reviews, later, lost warnings, added normal, unknown, false, unconfirmed warnings] and count passing guard. First round selects the strongest initial rule. Keep numbers bounded and output JSON only."""


def schema():
    def number(lo, hi):
        return dict(type="integer", minimum=lo, maximum=hi)

    def vector(n, lo=-32, hi=32):
        return dict(type="array", minItems=n, maxItems=n, items=number(lo, hi))

    def obj(**props):
        return dict(type="object", properties=props, required=list(props), additionalProperties=False)

    patch = obj(weights=vector(20), threshold=number(-128, 128), until=number(1, 12))
    body = obj(left=patch, right=patch, order=vector(14), split=vector(2, 0, 5),
               focus=dict(type="string", enum=list(FOCUS)))
    return {"format": dict(type="json_schema", name="hourly_review", strict=True, schema=body)}


def valid(reply):
    exact(reply, ("left", "right", "order", "split", "focus"))
    require(reply["focus"] in FOCUS)
    for k, n, lo, hi in (("split", 2, 0, 5), ("order", 14, -32, 32)):
        require(type(reply[k]) is list and len(reply[k]) == n)
        require(all(type(x) is int and lo <= x <= hi for x in reply[k]))
    require(len(set(reply["split"])) == 2 and reply["left"] != reply["right"])
    for name in ("left", "right"):
        item = reply[name]
        exact(item, ("weights", "threshold", "until"))
        compile_patch(dict(item, gate=[-1] * 6))
        require(all(abs(x) <= 32 for x in item["weights"]))
    return reply


def panel(lines):
    raw = max(lines, key=lambda r: score(r[1], None))
    return [raw[1], raw[2], sum(not any(row[2]) for row in lines)]


def run(records, author):
    lab = Training(records)
    patterns = lru_cache(maxsize=16)(lab.patterns)
    grid = iter(controls())
    arms = ("fixed", "revised", "nonai", "fixed_own", "revised_own")
    parents = dict.fromkeys(arms, "multi")
    method = dict(order=None, split=list(FIXED_SPLIT), focus="missed")
    fixed = method
    decisions, history = [], []
    calls = 0
    for g in range(1, 5):
        pair = ("fixed", "revised")
        shared = dict(generation=g, profiles={a: patterns(parents[a]) for a in pair},
                      current={a: lab.policies[parents[a]] for a in pair}, baseline=lab.baseline.counts,
                      history=history, default_weights=DEFAULT)
        sides = ("seed",) if g == 1 else pair if g % 2 == 0 else pair[::-1]
        answers = {}
        for side in sides:
            tag = str(g) + side[0]
            message = dict(shared, method=method if side == "revised" else fixed,
                           path="revised" if side == "revised" else "fixed")
            prompt = json.dumps(message, sort_keys=True, separators=(",", ":"))
            require(len(prompt.encode()) + len(SYSTEM.encode()) <= 19500)
            receipt = author(tag, calls, prompt)
            require(digest(prompt) == receipt["request"] and receipt["usage"]["calls"] == 1)
            calls += 1
            try:
                answers[side] = valid(receipt["output"])
            except (KeyError, TypeError, ValueError):
                pass
        accepted = len(answers) == len(sides)
        pool = {}
        if accepted:
            for side in sorted(sides):
                for index, field in enumerate(("left", "right")):
                    pool[f"{g}{side[0]}{index}"] = answers[side][field]
        alternatives = {f"{g}c{i}": next(grid) for i in range(len(pool))}
        step = dict(generation=g, accepted=accepted, method=method, parents=parents, shared=digest(shared),
                    pool=pool, controls=alternatives, chosen={}, audit={})
        for arm in (*arms, "same_parent", "fixed_split", "fixed_order"):
            old = parents.get(arm, parents["revised"])
            offers = alternatives if arm == "nonai" else pool
            if arm.endswith("_own") and g > 1:
                offers = {k: v for k, v in pool.items() if k[1] == arm[0]}
            split = method["split"] if arm.startswith("revised") or arm == "fixed_order" else fixed["split"]
            order = method["order"] if arm.startswith("revised") or arm == "fixed_split" else None
            chosen, audit = lab.select(old, offers, split, order, first=g == 1)
            step["chosen"][arm] = chosen
            step["audit"][arm] = audit
        decisions.append(step)
        parents = {arm: step["chosen"][arm] for arm in arms}
        if accepted:
            for i, (key, proposal) in enumerate(pool.items()):
                history.append([key, proposal, *[panel(step["audit"][arm][4*i:4*i+4]) for arm in pair]])
            response = answers["seed" if g == 1 else "revised"]
            method = {k: response[k] for k in fixed}
    return dict(calls=calls, system=digest(SYSTEM), metrics=list(METRICS), steps=decisions,
                policies=lab.policies, development={k: v.report(lab.baseline) for k, v in lab.parents.items()})
