"""Matched second-review acquisition. Only selected and dated labels reach the online learner."""
from __future__ import annotations

from collections import Counter, defaultdict
import json

from dynamic_immunity.control.model import digest, exact, require
from dynamic_immunity.immune.acquisition import FORMAT, METRICS, ORDER, Learner, Pool, validate
from dynamic_immunity.immune.hourly import HOUR
from dynamic_immunity.immune.schedule import FIELDS

DEFAULT = dict(format=FORMAT, projection=[0, 1, 3, 5, 6, 7, 13, 15], detail=[0, 1, 3, 4, 7, 8],
               minimum=2, days=7, weights=[2, 5, 1, 1, 0, 0, 2, 0, 0, 0], margin=0)
CONTROLS = dict(base=None, last="last", risk=DEFAULT,
                contrast=dict(DEFAULT, weights=[0, 0, 5, 2, 1, 4, 0, 0, 0, 0]))


def choose(record, policy):
    """Expose the label only after the second decision. The clock cannot jump to the end of the trace."""
    learner = Learner(policy) if type(policy) is dict else None
    for start, first, offers, _ in record["rounds"]:
        at = start + HOUR
        second = None
        if learner is not None:
            pool = Pool(tuple(first[0]), tuple(tuple(o[0]) for o in offers), len(offers))
            item = learner.select(pool, at)
            if item is not None:
                second = next(o for o in offers if o[0][0] == item[0])
        elif offers:
            second = offers[-1 if policy == "last" else 0]
        for row in (first, second):
            if row is None:
                continue
            obs, issued, _, grade, _ = row
            if learner is not None and grade != 2:
                learner.submit(tuple(obs), issued, issued + HOUR, grade)
            yield row, row is first


def paired(records, policy, *, training=False):
    picked, warnings, anchors, first, warn_first = {}, {}, {}, {}, {}
    support = Counter(ties=0, distinct=0)
    for record in records:
        key = record["key"]
        for row, locked in choose(record, policy):
            (i, bits, detail), issued, actor, grade, follow = row
            if training and issued + HOUR >= record["end"]:
                continue
            if locked:
                anchors[key, i] = issued
            picked[key, i] = (issued, actor, grade, bits, detail)
            if grade == 1:
                first.setdefault((key, actor), issued)
                if follow is not None:
                    j, t, y = follow
                    if training and t + HOUR >= record["end"]:
                        continue
                    warnings[key, j] = t, y
                    if y == 1:
                        who = key, actor
                        warn_first[who] = min(warn_first.get(who, t), t)
    for r in records:
        for start, _, offers, ties in r["rounds"]:
            if training and start + HOUR * 2 >= r["end"]:
                continue
            support["ties"] += int(ties > 1)
            support["distinct"] += int(len(offers) > 1)
    return dict(picked=picked, alerts=warnings, anchors=anchors, first=first, warn_first=warn_first, support=support)


def shifts(a, b):
    common = a.keys() & b.keys()
    return dict(gain=len(a.keys() - b.keys()), lost=len(b.keys() - a.keys()),
                earlier=sum(a[k] < b[k] for k in common), later=sum(a[k] > b[k] for k in common))


def mixed(values):
    old, new = defaultdict(set), defaultdict(set)
    for _, _, y, bits, order in values:
        old[bits].add(y)
        new[bits, order].add(y)
    def count(table, index):
        return sum(y == 1 and 0 in table[index(bits, order)] for _, _, y, bits, order in values)
    return [count(old, lambda b, o: b), count(new, lambda b, o: (b, o))]


def compare(current, prior):
    a, b = current["picked"], prior["picked"]
    require(current["anchors"] == prior["anchors"] and len(a) == len(b))
    require(Counter(x[0] for x in a.values()) == Counter(x[0] for x in b.values()))
    picked = lambda d: {k for k, t in d.items() if t[2] == 1}
    aa, bb = picked(a), picked(b)
    c, d = current["alerts"], prior["alerts"]
    marks = lambda h, y: {k for k, t in h.items() if t[1] == y}
    return dict(changed=len(a.keys() - b.keys()), gain=len(aa - bb), lost=len(bb - aa),
                primary_gain=len(marks(c, 1) - marks(d, 1)), primary_lost=len(marks(d, 1) - marks(c, 1)),
                new_normal=len(marks(c, 0) - marks(d, 0)), removed_normal=len(marks(d, 0) - marks(c, 0)),
                new_unknown=len(marks(c, 2) - marks(d, 2)), subjects=shifts(current["first"], prior["first"]),
                warning_subjects=shifts(current["warn_first"], prior["warn_first"]))


def report(current, baseline):
    picks, alerts = current["picked"], current["alerts"]
    return dict(reviews=len(picks), protected=len(current["anchors"]), choices=dict(current["support"]),
                grades=[sum(x[2] == y for x in picks.values()) for y in (1, 0, 2)],
                warnings=[sum(x[1] == y for x in alerts.values()) for y in (1, 0, 2)],
                collisions=mixed(picks.values()), change=compare(current, baseline),
                dispatch=digest(sorted((k, i, v[0]) for (k, i), v in picks.items())),
                primary=digest(sorted((k, i, *v) for (k, i), v in alerts.items())),
                earliest=digest(sorted(current["first"].items())), warning_time=digest(sorted(current["warn_first"].items())))


def preflight(records):
    first = paired(records, None, training=True)
    ref = report(first, first)
    gate = ref["choices"]["distinct"] >= 2 and all(ref["grades"][:2]) and ref["collisions"][0] > 0
    return {"eligible": bool(gate), "baseline": ref}


SYSTEM = """Design a bounded offline learning rule to allocate the SECOND of two reviews in an hour.
The first review and both issue times are fixed. Only cases tied at the exact highest original
score can change. A new sample can displace a true finding and later cause a true follow-up to
disappear. Preserve every prior true review and timely alert. Avoid new normal warnings.
Choose a grouping of original observed fields, a refinement using the ordered observations,
a minimum count and a history lifetime. Each arm learns anew on each stream, from only the two
reviews it actually chose in previous hours, with one hour delay. No feedback at or after a
decision is available to it. We are trying to acquire genuine contrasts to teach future decisions.
It is not enough to acquire more different cases if actual risk detection or safety deteriorates.
You only see anonymous aggregate development results. No executable code or text. Output JSON.

Each tied row is bucketed by equality on your selected projection and subdivided by detail.
The 10 metrics are in the order supplied. risk is the percent of earlier risky reviews in the
bucket (Laplace smoothed, neutral 50 below minimum). local_risk is the same for its subdivision
(back off to risk below minimum). difference is absolute percent gap. Remaining metrics are
0 or 100. conflict means a supported bucket with both verdicts, new_variant means an unseen
subdivision in a supported bucket, opposed means a supported subdivision votes differently
from its parent, confirmed means a supported subdivision with positive and no negative reviews,
novel means no bucket history at all. burst and changed_peer use only observed activity.
A higher dot product wins only if the best score exceeds the default's score plus margin.
Keep the first choice when evidence is weak. Candidates with identical inputs cannot be ranked.
Choose sorted unique projection (2..8 indices 0..15), detail (1..6 indices 0..11), minimum
1..12, days 1..30. Rank via exactly 10 integer weights (-16..16) and margin 0..3200.
Frozen and adaptive learners share your new weights and margin every generation. Frozen uses
the first grouping, refinement, minimum and days. Adaptive uses your newly designed learner.
Consider prior displacement errors on both domains before proposing the next learning rule.
history contains prior proposals, positive outcomes and, if available, arrays of error counts.
Missing entries are unobserved. Keep the rules meaningful without depending on domain identity."""


def schema():
    def number(a, b):
        return dict(type="integer", minimum=a, maximum=b)

    def vector(lo, hi, a, b):
        return dict(type="array", minItems=lo, maxItems=hi, items=number(a, b))

    fields = dict(projection=vector(2, 8, 0, 15), detail=vector(1, 6, 0, 11), minimum=number(1, 12),
                  days=number(1, 30), weights=vector(10, 10, -16, 16), margin=number(0, 3200))
    obj = dict(type="object", properties=fields, required=list(fields), additionalProperties=False)
    return {"format": dict(type="json_schema", strict=True, name="learning", schema=obj)}


def unpack(receipt):
    value = receipt["output"]
    exact(value, ("projection", "detail", "minimum", "days", "weights", "margin"))
    return validate(dict(value, format=FORMAT))


def feedback(report, show):
    d = report["change"]
    r = [d["changed"], d["gain"], d["primary_gain"], d["subjects"]["gain"], d["warning_subjects"]["earlier"]]
    failures = [d["lost"], d["primary_lost"], d["new_normal"], d["subjects"]["lost"],
                d["subjects"]["later"], d["warning_subjects"]["lost"], d["warning_subjects"]["later"]]
    return dict(outcomes=r, errors=failures if show else None, collisions=report["collisions"])


def message(g, inputs, history):
    data = dict(generation=g, projection_fields=FIELDS, detail_fields=ORDER, metrics=METRICS,
                outcomes="changed reviews, new risk rows, new true primary alerts, new risk subjects, earlier first alerts",
                errors="lost risks, lost alerts, new false alerts, lost risk subjects, later risk, lost warned subjects, later alert",
                collisions="reviewed risk rows identical to a reviewed normal on 16 original then 28 total bits",
                domains=inputs, history=history)
    value = json.dumps(data, sort_keys=True, separators=(",", ":"))
    require(len(SYSTEM.encode()) + len(value.encode()) <= 19500)
    return value


def run(domains, author):
    require(len(domains) == 2)
    initial = [preflight(rows) for rows in domains]
    policies = dict(CONTROLS)
    steps, calls, first = [], 0, None
    prior = {"seen": [], "blind": []}
    baseline = [paired(rows, None, training=True) for rows in domains]
    inputs = [{k: group["baseline"][k] for k in ("reviews", "choices", "grades", "warnings", "collisions")}
              for group in initial]
    labels = ("fixed", "revised", "blind_fixed", "blind", "same_parent", "group_locked", "window_locked")
    previous = dict.fromkeys(labels, "base")
    results = {"base": [g["baseline"] for g in initial]}

    def save(policy):
        key = digest(policy)[:16]
        require(policies.setdefault(key, policy) == policy)
        return key

    def evaluate(key):
        if key not in results:
            results[key] = [report(paired(rows, policies[key], training=True), ref)
                            for rows, ref in zip(domains, baseline, strict=True)]
        return results[key]

    ready = all(v["eligible"] for v in initial)
    for g in range(1, 5):
        order = ("seen",) if g == 1 else ("blind", "seen") if g % 2 else ("seen", "blind")
        accepted = {}
        if ready:
            for name in order:
                prompt = message(g, inputs, prior[name])
                reply = author(str(g) + name[0], calls, prompt)
                require(reply["request"] == digest(prompt) and reply["usage"]["calls"] == 1)
                calls += 1
                try:
                    accepted[name] = unpack(reply)
                except (ValueError, TypeError, KeyError):
                    pass
        before, chosen = dict(previous), dict(previous)
        valid = len(accepted) == len(order)
        if valid:
            seen = accepted["seen"]
            blind = accepted.get("blind", seen)
            if first is None:
                first = seen
            previous_method = policies[previous["revised"]] or first
            for name in labels:
                policy = dict(blind if name.startswith("blind") else seen)
                if name in ("fixed", "blind_fixed", "same_parent"):
                    method = previous_method if name == "same_parent" else first
                    policy.update(weights=policy["weights"], margin=policy["margin"],
                                  **{k: method[k] for k in ("projection", "detail", "days", "minimum")})
                elif name == "group_locked":
                    policy.update(projection=first["projection"], detail=first["detail"])
                elif name == "window_locked":
                    policy.update(days=first["days"], minimum=first["minimum"])
                chosen[name] = save(policy)
            for label, a, b in (("seen", "fixed", "revised"), ("blind", "blind_fixed", "blind")):
                show = label == "seen"
                prior[label].append(dict(proposal=accepted.get(label, seen),
                                         fixed=[feedback(r, show) for r in evaluate(chosen[a])],
                                         revised=[feedback(r, show) for r in evaluate(chosen[b])]))
        steps.append(dict(generation=g, accepted=valid, parents=before, chosen=chosen))
        previous = chosen
        if not valid:
            ready = False
    for key in policies:
        evaluate(key)
    return dict(system=digest(SYSTEM), inputs=inputs, steps=steps, calls=calls, policies=policies, development=results)
