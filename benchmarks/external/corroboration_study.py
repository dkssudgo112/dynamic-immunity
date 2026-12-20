"""Learn an additive decision on independently corroborated, previously unalerted events."""
from __future__ import annotations

import json

from dynamic_immunity.control.model import digest, exact, require
from dynamic_immunity.immune.corroboration import FIELDS, FIXED, FOCUS, METRICS, SUPPORT, Study


def nonai():
    return [[0, 1, 2, 3], [5, 6, 8, 13], [0, 1, 8, 16], [2, 3, 6, 14], [0, 3, 5, 15],
            [1, 3, 7, 10], [0, 5, 13, 16], [1, 4, 6, 8], [3, 6, 10, 16], [0, 1, 3, 6, 13],
            [1, 2, 3, 13, 15], [0, 2, 4, 6, 15], [1, 5, 6, 8, 14], [0, 1, 3, 5, 8, 16]]


SYSTEM = """Design numeric evidence projections and revise the learning method for an offline defensive review.
No tools, free text or code. Only anonymous aggregate summaries. All methods keep the exact same two
scheduled reviews per active hour and every existing advisory. One additional opportunity per approved
incident at most. Earlier reviewers mistook equality of missing service fields for confirmation. Action
information may be absent. Only a strictly later event with independently observed behavior can qualify.
One hour after a human review identifies risk, look at the actor's next 24 hours. Existing warnings use
the first subsequent event with the same action. They are protected. An extra opportunity is the first
OTHER event with a prior observed second after activation, corroborated by same peer, recurring peer,
gap <=300s, or two earlier observations within an hour. Prior warning outcomes arrive one hour later.
Propose TWO DIFFERENT compact subsets of 2 to 8 distinct feature indices each, zero-based. Each subset
groups cases by equality on its selected bits. Useful groups are learned from previously missed events.
No risk judgement is taken directly from your answer. Add entirely new true alerts on unseen subjects
and recordings without new normal or unknown alerts. Each generation can retain all older true alerts.
A previous attempt only found support in a subgroup with no observations. Zero new real cases is a veto.
20 bits in order: 0 same peer as approved event, 1 peer seen after activation, 2 same known action as
approved, 3 known action seen after activation, 4 action unavailable, 5 gap <=60s, 6 gap <=300s, 7 gap
<=3600s, 8 two earlier seconds in last hour, 9 three earlier seconds in five minutes, 10 at least three
peers, 11 at least two observations with one peer, 12 same for a known action, 13 within five minutes
of activation, 14 over one hour since activation, 15 earlier confirmed incident on actor, 16 recent
adjudicated primary alert true, 17 recent primary alert false, 18 normal review after activation,
19 previous two nonzero gaps similar. History uses at most the last 12 distinct seconds since activation.
Training also checks a masked view with 2/3/12 off and 4 on. Either view of a normal or unknown is a veto
for that cell. Each new cell needs at least two independent (record,actor) pairs and positives from both
temporal halves across recordings. Duplicating a view does not establish support. A separate fit from
first halves alone must not flag any normal or unknown in the second half. All stages preserve parents.
There are few negatives and one dominant actor. Avoid overgeneralizing to the majority. Keep releases
useful even when action information is missing, or on sparse histories. Avoid relying only on fast bursts.
Both paths share a proposal pool and histories, including non-AI reference comparisons. Profile lists
are [count,20 bit percentages] or [] below 5. Learn from the specified priority and remaining errors.
Return also how to learn NEXT round. Choose focus among missed risks, no_prior without a successful
previous warning, after_hit with one, masked misses or overlap normal cases. Choose support for which
missed positives can teach a cell: all (both views), observed (unmasked only), invariant (0 or 1 or 8),
history (16), cold (not 16), recurring_peer (0 or 1), rapid (6). Negatives in both views cannot be hidden.
Return 15 integer weights -32 to 32 for next round ranking via dot product. Higher wins, zero or lower
abstains. Fixed selection ranks lexicographically by the first four metrics. Each history entry has
indices, then fixed and revised results. Result is [15 metrics, number of future errors, eligible].
Metrics, all for incremental gain: unique actors, masked actors, hits also reproduced on the second
half by fitting earlier data, hits, masked hits, recordings reached, hits outside biggest recording,
hits shared by both views, actors not yet covered by any addition, hits with prior warning confirmed,
hits without a prior confirmed warning, second-half hits, cells added, weakest cell's independent pairs,
cells vetoed by negative history. Large hit counts need not imply breadth. Prefer useful new recovery
across time and behavior, reduce overfit. One conservative and one complementary proposal. Never repeat
a previous feature set. Output only JSON."""


def schema(*, fields=FIELDS, support=SUPPORT, minimum=2):
    def array(low, high, lower, upper):
        return dict(type="array", minItems=low, maxItems=high,
                    items=dict(type="integer", minimum=lower, maximum=upper))
    props = dict(left=array(minimum, 8, 0, len(fields) - 1), right=array(minimum, 8, 0, len(fields) - 1),
                 support=dict(type="string", enum=list(support)), focus=dict(type="string", enum=list(FOCUS)),
                 order=array(15, 15, -32, 32))
    body = dict(type="object", properties=props, required=list(props), additionalProperties=False)
    return {"format": dict(type="json_schema", name="confirmations", strict=True, schema=body)}


def validate(answer, *, fields=FIELDS, support=SUPPORT):
    exact(answer, ("left", "right", "support", "focus", "order"))
    require(answer["support"] in support and answer["focus"] in FOCUS)
    for k in ("left", "right"):
        values = answer[k]
        require(type(values) is list and 2 <= len(values) <= 8)
        require(all(type(x) is int and 0 <= x < len(fields) for x in values) and len(set(values)) == len(values))
    require(set(answer["left"]) != set(answer["right"]))
    order = answer["order"]
    require(type(order) is list and len(order) == len(METRICS))
    require(all(type(x) is int and -32 <= x <= 32 for x in order))
    return answer


def panel(r):
    return [r["values"], r["future_errors"], int(r["eligible"])]


def run(rows, author, *, study=Study, manual_pool=nonai, check=validate, system=SYSTEM):
    lab = study(rows)
    controls = manual_pool()
    _, initial = lab.select("base", {"ref" + str(i): x for i, x in enumerate(controls[:4])}, FIXED)
    history = [[r["features"], panel(r), panel(r)] for r in initial]
    paths = ("fixed", "revised", "nonai", "fixed_own", "revised_own")
    parents = dict.fromkeys(paths, "base")
    method = FIXED
    calls = pos = 0
    stages = []
    for g in range(1, 5):
        profiles = {s: {focus: lab.profile(parents[s], focus) for focus in FOCUS} for s in ("fixed", "revised")}
        shared = dict(stage=g, history=history, profiles=profiles)
        methods = {"fixed": FIXED, "revised": method}
        sides = ("seed",) if g == 1 else ("fixed", "revised") if g % 2 == 0 else ("revised", "fixed")
        answers = {}
        for side in sides:
            path = "fixed" if side == "seed" else side
            active = methods[path]
            message = dict(shared, path=path, method=active, priority=profiles[path][active["focus"]])
            prompt = json.dumps(message, sort_keys=True, separators=(",", ":"))
            require(len(system.encode()) + len(prompt.encode()) <= 19_500)
            receipt = author(str(g) + side[0], calls, prompt)
            require(receipt["request"] == digest(prompt) and receipt["usage"]["calls"] == 1)
            calls += 1
            try:
                answers[side] = check(receipt["output"])
            except (KeyError, ValueError, TypeError):
                pass
        accepted = len(answers) == len(sides)
        pool = {}
        if accepted:
            for side in sorted(sides):
                for i, field in enumerate(("left", "right")):
                    pool[f"{g}{side[0]}{i}"] = sorted(answers[side][field])
        manual = {f"{g}c{i}": controls[pos+i] for i in range(len(pool))}
        pos += len(pool)
        details = {}
        picks = {}
        for arm in (*paths, "same_parent", "fixed_support", "fixed_order"):
            parent = parents.get(arm, parents["revised"])
            offers = manual if arm == "nonai" else pool
            if g > 1 and arm.endswith("_own"):
                offers = {k: v for k, v in pool.items() if k[1] == arm[0]}
            settings = dict(method if arm.startswith("revised") else FIXED)
            if arm == "fixed_support":
                settings["order"] = method["order"]
            if arm == "fixed_order":
                settings["support"] = method["support"]
            choice, reports = lab.select(parent, offers, settings)
            picks[arm] = choice
            details[arm] = [[x["name"], *panel(x)] for x in reports]
        stages.append(dict(generation=g, accepted=accepted, shared=digest(shared), method=method,
                           parents=parents, pool=pool, manual=manual, chosen=picks, audit=details))
        parents = {arm: picks[arm] for arm in paths}
        if accepted:
            for i, values in enumerate(pool.values()):
                history.append([values, details["fixed"][i][1:], details["revised"][i][1:]])
            proposal = answers["seed" if g == 1 else "revised"]
            method = {k: proposal[k] for k in FIXED}
    selected = {"base", *(key for step in stages for key in step["chosen"].values())}
    policies = {k: lab.paths[k][0] for k in sorted(selected)}
    coverage = {k: [sum(m == view for _, m in lab.decisions[k][0]) for view in (0, 1)] for k in sorted(selected)}
    return dict(calls=calls, steps=stages, policies=policies, coverage=coverage,
                fields=list(lab.policy_type.fields), metrics=list(METRICS), system=digest(system))
