"""One common menu, causal ablations of the ranking method and withheld failure reports."""
from __future__ import annotations

import json

from dynamic_immunity.control.model import digest, exact, require
from dynamic_immunity.immune.correction import FIELDS, limits
from dynamic_immunity.immune.selection import METRICS, Selection, validate_method
from correction_replay import frozen as previous


def proposals():
    trial = previous()["trial"]
    return trial["root"], [bits for s in trial["steps"] for source in ("manual", "pool")
                           for bits in s[source].values()]


SYSTEM = """Design a numeric selector for a defensive offline study. No code, text or tools.
We are auditing corrections of supplemental warnings. Primary warnings are protected. Every eligible
correction has at least two independent earlier demonstrations and a later one, with no contradictory
labels or losses across the complete development histories. That alone previously failed to transfer.
A candidate also must be learnable after omitting at least two separate contributing records, evaluated
one omission at a time. Your task is to choose evidence thresholds, priorities and weights to prefer
corrections likely to keep each existing true alert, avoid every new false alert and still correct
errors repeatedly across new sources. High training counts alone can be misleading. Avoid broad cuts
of real alerts. Never assume no evidence is evidence of safety. No external assessments are visible.

The bank is the same for every method. Rows are [id, 16 metric values, remaining change counts per path].
The values characterize the item before any corrections. At selection each path updates the first five,
the replicated row count and the exact repeat count on its remaining errors. The 16 metrics in order:
0 missed risky rows newly alerted, 1 normal rows restored by suppression. Exactly one is positive.
2 changed subjects, 3 records changed, 4 changes in the later half, 5 count of records held out on which
this correction is independently relearned, 6 changed rows on those records, 7 changed rows whose full
observations recur on other records. 8 smallest differing bit count from an opposing example within
the same original region (zero if no opposite), 9 number of features, 10 priority vote (1 if selected
in your vote, else 0), 11 later errors of raw early proposals with this feature set before filtering,
12 true alerts lost by this projection when omitting one record and predicting it, 13 new false alerts
in those omissions, 14 unknown outcomes affected in them, 15 successful corrections in those omissions.
These last five describe sibling conditions of the same projection as well, since cells which failed
on development are removed before this menu. Missing metrics are represented by zero; visible_length
says how many entries from the start are observed. Do not interpret unavailable zeros as measured.
Use newly available failure evidence and past choices to reconsider the method. No action or ID matching
is possible except by voting on the menu. Coverage belongs to development only.

Return a priority vote of 1 to 3 different listed IDs, a minimum of 2..8 for metric 5 and distance
0..4 for metric 8, and exactly 16 signed integer weights (-32..32). Keep weights meaningful even when
the final five metrics are hidden; specify how to react if they are revealed later. The score is their
dot product with the metrics. Nonpositive abstains; highest score wins with ties favoring smaller id.
Select one new useful correction each round, or abstain if unsupported. Fixed and revised receive the
same priority votes. Fixed keeps round one's selector, revised uses your newly authored selector.
A separate no-feedback comparison never sees error reports. Return JSON only."""


def schema():
    integer = lambda a, b: dict(type="integer", minimum=a, maximum=b)
    n = len(METRICS)
    props = dict(votes=dict(type="array", minItems=1, maxItems=3, items=integer(0, 255)),
                 minimum=integer(2, 8), distance=integer(0, 4),
                 weights=dict(type="array", minItems=n, maxItems=n, items=integer(-32, 32)))
    obj = dict(type="object", properties=props, required=list(props), additionalProperties=False)
    return {"format": dict(type="json_schema", strict=True, name="selection", schema=obj)}


def unpack(receipt, available):
    answer = receipt["output"]
    exact(answer, ("votes", "weights", "minimum", "distance"))
    votes = answer["votes"]
    require(type(votes) is list and 1 <= len(votes) <= 3)
    require(all(type(i) is int and i in available for i in votes) and len(votes) == len(set(votes)))
    method = {k: answer[k] for k in ("weights", "minimum", "distance")}
    validate_method(method)
    return method, votes


def message(lab, number, paths, history, visible):
    options = []
    orders = list(paths)
    for i, option in lab.choices.items():
        if len(option.sources) < 2:
            continue
        remaining = [len(option.affected - lab.covered(paths[arm])) for arm in orders]
        if any(remaining):
            options.append([i, lab.feature(i, (), reveal=visible), remaining])
    item = dict(generation=number, paths=orders, history=history, menu=options,
                visible_length=(11, 12, 15, 16)[visible])
    value = json.dumps(item, sort_keys=True, separators=(",", ":"))
    require(len(SYSTEM.encode()) + len(value.encode()) <= 19_500)
    return value, {o[0] for o in options}


def run(rows, author):
    root, bank = proposals()
    lab = Selection(rows, root, bank)
    arms = ("fixed", "revised", "blind", "blind_fixed", "nonai", "robust", "only_add")
    parents = dict.fromkeys(arms, ())
    steps, calls, paths = [], 0, {"seed": ()}
    prior = {"seen": [], "blind": []}
    fixed = None

    def name(path):
        key = "seed" + "".join(f".{i}" for i in path)
        paths[key] = path
        return key

    for g in range(1, 5):
        live = {k: v for k, v in parents.items() if k in ("fixed", "revised", "blind", "blind_fixed")}
        preflight = {k: lab.capacity(v) for k, v in live.items()}
        ready = all(v["options"] >= 2 for v in preflight.values())
        replies = {}
        labels = ("seen",) if g == 1 else ("seen", "blind") if g % 2 == 0 else ("blind", "seen")
        if ready:
            for label in labels:
                visible = g - 1 if label == "seen" else 0
                a, b = ("fixed", "revised") if label == "seen" else ("blind_fixed", "blind")
                view = dict(fixed=live[a], revised=live[b])
                msg, choices = message(lab, g, view, prior[label], visible)
                receipt = author(f"{g}{label[0]}", calls, msg)
                require(receipt["request"] == digest(msg) and receipt["usage"]["calls"] == 1)
                calls += 1
                try:
                    replies[label] = unpack(receipt, choices)
                except (TypeError, KeyError, ValueError):
                    pass
        accepted = len(replies) == len(labels)
        chosen, audit = {}, {}
        if accepted and fixed is None:
            fixed = replies["seen"][0]
        for arm in (*arms, "same_parent", "fixed_support", "fixed_order"):
            parent = parents.get(arm, parents["revised"])
            if not accepted:
                path, report = parent, dict(reason="invalid_pair" if ready else "insufficient_choices")
            else:
                method, votes = replies["blind" if arm.startswith("blind") and g > 1 else "seen"]
                method = dict(method)
                if arm in ("fixed", "blind_fixed", "same_parent", "only_add"):
                    method = fixed
                elif arm == "fixed_support":
                    method.update(minimum=fixed["minimum"], distance=fixed["distance"])
                elif arm == "fixed_order":
                    method.update(weights=fixed["weights"])
                elif arm in ("nonai", "robust"):
                    method, votes = ("volume" if arm == "nonai" else "replication"), []
                path, report = lab.select(parent, method, votes, reveal=0 if arm.startswith("blind") else g - 1,
                                          additions=arm == "only_add")
            chosen[arm], audit[arm] = name(path), report
        steps.append(dict(generation=g, accepted=accepted, preflight=preflight, audit=audit,
                          chosen=chosen, parents={k: name(v) for k, v in parents.items()}))
        if accepted:
            for label in prior:
                method, votes = replies[label if g > 1 else "seen"]
                a, b = ("fixed", "revised") if label == "seen" else ("blind_fixed", "blind")
                prior[label].append(dict(method=method, votes=votes,
                                         decisions=dict(fixed=audit[a], revised=audit[b])))
        parents = {k: paths[chosen[k]] for k in arms}
    return dict(root=root, bank=bank, summary=lab.info, system=digest(SYSTEM), calls=calls, steps=steps,
                metrics=list(METRICS), fields=list(FIELDS),
                policies={k: lab.edits(v) for k, v in paths.items()},
                coverage={k: limits(lab.rows, lab.decisions(v)) for k, v in paths.items()})
