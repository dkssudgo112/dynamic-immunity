"""Build an operation-specific baseline and candidate from independently adjudicated evidence."""
from __future__ import annotations

from collections import Counter

from ..control.model import HEX, digest, exact, require
from ..immune.program import Invalid
from . import adapter, bridge
from . import discovery as d

FORMAT = "di.adapter.v1"
MAX_RULES = 24


def split(rows):
    """Leave the newest principal per operation/outcome out of discovery, synthesis and repairs."""
    keys = {(r["target"], r["label"]) for r in rows}
    held = {next(r["actor"] for r in reversed(rows) if (r["target"], r["label"]) == k) for k in keys}
    train = [r for r in rows if r["actor"] not in held]
    for target, label in keys:
        owners = {r["actor"] for r in train if r["target"] == target and r["label"] == label}
        require(len(owners) >= 2, "need two training principals and a fresh holdout per outcome and operation")
    return train, [r for r in rows if r["actor"] in held]


def attested(mapping, targets, r):
    obs = adapter.decode(mapping, targets, r["event"])
    require(all(obs[k] == r[k] for k in ("actor", "time", "target")), "incorrect adapter output")
    return obs


def signature(mapping, fields, target):
    return digest([target, [[c["path"], c["values"][v - 1] if v else None]
                           for c, v in zip(mapping["columns"], fields)]])


def mask(fields):
    return sum(1 << (i * d.MAX_VALUES + v - 1) for i, v in enumerate(fields) if v)


def _choices(bad, good, learner):
    """The authored learner supplies proposals. Only independently supported positive conditions survive."""
    if learner:
        try:
            constant = bad[0]
            for row in bad + good:
                constant &= row
            result = learner[1].run([v & ~constant for v in bad], [v & ~constant for v in good])
            for value in result.value:
                yield value, learner[0]
        except Invalid:
            pass
    # Derive necessary terms from adjacent normal cases when the authored learner abstains.
    for positive in sorted(set(bad)):
        necessary = 0
        for clean in good:
            difference = positive & ~clean
            if difference.bit_count() == 1:
                necessary |= difference
        yield necessary, "contrast"


def _rules(records, learner):
    positive = [(v, a) for v, a, label in records if label == "incident"]
    bad = [v for v, _ in positive]
    good = [v for v, _, label in records if label == "normal"]
    require(len({a for _, a, label in records if label == "normal"}) >= 2, "missing independent normal use")
    if not bad:
        return []
    unseen = set(bad)
    candidates = {}
    for value, method in _choices(bad, good, learner):
        if value <= 0 or not 2 <= value.bit_count() <= 6 or value in candidates:
            continue
        if any(v & value == value for v in good):
            continue
        if len({owner for v, owner in positive if v & value == value}) < 2:
            continue
        # A normal workflow must witness each individual condition's necessity.
        bits = {1 << i for i in range(value.bit_length()) if value & (1 << i)}
        if not bits <= {value & ~v for v in good}:
            continue
        candidates[value] = method
    chosen = []
    while unseen:
        require(candidates and len(chosen) < MAX_RULES, "insufficient contrast for safe containment")
        best = min(candidates, key=lambda x: (-sum(v & x == x for v in unseen), x.bit_count(), x))
        hits = {v for v in unseen if v & best == best}
        require(hits, "unexplained incident, hold for review")
        chosen.append({"mask": format(best, "x"), "author": candidates.pop(best)})
        unseen -= hits
    return chosen


def build(spec, rows, mapping, revision, prior=None, learner=None, provider=None):
    profile = d.contract(spec)
    adapter.validate(mapping, profile)
    baseline = Counter()
    rules = {}
    for target in profile["targets"]:
        records = []
        for r in rows:
            if r["target"] != target:
                continue
            obs = attested(mapping, profile["targets"], r)
            require(all(obs["fields"]), "training schema changed")
            if r["label"] == "normal":
                baseline[signature(mapping, obs["fields"], target)] += 1
            records.append((mask(obs["fields"]), r["actor"], r["label"]))
        rules[target] = _rules(records, learner)
    candidate = {"format": FORMAT, **profile, "revision": revision, "parent": digest(prior) if prior else "",
                 "mapping": mapping, "normal": dict(baseline), "rules": rules}
    if "interface" in profile:
        candidate["projection"] = bridge.fit(candidate, rows, provider, prior)
    follows(candidate, prior, profile)
    return candidate


def _predicates(policy):
    """Compare conditions by field and value fingerprint even if indices changed in a new vocabulary."""
    predicates = set()
    for target, items in policy["rules"].items():
        for rule in items:
            value = int(rule["mask"], 16)
            terms = []
            for i, col in enumerate(policy["mapping"]["columns"]):
                for v, token in enumerate(col["values"]):
                    if value & (1 << (i * d.MAX_VALUES + v)):
                        terms.append((col["path"], token))
            require(len({path for path, _ in terms}) == len(terms) == value.bit_count())
            predicates.add((target, tuple(sorted(terms))))
    return predicates


def check(policy, profile):
    keys = ("format", *profile.keys(), "revision", "parent", "mapping", "normal", "rules")
    exact(policy, (*keys, "projection") if "interface" in profile else keys)
    require(policy["format"] == FORMAT and all(policy[k] == v for k, v in profile.items()),
            "registration scope mismatch")
    require(type(policy["revision"]) is int and 1 <= policy["revision"] < 2**53)
    require(policy["parent"] == "" or HEX.fullmatch(policy["parent"]))
    adapter.validate(policy["mapping"], profile)
    baseline = policy["normal"]
    require(isinstance(baseline, dict) and 1 <= len(baseline) <= d.LIMIT
            and all(HEX.fullmatch(k) and type(n) is int and 1 <= n <= d.LIMIT for k, n in baseline.items()))
    exact(policy["rules"], policy["targets"])
    require(sum(len(items) for items in policy["rules"].values()) <= MAX_RULES)
    for items in policy["rules"].values():
        require(isinstance(items, list))
        for rule in items:
            exact(rule, ("mask", "author"))
            require(rule["author"] == "contrast" or (isinstance(rule["author"], str)
                    and len(rule["author"]) == 16 and all(c in "0123456789abcdef" for c in rule["author"])))
            bits = rule["mask"]
            require(isinstance(bits, str) and 1 <= len(bits) <= 24 and format(int(bits, 16), "x") == bits
                    and 2 <= int(bits, 16).bit_count() <= 6)
    current = _predicates(policy)
    if "interface" in profile:
        bridge.validate(policy)
    require(len(current) == sum(map(len, policy["rules"].values())))
    return policy


def follows(policy, prior, profile):
    check(policy, profile)
    require(policy["parent"] == (digest(prior) if prior else ""), "wrong parent policy")
    if prior:
        check(prior, profile)
        preserves(policy, prior)


def preserves(policy, prior):
    require(policy["revision"] > prior["revision"], "revision regression")
    require(_predicates(prior) <= _predicates(policy), "cannot remove previously approved conditions")
    require(set(prior["normal"]) <= set(policy["normal"]), "retain previously verified normal patterns")


def restricted(policy, fields, target):
    value = mask(fields)
    rules = [int(rule["mask"], 16) for rule in policy["rules"][target]]
    if 0 in fields and rules:
        unknown = sum(((1 << d.MAX_VALUES) - 1) << (i * d.MAX_VALUES)
                      for i, field in enumerate(fields) if not field)
        require(not any(rule & unknown for rule in rules), "missing or unknown policy field")
    return any(value & rule == rule for rule in rules)


def evaluate(policy, record, actor, target, at, request=None):
    """Pre-operation check. Context is supplied by the authenticated caller, not inferred from a model."""
    require(target in policy["targets"] and type(actor) is str and type(at) is int, "bad operation scope")
    decoded = adapter.decode(policy["mapping"], policy["targets"], record)
    require(decoded["actor"] == actor and decoded["target"] == target and abs(decoded["time"] - at) <= 5,
            "adapter and trusted operation disagree")
    fields = decoded["fields"]
    if request is not None:
        bridge.replay(policy, {"target": target, "request": request}, fields)
    matched = restricted(policy, fields, target)
    normal = policy["normal"].get(signature(policy["mapping"], fields, target), 0)
    return {"decision": "deny" if matched and policy["mode"] == "gate" else "pass",
            "would_deny": matched, "normal_support": normal, "novel": not normal,
            "schema_drift": 0 in fields, "revision": policy["revision"], "target": target}
