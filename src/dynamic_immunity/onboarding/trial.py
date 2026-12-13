"""Independent replay and approval of an adapter, its baseline and its policy as one release."""
from __future__ import annotations

from itertools import product
from math import prod

from ..control import arena, release
from ..control.model import Refused, digest, exact, mac, require, secret
from ..defender import authors
from . import adapter, bridge, discovery, learning


class HeldOutFailure(Refused):
    pass


def good(report):
    return (report["correct"] == report["rows"] and report["normal"] > 0
            and not any(report[k] for k in ("false_positive", "missed", "adapter_errors", "binding_failures")))


def inspect_candidate(spec, rows, learner=None, provider=None, prior=None, revision=1, attempts=2,
                      proposed_mapping=None, reviewer=None):
    profile = discovery.contract(spec)
    ordered = discovery.samples(rows, profile)
    train, holdout = learning.split(ordered)
    mapping, calls = adapter.fit(spec, train, provider, attempts=attempts,
                                 previous=proposed_mapping or (prior["mapping"] if prior else None))
    if "reviewer" in profile and mapping["format"] == "generated":
        require(reviewer is not None, "a second code author is required")
        old = prior and prior["mapping"]
        saved = {**old, **old["review"]} if old and "review" in old else None
        peer, extra = adapter.fit(spec, train, reviewer, attempts=attempts, previous=saved)
        calls += extra
        mapping["review"] = {"author": peer["author"], "code": peer["code"]}
    count_before = len(provider.attempts) if isinstance(provider, authors.Route) else 0
    policy = learning.build(spec, train, mapping, revision, prior, learner, provider)
    if isinstance(provider, authors.Route):
        calls += len(provider.attempts) - count_before
    try:
        adapter.compare(mapping, profile["targets"], ordered)
    except discovery.UNSAFE as exc:
        raise HeldOutFailure("second decoder failed replay") from exc
    result = {"policy": policy, "dataset": digest(ordered),
              "training": arena.replay_adapter(policy, train), "holdout": arena.replay_adapter(policy, holdout)}
    if not good(result["training"]) or not good(result["holdout"]):
        raise HeldOutFailure("candidate failed Arena replay")
    return result, calls


def _steps(mapping, rows):
    program = adapter.compile_adapter(mapping["code"])
    return sum(program.run(discovery.vector(mapping, r["event"]), fuel=2048).steps for r in rows)


def optimization(prior, proposal, rows):
    """Require identical decisions on the entire bounded input space, including unseen categories."""
    old, new = prior["mapping"], proposal["mapping"]
    if (old["format"] != "generated" or new["format"] != "generated" or old["code"] == new["code"]
            or any(new[k] != old[k] for k in ("columns", "actor", "time"))
            or any(prior.get(k) != proposal.get(k) for k in ("rules", "normal", "projection"))):
        return None
    sizes = [len(column["values"]) + 1 for column in old["columns"]]
    if prod(sizes) > 4096:
        return None
    left, right = _steps(old, rows), _steps(new, rows)
    if right >= left:
        return None
    original, challenger = (adapter.compile_adapter(m["code"]) for m in (old, new))
    for vector in product(*(range(n) for n in sizes)):
        if original.run(vector, fuel=2048).value != challenger.run(vector, fuel=2048).value:
            return None
    return {"vectors": prod(sizes), "steps_before": left, "steps_after": right}


def rehearse(spec, policy, rows, provider=None):
    """Compare interpreter cost on identical examples with no authority to change a live deployment."""
    train, _ = learning.split(rows)
    incumbent = policy["mapping"]
    before = arena.replay_adapter(policy, rows)
    if incumbent["format"] != "generated" or not good(before):
        return {"replay": before, "selected": "incumbent", "model_calls": 0}, None
    challenger, calls = adapter.fit(spec, train, provider, factor=True)
    if "review" in incumbent:
        if challenger["author"] == incumbent["review"]["author"]:
            return {"replay": before, "selected": "incumbent", "model_calls": calls}, None
        challenger["review"] = incumbent["review"]
    require(all(incumbent[k] == challenger[k] for k in ("columns", "format", "actor", "time")))
    proposal = dict(policy, mapping=challenger)
    after = arena.replay_adapter(proposal, rows)
    original, revised = _steps(incumbent, rows), _steps(challenger, rows)
    improved = good(after) and after == before and optimization(policy, proposal, rows) is not None
    return {"replay": before, "challenger": after, "model_calls": calls,
            "steps_before": original, "steps_after": revised,
            "selected": "challenger" if improved else "incumbent"}, challenger if improved else None


def _participants(rows, profile, panel_key):
    return {mac(panel_key, [profile["contract"], key, r[key]]) for r in rows for key in ("actor", "id")}


def _covered(policy, panel, report):
    require(good(report), "Arena detected an operation error or policy regression")
    adapter.compare(policy["mapping"], policy["targets"], panel)
    if "interface" in policy:
        for op in policy["interface"]["operations"]:
            require(len({r["actor"] for r in panel if r["request"]["operation"] == op
                         and r["label"] == "normal"}) >= 2, "operation needs independent normal cases")
    for op in policy["targets"]:
        normal = {r["actor"] for r in panel if r["target"] == op and r["label"] == "normal"}
        require(len(normal) >= 2, "need independent normal cases for each operation")
        for rule in policy["rules"][op]:
            bits = int(rule["mask"], 16)
            matched, controls = set(), set()
            for r in panel:
                if r["target"] != op:
                    continue
                mask = learning.mask(discovery.vector(policy["mapping"], r["event"]))
                if r["label"] == "incident" and mask & bits == bits:
                    matched.add(r["actor"])
                if r["label"] == "normal":
                    controls.add(bits & ~mask)
            require(len(matched) >= 2 and all(1 << i in controls for i in range(bits.bit_length()) if bits & (1 << i)),
                    "each branch requires independent positives and near-normal contrasts")


def validate(candidate, spec, training, external, trust, key, now, prior=None):
    """Only the validator reads this fresh external panel. It independently rechecks the training receipt."""
    exact(candidate, ("policy", "dataset", "training", "holdout"))
    profile = discovery.contract(spec)
    require(profile == trust["registration"] and profile["tenant"] == trust["tenant"])
    proposed = candidate["policy"]
    learning.follows(proposed, prior, profile)
    known = discovery.samples(training, profile)
    panel = discovery.samples(external, profile)
    require(digest(known) == candidate["dataset"], "reviewed training set changed")
    train, held = learning.split(known)
    adapter.compare(proposed["mapping"], profile["targets"], held)
    if "interface" in profile:
        expected = bridge.fit(proposed, train)
        require(set(expected) == set(proposed["projection"]) and all(
                {**value, "author": "local"} == expected[op] for op, value in proposed["projection"].items()),
                "unverified request projection")
    # The signer derives selectors and baseline locally. Neither is accepted from model assertions.
    shape = discovery.schema(spec, train)
    require(all(proposed["mapping"][k] == v for k, v in shape.items()), "unapproved field projection")
    if shape["format"] != "generated":
        require(adapter.fit(spec, train)[0] == proposed["mapping"], "incorrect built-in binding")
    normals = {}
    for r in train:
        decoded = learning.attested(proposed["mapping"], profile["targets"], r)
        if r["label"] == "normal":
            sig = learning.signature(proposed["mapping"], decoded["fields"], r["target"])
            normals[sig] = normals.get(sig, 0) + 1
    require(normals == proposed["normal"], "unverified baseline")
    for part, rows in (("training", train), ("holdout", held)):
        grade = arena.replay_adapter(proposed, rows)
        require(good(grade) and grade == candidate[part], "unverified training receipt")
    _covered(proposed, train, candidate["training"])
    panel_key = secret(trust["panel_env"])
    enrolled, evaluated = (_participants(rows, profile, panel_key) for rows in (known, panel))
    require(not enrolled.intersection(evaluated), "independent panel overlaps training")
    after = arena.replay_adapter(proposed, panel)
    _covered(proposed, panel, after)
    before = arena.replay_adapter(prior, panel) if prior else {"correct": 0, "unknown_normal": len(panel)}
    audit = {"dataset": digest(panel), "candidate": digest(candidate), "before": before, "after": after,
             "participants": sorted(enrolled | evaluated), "panel": mac(panel_key, ["panel", profile])}
    if not improves(before, after):
        saving = optimization(prior, proposed, panel) if prior and before == after else None
        require(saving and optimization(prior, proposed, known), "no independent improvement")
        audit["optimization"] = saving
    body = {"policy": proposed, "audit": audit, "issued": int(now), "canary": trust["canary"],
            "expires": int(now) + release.LIFETIME}
    packet = {"body": body, "validation": release.sign("validation", body, key)}
    release.check_validation(packet, trust, now)
    return packet


def improves(before, after):
    return (after["correct"] > before["correct"] or
            (after["correct"] == before["correct"] and after["unknown_normal"] < before["unknown_normal"]))


def check_packet(body, trust):
    profile = trust["registration"]
    policy = learning.check(body["policy"], profile)
    audit = body["audit"]
    if not improves(audit["before"], audit["after"]):
        gain = audit["optimization"]
        require(audit["before"] == audit["after"] and policy["parent"] and
                0 < gain["steps_after"] < gain["steps_before"] and 1 <= gain["vectors"] <= 4096,
                "invalid optimization")
    require(good(audit["after"]), "rejected adapter evaluation")
    require(set(audit["after"]["operations"]) == set(policy["targets"]))


def probe(artifact, rows, config):
    body = artifact["release"]["signed"]["validated"]["body"]
    profile, audit = config["registration"], body["audit"]
    # Sites may pre-stage a new panel without changing the probes for the live version.
    if isinstance(rows, dict):
        rows = rows.get(str(body["policy"]["revision"]))
    key = secret(config["panel_env"])
    require(audit["panel"] == mac(key, ["panel", profile]), "wrong panel identity key")
    rows = discovery.samples(rows, profile)
    require(not _participants(rows, profile, key).intersection(audit["participants"]), "probe panel reused")
    grade = arena.replay_adapter(body["policy"], rows)
    _covered(body["policy"], rows, grade)
    return grade
