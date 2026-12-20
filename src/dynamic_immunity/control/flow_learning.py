"""Fit local, additive review candidates. No service, deployment, provider or network access."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from . import flow_evidence as evidence, flow_review as flow
from .model import digest, exact, parse, require
from ..immune.event_review import MAX_STAGES, Policy, compile_signal
from ..immune.transfer_support import SupportStudy

MAX_HISTORIES = 32
MAX_CASES = 8192


def _examples(histories, now):
    require(2 <= len(histories) <= MAX_HISTORIES)
    incumbent = flow.study()
    used = set()
    counts = Counter(recordings=len(histories), reviewed=0, pending=0, incumbent=0, training=0, normal=0)
    cases = []
    for group, (path, feedback) in enumerate(histories):
        answers = evidence.read_feedback(feedback, now)
        timeline = evidence.Timeline()
        reviewed = []

        def resolve(trigger):
            return answers.get(trigger.ticket)

        for _, features, hits in timeline.windows(flow.read_rows(path, now), resolve):
            for actor, hit in hits.items():
                if not hit.picked:
                    continue
                response = answers.pop(hit.ticket, None)
                if response is None:
                    continue
                # Reject repeated reviewed events even when another file adds
                # a prefix and therefore has different line-based tickets.
                key = digest([hit.closed, hit.category, hit.shape])
                require(key not in used and len(used) < MAX_CASES)
                used.add(key)
                counts["reviewed"] += 1
                if incumbent(features[actor])[-1]:
                    counts["incumbent"] += 1
                    continue
                reviewed.append((response[0], actor, int(response[1] == "incident"), hit.counts))
        require(timeline.lines and not answers)
        for ready, actor, incident, values in reviewed:
            if ready >= timeline.last:
                counts["pending"] += 1
                continue
            cases.append((group, actor, incident, values))
            counts["training"] += 1
            counts["normal"] += 1 - incident
    require(len({record for record, *_ in cases}) >= 2 and 0 < counts["normal"] < len(cases))
    return cases, dict(counts)


def _increment(cases, prior, addition):
    """Describe the chosen rule without counting earlier detections as new evidence."""
    previous = Policy(prior)
    measure = compile_signal(addition["code"])
    counts = {value: Counter() for value in addition["cells"]}
    for group, actor, incident, values in cases:
        value = measure(values)
        if value in counts:
            require(incident)
            if not previous(values):
                counts[value][group, actor] += 1
    total = supported = unsupported = 0
    for owners in counts.values():
        gain = sum(owners.values())
        total += gain
        if len(owners) >= 3 and len({group for group, _ in owners}) >= 2:
            supported += gain
        else:
            unsupported += 1
    return dict(gain=total, supported_without_prior=supported, cells_needing_prior=unsupported)


def learn(histories, programs, now):
    """Report support gaps, vetoes and an offline policy for a separate, later evaluation."""
    with Path(programs).open("rb") as stream:
        rounds = parse(stream.read(65537))
    require(type(rounds) is list and 1 <= len(rounds) <= MAX_STAGES)
    for step in rounds:
        exact(step, ("signals", "rank"))
        require(type(step["signals"]) is list and 1 <= len(step["signals"]) <= SupportStudy.max_offers)
        require(all(type(code) is str and 0 < len(code) <= 1600 for code in step["signals"]))
        require(type(step["rank"]) is str and 0 < len(step["rank"]) <= 1600)
    cases, counts = _examples(histories, now)
    study = SupportStudy(cases)
    counts["confirmed"] = len(study.base)
    counts["confirmed_normal"] = sum(1 - cases[i][2] for i in study.base)
    results = []
    policy = []
    for step in rounds:
        prior = policy
        policy, index, reports = study.select(step["signals"], policy, step["rank"])
        evidence = _increment(cases, prior, policy[-1]) if index is not None else None
        results.append(dict(chosen=index, reports=reports, policy_digest=digest(policy), increment=evidence))
    Policy(policy)
    return dict(mode="offline_flow_learning", policy_changed=False, counts=counts, rounds=results,
                incumbent_profile=flow.TRIAL_SHA256, programs=digest(rounds), proposal=policy,
                proposal_digest=digest(policy))
