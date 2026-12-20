"""Fit local, additive review candidates. No service, deployment, provider or network access."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from . import flow_evidence as evidence, flow_review as flow
from .model import digest, exact, parse, require
from ..immune.event_review import MAX_STAGES, Policy, compile_signal, confirmed
from ..immune.incremental_support import IncrementalStudy
from ..immune.transfer_support import SupportStudy

MAX_HISTORIES = 32
MAX_CASES = 8192
MAX_FOLLOWUPS = 64


def _examples(histories, now):
    require(2 <= len(histories) <= MAX_HISTORIES)
    incumbent = flow.study()
    used = set()
    counts = Counter(recordings=len(histories), reviewed=0, pending=0, incumbent=0, training=0, normal=0)
    cases = []
    last = -1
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
        last = max(last, timeline.last)
        for ready, actor, incident, values in reviewed:
            if ready >= timeline.last:
                counts["pending"] += 1
                continue
            cases.append((group, actor, incident, values))
            counts["training"] += 1
            counts["normal"] += 1 - incident
    require(len({record for record, *_ in cases}) >= 2 and 0 < counts["normal"] < len(cases))
    return cases, dict(counts), last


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


def _followup(paths, now, cutoff, policy, seen):
    """Count what the frozen rule could see on a later, isolated recording.

    Window labels describe coverage only. Even a positive window cannot
    validate the particular connection that triggered an addition.
    """
    path, feedback, labels = paths
    answers = evidence.read_feedback(feedback, now)
    truth = flow._labels(labels)
    timeline = evidence.Timeline()
    incumbent = flow.study()
    counts = Counter(windows=0, unknown_windows=0, missed_incident_windows=0,
                     missed_with_trigger=0, missed_outside_trigger=0, reviewed_triggers=0,
                     reviewed_incidents=0, unreviewed_triggers=0)
    claims = {kind: Counter(incident=0, normal=0, unknown=0) for kind in ("history", "proposal")}

    def resolve(event):
        return answers.get(event.ticket)

    def rows():
        for row in flow.read_rows(path, now):
            require(row[0] // flow.SPAN > cutoff // flow.SPAN)
            yield row

    for window, features, hits in timeline.windows(rows(), resolve):
        for actor, values in features.items():
            status = truth.pop((window, actor), None)
            hit = hits.get(actor)
            event_status = "unknown"
            if hit and hit.picked:
                key = digest([hit.closed, hit.category, hit.shape])
                require(key not in seen and len(seen) < flow.MAX_LABELS)
                seen.add(key)
                answer = answers.pop(hit.ticket, None)
                if answer:
                    event_status = answer[1]
                    require(not (status == "normal" and event_status == "incident"))
            counts["windows"] += 1
            counts["unknown_windows"] += status is None
            if incumbent(values)[-1]:
                continue
            if status == "incident":
                counts["missed_incident_windows"] += 1
                counts["missed_with_trigger" if hit else "missed_outside_trigger"] += 1
            if not hit:
                continue
            counts["reviewed_triggers" if event_status != "unknown" else "unreviewed_triggers"] += 1
            counts["reviewed_incidents"] += event_status == "incident"
            if policy(hit.counts):
                claims["history" if confirmed(hit.counts) else "proposal"][event_status] += 1
    require(counts["windows"] and not truth and not answers)
    return dict(counts=dict(counts), **claims)


def _check_later(recordings, now, cutoff, policy):
    require(1 <= len(recordings) <= MAX_FOLLOWUPS)
    identities = [Path(path).stat() for path, _, _ in recordings]
    require(len({(s.st_dev, s.st_ino) for s in identities}) == len(recordings))
    seen = set()
    rows = [_followup(source, now, cutoff, policy, seen) for source in recordings]
    totals = {}
    for key in ("counts", "history", "proposal"):
        combined = Counter()
        for row in rows:
            combined.update(row[key])
        totals[key] = dict(combined)
    counts, history, proposal = (totals[k] for k in ("counts", "history", "proposal"))
    state = ("normal_alert" if history["normal"] or proposal["normal"]
             else "unreviewed" if history["unknown"] or proposal["unknown"]
             else "no_incident_opportunity" if not counts["missed_with_trigger"]
             else "no_confirmed_gain" if not proposal["incident"]
             else "independent_validation_required")
    return dict(recordings=rows, totals=totals, state=state)


def learn(histories, programs, now, *, independent_gains=False, check_later=None):
    """Report support gaps, vetoes and an offline policy for a separate, later evaluation."""
    with Path(programs).open("rb") as stream:
        rounds = parse(stream.read(65537))
    require(type(rounds) is list and 1 <= len(rounds) <= MAX_STAGES)
    for step in rounds:
        exact(step, ("signals", "rank"))
        require(type(step["signals"]) is list and 1 <= len(step["signals"]) <= SupportStudy.max_offers)
        require(all(type(code) is str and 0 < len(code) <= 1600 for code in step["signals"]))
        require(type(step["rank"]) is str and 0 < len(step["rank"]) <= 1600)
    cases, counts, cutoff = _examples(histories, now)
    require(type(independent_gains) is bool)
    study = IncrementalStudy(cases) if independent_gains else SupportStudy(cases)
    counts["confirmed"] = len(study.base)
    counts["confirmed_normal"] = sum(1 - cases[i][2] for i in study.base)
    results = []
    policy = []
    for step in rounds:
        prior = policy
        policy, index, reports = study.select(step["signals"], policy, step["rank"])
        evidence = _increment(cases, prior, policy[-1]) if index is not None else None
        if independent_gains and evidence is not None:
            require(evidence["cells_needing_prior"] == 0)
            require(evidence["supported_without_prior"] == reports[index]["values"]["gain"])
        results.append(dict(chosen=index, reports=reports, policy_digest=digest(policy), increment=evidence))
    frozen = Policy(policy)
    result = dict(mode="offline_flow_learning", policy_changed=False, counts=counts, rounds=results,
                  incumbent_profile=flow.TRIAL_SHA256, programs=digest(rounds), proposal=policy,
                  proposal_digest=digest(policy))
    if independent_gains:
        result["independent_gains"] = True
    if check_later is not None:
        result["later"] = _check_later(check_later, now, cutoff, frozen)
    return result
