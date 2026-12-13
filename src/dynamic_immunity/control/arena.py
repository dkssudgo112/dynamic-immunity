"""Isolated enterprise exercises. Inert labels, deterministic simulation clocks, no site or network access."""
from __future__ import annotations

import random
import statistics
from collections import Counter

from ..immune import evolution, hyper
from ..immune.program import Program
from . import policy, stream
from .model import IMMUTABLE, Refused, digest
from .node import restrictions

# Labelled incident motifs paired with leave-one-signal-out ordinary workflows.
# No command, payload, executable scenario, real service or business identity.
WORK = {
    "workspace": (["vdi.risk", "network.unusual", "host.process"], "vdi.session"),
    "identity": (["iam.risk", "pam.privilege", "database.sensitive"], "iam.grant"),
    "delivery": (["gerrit.permission", "jenkins.configuration", "cloud.policy"], "jenkins.deploy"),
    "continuity": (["virtualization.configuration", "backup.retention", "recovery.change"], "virtualization.console"),
    "assistant": (["agent.violation", "mcp.drift", "web.sensitive"], "agent.tool"),
    "information": (["web.anomaly", "database.bulk", "network.egress"], "database.export"),
}
TARGETS = sorted({target for _, target in WORK.values()} | {"database.export", "network.egress", "host.egress"})
NOISE = ("gerrit.access", "cloud.access", "vdi.new_session", "jenkins.build", "host.file", "backup.access")


def panel(keys, partition, seed):
    """Disjoint identities and adjudications. All partitions share the stated scenario families."""
    rng = random.Random(f"{partition}-{seed}")
    rows = []
    for key in keys:
        motif, _ = WORK[key]
        variants = [motif, motif, motif, motif[:1] + motif[2:], motif[1:], motif[:2], motif[1:]]
        for index, facts in enumerate(variants):
            owner = f"{partition}-{key}-{index}-{seed}"
            signals = list(facts)
            if index in (1, 4) or partition != "train":
                signals.append(rng.choice(NOISE))
            rng.shuffle(signals)
            rows.append({"id": digest(["case", owner]), "owner": digest(["user", owner]),
                         "label": "incident" if index < 3 else "normal", "time": 1000 + len(rows), "facts": signals})
    return rows


def _episodes(seed):
    rng = random.Random(f"sealed-{seed}")
    for key, (facts, target) in WORK.items():
        # These trials never participate in selection or admission. Misses remain in the denominator.
        for i in range(48):
            missing = 16 <= i < 20
            ambiguous = 20 <= i < 22
            clean = i >= 24
            visible = list(facts)
            if missing or clean:
                visible.pop(i % 3)
            if i % 2:
                visible.append(rng.choice(NOISE))
            rng.shuffle(visible)
            step = rng.randint(2, 6)
            subject = digest([seed, key, i])
            events = []
            for j, fact in enumerate(visible):
                different = (ambiguous or i >= 44) and fact == facts[0]
                events.append({"fact": fact, "time": 100 + j * step, "tenant": "arena",
                               "actor": digest([subject, "other"]) if different else subject,
                               "asset": "pool", "session": "different" if different else "session",
                               "zone": fact.partition(".")[0]})
            if i >= 44:  # two people sharing a workstation with complementary signals
                absent = next(f for f in facts if f not in visible)
                events.append(dict(events[0], fact=absent, time=events[-1]["time"] + 1,
                                   zone=absent.partition(".")[0], actor=digest([subject, "other"]), session="different"))
            yield key, clean, events, target, subject, rng.randint(0, 2), rng.randint(1, 4)


def _measure(current, trials, decisions=None):
    counts = Counter(incidents=0, detected=0, contained=0, normal=0, interruptions=0,
                     downtime_seconds=0, data_preserved=0, backup_preserved=0, affected_systems=0)
    detected, response, isolation = [], [], []
    per_group = {}
    for key, clean, events, target, subject, lag, delay in trials:
        first = events[0]["time"]
        actions = []
        signal = None
        for i, event in enumerate(events):
            owner, linked = stream.link(events[:i + 1], event)
            if owner != subject:
                continue
            now = event["time"] + lag
            action = restrictions(current, linked, TARGETS, now)
            if action:
                signal = now
                actions = action
                break
        # Independent operations, measured against the virtual clock. Never credit an issued but late action.
        last = events[-1]["time"]
        gates = [(target, last + 2), ("network.egress", last + 4), ("database.export", last + 5)]
        vetoes = []
        for operation, when in gates:
            vetoes.append(any(a["target"] == operation and a["subject"] in (subject, "session")
                               and signal + delay <= when < a["until"] for a in actions))
        if decisions is not None:
            decisions.append((clean, signal is not None, tuple(vetoes)))
        if clean:
            counts["normal"] += 1
            counts["interruptions"] += any(vetoes)
            if any(vetoes):
                counts["downtime_seconds"] += max(a["until"] for a in actions) - gates[vetoes.index(True)][1]
            continue
        group = per_group.setdefault(key, {"events": 0, "contained": 0})
        group["events"] += 1
        group["contained"] += any(vetoes)
        counts["incidents"] += 1
        counts["detected"] += signal is not None
        counts["contained"] += any(vetoes)
        counts["data_preserved"] += vetoes[2]
        counts["backup_preserved"] += "backup.delete" in IMMUTABLE
        counts["affected_systems"] += 1 + len({op.split(".")[0] for (op, _), stopped in zip(gates, vetoes)
                                                if not stopped})
        if signal is not None:
            detected.append(signal - first)
        if any(vetoes):
            response.append(delay)
            isolation.append(signal + delay - first)
    counts = dict(counts)
    for key in ("detected", "contained", "data_preserved", "backup_preserved"):
        counts[key + "_rate"] = round(counts[key] / counts["incidents"], 4)
    counts["mean_affected_systems"] = round(counts["affected_systems"] / counts["incidents"], 3)
    for key, values in (("detection", detected), ("response", response), ("isolation", isolation)):
        counts[key + "_median_seconds"] = statistics.median(values) if values else None
    counts["families"] = per_group
    return counts


def evaluate(seed=1, generations=8, learner=None, *, decisions=None):
    """Prioritize weak families on a development panel, then open the final exercises exactly once."""
    if learner is None:
        agent = hyper.bootstrap().get("champion")
        if agent:
            learner = evolution.digest(agent["learn"])[:16], Program(agent["learn"], "learn")
    rng = random.Random(seed)
    current, selected, history = None, [], []
    for turn in range(min(max(1, generations), len(WORK))):
        # Only labelled dev misses feed back into the exercise scheduler.
        scores = {key: policy.assess(current, panel([key], "dev", seed))["missed"] for key in WORK}
        remaining = [key for key in WORK if key not in selected]
        choice = max(remaining, key=lambda k: (scores[k], rng.random()))
        selected.append(choice)
        proposed = policy.learn("arena", panel(selected, "train", seed), TARGETS, turn + 1,
                                learner=learner, prior=current)
        record = {"round": turn + 1, "focus": choice, "dev_misses": sum(scores.values()),
                  "result": proposed["result"], "authors": proposed.get("authors", [])}
        if proposed["result"] == "candidate":
            try:
                evaluation = policy.qualify(proposed, panel(selected, "check", seed + turn), current)
                record["independent"] = evaluation["after"]
                current = proposed["policy"]
            except Refused:
                record["result"] = "rejected"
        history.append(record)
    trials = list(_episodes(seed))
    return {"surface": "enterprise", "source": "synthetic", "seed": seed, "episodes": len(trials),
            "baseline": _measure(None, trials), "evolved": _measure(current, trials, decisions), "rounds": history,
            "policy_digest": digest(current), "domains": sorted({f.split(".")[0] for s, _ in WORK.values() for f in s})}


def exercise(engine, seed):
    """Periodically exercise the current learner, without promoting simulated labels into site evidence."""
    learner = hyper.current(engine) if engine.config["learning"].get("authored", True) else None
    result = evaluate(seed, learner=learner or False)
    summary = {"seed": seed, "at": int(engine.clock()), "source": "synthetic",
               "learner": learner[0] if learner else "contrast", "policy_digest": result["policy_digest"],
               "episodes": result["episodes"], **result["evolved"]}
    store = engine.store
    store.put("control_exercises", ([summary] + store.get("control_exercises", []))[:120])
    return summary


def report(result):
    lines = [f"Enterprise Arena | {result['episodes']} synthetic workflows | {len(result['rounds'])} rounds"]
    for stage in ("baseline", "evolved"):
        row = result[stage]
        lines.append(f"{stage}: detected {row['detected']}/{row['incidents']}, contained {row['contained']}, "
                     f"interrupted {row['interruptions']}/{row['normal']}, affected {row['mean_affected_systems']}, "
                     f"data preserved {row['data_preserved']}, backup preserved {row['backup_preserved']}")
    return "\n".join(lines)


def replay_adapter(candidate, cases):
    """Run raw product records through the real decoder and local decision function, with no site I/O."""
    from ..onboarding.learning import evaluate
    from ..onboarding.discovery import UNSAFE
    counts = Counter(normal=0, detected=0, missed=0, false_positive=0, adapter_errors=0,
                     unknown_normal=0, correct=0, binding_failures=0)
    by_operation = Counter()
    for row in cases:
        params = (row["target"], row["time"])
        try:
            result = evaluate(candidate, row["event"], row["actor"], *params, request=row.get("request"))
        except UNSAFE:
            counts["adapter_errors"] += 1
            continue
        # Verify the operation and actor independently, including on single-operation registrations.
        other = next((op for op in candidate["targets"] if op != row["target"]), "")
        for who, op in ((digest(row["actor"]) + "-other", row["target"]), (row["actor"], other)):
            try:
                evaluate(candidate, row["event"], who, op, row["time"])
            except UNSAFE:
                pass
            else:
                counts["binding_failures"] += 1
        predicted = result["would_deny"]
        incident = row["label"] == "incident"
        if predicted == incident:
            counts["correct"] += 1
        counts[("detected" if predicted else "missed") if incident else
               ("false_positive" if predicted else "normal")] += 1
        counts["unknown_normal"] += int(not incident and result["novel"])
        by_operation[row["target"]] += 1
    return {**counts, "rows": len(cases), "operations": dict(by_operation)}
