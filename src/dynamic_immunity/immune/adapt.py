"""One opt-in supplemental detector per service. No policy writes or blocking."""
from __future__ import annotations

from pathlib import Path

from .. import knowledge, knowledge_fleet
from .. import config
from ..control import gaps
from ..control.long_cases import DAY
from ..control.model import Refused, digest, name, require
from ..defender.providers import ProviderError
from ..feeds import code_review
from . import gap_rules as rules

KIND = "defense-review"
ERRORS = (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError, OverflowError, ProviderError)


def _key(service):
    return KIND + ":" + name(service)


def _read(store, service):
    return store.get(_key(service), dict(rounds=[], active=None, pending=None, paused=False, alerts=[]))


def _plan(engine, service):
    entry = engine.config.get("defense_reviews", {}).get(name(service))
    require(isinstance(entry, dict), "unknown defense plan")
    try:
        disk = config.load(engine.home)
    except SystemExit:
        raise Refused("unreadable configuration") from None
    require(digest(entry) == digest(disk.get("defense_reviews", {}).get(service))
            and digest(disk["defender"]) == digest(engine.config["defender"])
            and digest(disk["learning"]) == digest(engine.config["learning"]), "reload changed configuration")
    return entry, code_review.context(engine.store, entry)


def _inputs(plan, number, now, previous):
    """Replay immutable rounds. Never give the current check batch to the author."""
    require(1 <= number <= 16, "history full")
    root = Path(plan["directory"])
    training = gaps.load(root / "train", now)
    require(training.manifest["scope"] == plan["scope"], "wrong service scope")
    for i in range(1, number + 1):
        if i > 1:
            training = gaps.append(gaps.append(training, check), gaps.load(root / f"feedback-{i}", now))
        check = gaps.load(root / ("check" if i == 1 else f"check-{i}"), now)
        gaps.separate(training, check)
        if "history_days" in plan:
            require({e.actor for e in training.events}.isdisjoint(e.actor for e in check.events),
                    "long-term validation needs separate subjects")
        if i <= len(previous):
            require([training.fingerprint, check.fingerprint] == previous[i-1]["inputs"], "history changed")
    return training, check


def _rule(record):
    return rules.Rule.read(record["candidate"]["rule"], days=record.get("context", {}).get("history_days"))


def _experience(record, training):
    rule = _rule(record)
    fit, _ = rules.measure(rule, training)
    return dict(rule=rule.export(), feedback=fit)


def _context(context, state, training):
    # Neither untrusted free text nor identifiers from the service or its reviewers.
    review = context["review"]
    result = dict(mode=context["mode"], provider=review["provider"], counts=review["counts"])
    if state["active"]:
        result["approved"] = _experience(state["active"]["record"], training)
    last = state.get("last", {})
    if last.get("candidate") and last["state"] != "active":
        result["previous"] = _experience(last, training)
    return result


def _delta(batch, old, new):
    before, prior = rules.measure(old, batch)
    after, current = rules.measure(new, batch)
    return dict(gained=len(current - prior), lost=len(prior - current),
                fewer_false=before["added_false_positives"] - after["added_false_positives"])


def _qualify(service, context, active, number, training, check, candidate):
    days = context.get("history_days")
    result = rules.verify(training, check, candidate, targets=context["targets"], days=days)
    reasons = list(result["assessment"]["reasons"])
    changes = {}
    if active:
        old = _rule(active["record"])
        new = rules.Rule.read(candidate["rule"], days=days)
        for label, batch in (("training", training), ("independent", check)):
            delta = changes[label] = _delta(batch, old, new)
            if delta["lost"]:
                reasons.append(label + "_lost_previous_hits")
            if not (delta["gained"] or delta["fewer_false"] > 0):
                reasons.append(label + "_no_improvement")
    return dict(service=service, number=number, context=context, candidate=candidate,
                result=result, changes=changes, reasons=reasons, parent=active["approval"] if active else None)


def _ticket(record):
    result, context = record["result"], record["context"]
    rule = result["rule"]
    service, number = record["service"], record["number"]
    changes = record["changes"].get("independent")
    delta = (f"Prior alerts lost {changes['lost']}, gained {changes['gained']}, "
             f"false alerts removed {changes['fewer_false']}. " if changes else "")
    title = f"Enable supplemental alerts for {service} (round {number})?"
    body = (
        f"{context['mode']} / {context['review']['provider']} / {result['author']}\n"
        f"{' -> '.join([*rule['after'], rule['when']])} within {rule['within']}s for one subject.\n"
        f"Later incidents {result['baseline_hits']} to {result['combined_hits']}, "
        f"false alerts {result['baseline_false_positives']} to {result['combined_false_positives']}. "
        f"Local comparison +{result['local']['added_hits']} hits, "
        f"+{result['local']['added_false_positives']} false alerts. {delta}\n"
        f"Alert only. Inspect or stop with immunity adapt status / withdraw {service}.\n"
        f"Evidence {digest(record)}"
    )
    if "history_days" in context:
        body += "\nLong-term review across three domains. First evidence must precede the alert by over 14 days."
    if record.get("transfer"):
        body += ("\nFleet suggestion · independently checked here · alert only · "
                 "source withdrawal or expiry disables it. Receipt " + record["transfer"]["receipt"])
    return title, body, dict(action=KIND, service=service, proof=digest(record), summary=digest([title, body]))


def _decision(box, request):
    grant = box.get(request["approval"])
    title, body, payload = _ticket(request["record"])
    require(grant and grant["kind"] == KIND and box.verify(grant) and grant["payload"] == payload
            and grant["title"] == title and grant["body"] == body, "approval proof changed")
    return grant


def _approved(box, active, context, service):
    grant = _decision(box, active)
    require(active["record"]["service"] == service and grant["decision"] == "approved"
            and grant["by"] and active["record"]["context"] == context,
            "inactive or changed defense")


def _false_examples(batch, rule):
    """Bind a correction to the reviewed event and its causal context."""
    events = {e.id: e for e in batch.events}
    return {digest([vars(e), [vars(events[k]) for k in prior]])
            for e, prior in rules.matches(rule, batch) if e.status == "clear" and e.verdict == "normal"}


def _feedback(state, training):
    if state.get("corrections"):
        rule = _rule(state["active"]["record"])
        require(set(state["corrections"]) <= _false_examples(training, rule),
                "include the reviewed false alerts in feedback")


def _pause(state, box, service):
    if not state["paused"]:
        state["paused"] = True
        box.notify(KIND, f"Supplement paused for {service}", "A match was reviewed as normal.",
                   severity="warning")


def _locked(store, service):
    store._run("UPDATE kv SET value=value WHERE key=?", (_key(service),))
    return _read(store, service)


def _box(engine, box):
    require(box is not None and box.store is engine.store, "local approval store required")


def learn(defender, service, *, scheduled=False):
    engine, box = defender.engine, defender.outbox
    _box(engine, box)
    store = engine.store
    plan, context = _plan(engine, service)
    require(not scheduled or plan["automatic"], "automatic learning disabled")
    state = _read(store, service)
    if state["pending"]:
        return dict(state="awaiting_approval", approval=state["pending"]["approval"])
    if state["active"]:
        _approved(box, state["active"], context, service)
        knowledge_fleet.require_current(engine, state["active"]["record"])
    number = len(state["rounds"]) + 1
    if number > 1 and not (Path(plan["directory"]) / f"check-{number}").exists():
        return dict(state="waiting_for_feedback", next_round=number)
    training, check = _inputs(plan, number, engine.clock(), state["rounds"])
    _feedback(state, training)
    info = _context(context, state, training)
    hint = knowledge_fleet.suggestion(engine, service, context)
    if hint:
        info["untrusted_suggestion"] = hint["rule"]
    if state["active"] and info["approved"]["feedback"]["added_false_positives"] and not state["paused"]:
        with store.atomic():
            require(_locked(store, service) == state, "concurrent change")
            _pause(state, box, service)
            store.put(_key(service), state)
            knowledge.record(engine, knowledge.defense, service, state["active"]["record"], "paused",
                             state["active"]["approval"])
    author = defender.gap_author(scheduled=scheduled) if plan["author"] == "ai" else None
    # Reserve an attempt before any external call. A failed call never switches providers or modes.
    token = digest([context["binding"], training.fingerprint, number])
    with store.atomic():
        latest = _locked(store, service)
        require(latest == state, "concurrent change")
        if state.get("attempt") == token and (scheduled or not state.get("failed")):
            return dict(state="attempt_already_made", number=number)
        state.update(attempt=token, failed=False)
        store.put(_key(service), state)
    try:
        draft = rules.propose(training, author, targets=context["targets"], context=info,
                              days=context.get("history_days"))
        if hint and author is None:
            # Nominate only a locally supported rule. No imported labels or qualification flags.
            candidate = draft.get("candidate")
            if candidate:
                days = context.get("history_days")
                try:
                    suggested = rules._candidate(training, rules.Rule.read(hint["rule"], days=days),
                                                 "fleet-review", rules.Rule.read(candidate["rule"], days=days))
                    rules.check_candidate(training, suggested, targets=context["targets"], days=days)
                    draft.update(candidate=suggested, state="needs_independent_review")
                except ValueError:
                    # The fallback uses only the independently generated local candidate.
                    hint = None
    except ERRORS:
        # A person can retry transport failures. The timer must not keep paying for them.
        with store.atomic():
            if _locked(store, service) == state:
                state["failed"] = True
                store.put(_key(service), state)
        raise
    candidate = draft["candidate"]
    row = dict(state=draft["state"], number=number, candidate=candidate)
    if "history_days" in context:
        row["context"] = context
    if draft["state"] == "needs_independent_review":
        record = _qualify(service, context, state["active"], number, training, check, candidate)
        if hint:
            record["transfer"] = hint
            if record["result"]["local_only"]:
                record["reasons"].append("transfer_lost_local_hits")
        row = dict(record, state="rejected" if record["reasons"] else "awaiting_approval")
    require(_plan(engine, service)[1] == context, "review inputs changed")
    with store.atomic():
        latest = _locked(store, service)
        require(latest == state, "concurrent change")
        if state["active"] and _false_examples(check, _rule(state["active"]["record"])):
            _pause(state, box, service)
        if row["state"] == "awaiting_approval":
            knowledge_fleet.require_current(engine, record)
            identifier = box.request_approval(KIND, *_ticket(record))
            state["pending"] = dict(approval=identifier, record=record)
            row["approval"] = identifier
        state["rounds"].append(dict(inputs=[training.fingerprint, check.fingerprint],
                                    state=row["state"], approval=row.get("approval")))
        state["last"] = row
        store.put(_key(service), state)
        knowledge.record(engine, knowledge.defense, service, dict(row, context=context), row["state"],
                         row.get("approval"), inputs=state["rounds"][-1]["inputs"])
    return row


def resolve(engine, box, resolved):
    """The inbox is a wakeup. Rebuild the test and fetch the durable human decision."""
    identifier = resolved.get("id")
    failed = dict(approval=identifier, done=False)
    try:
        _box(engine, box)
        store = engine.store
        service = name(resolved["payload"]["service"])
        state = _read(store, service)
        pending = state["pending"]
        require(pending and identifier == pending["approval"])
        grant = _decision(box, pending)
        decision = grant["decision"]
        require(decision and resolved["payload"] == grant["payload"] and resolved["decision"] == decision)
        if decision == "approved":
            try:
                require(grant["by"] and engine.clock() < grant["expires"])
                plan, context = _plan(engine, service)
                if state["active"]:
                    _approved(box, state["active"], context, service)
                    knowledge_fleet.require_current(engine, state["active"]["record"])
                number = len(state["rounds"])
                training, check = _inputs(plan, number, engine.clock(), state["rounds"])
                _feedback(state, training)
                record = _qualify(service, context, state["active"], number, training, check,
                                  pending["record"]["candidate"])
                if "transfer" in pending["record"]:
                    record["transfer"] = pending["record"]["transfer"]
                    knowledge_fleet.require_current(engine, record)
                    require(not record["result"]["local_only"])
                require(not record["reasons"] and digest(record) == grant["payload"]["proof"])
            except ERRORS:
                decision = "stale"
        with store.atomic():
            require(_locked(store, service) == state and _decision(box, pending)["decision"] == grant["decision"])
            if decision == "approved":
                try:
                    knowledge_fleet.require_current(engine, pending["record"])
                except ERRORS:
                    decision = "stale"
            if decision == "approved" and grant["expires"] > engine.clock():
                if state["active"]:
                    state["rounds"][state["active"]["record"]["number"] - 1]["state"] = "superseded"
                    knowledge.record(engine, knowledge.defense, service, state["active"]["record"],
                                     "superseded", state["active"]["approval"])
                state.update(active=pending, paused=False, corrections=[])
                decision = "active"
            elif decision == "approved":
                decision = "stale"
            state["pending"] = None
            state["last"]["state"] = state["rounds"][-1]["state"] = decision
            knowledge.record(engine, knowledge.defense, service, pending["record"], decision,
                             identifier, grant, inputs=state["rounds"][-1]["inputs"])
            store.put(_key(service), state)
        return dict(approval=identifier, done=decision == "active", state=decision, enforcement=False)
    except ERRORS:
        return failed


def _carry(store, service, context, rule, incoming, check, now):
    """Carry only approved prerequisites. Never count an earlier alert or a holdout as evidence."""
    key = "defense-history:" + service
    previous = store.get(key, {})
    kept = {}
    if previous.get("binding") == context["binding"] and previous["stack"] == incoming.manifest:
        for row in previous["events"]:
            if row["at"] > check.end and row["at"] >= now - context["history_days"] * DAY:
                kept[row["id"]] = gaps.Event(**row)
    for event in incoming.events:
        prior = kept.pop(event.id, None)
        if prior:
            require((prior.actor, prior.fact, prior.at) == (event.actor, event.fact, event.at),
                    "reused event reference")
    require(len(kept) + len(incoming.events) <= gaps.MAX_EVENTS, "review history full")
    events = sorted([*kept.values(), *incoming.events], key=lambda e: (e.at, e.id))
    batch = gaps._batch(incoming.manifest, events)
    memory = [vars(e) for e in events if e.fact in rule.after and e.at >= now - context["history_days"] * DAY]
    return batch, (key, previous, dict(binding=context["binding"], stack=incoming.manifest, events=memory))


def scan(engine, box, service):
    """Consume a closed snapshot. Never reinterpret an old alert or unclear decision as a miss."""
    _box(engine, box)
    store = engine.store
    state = _read(store, service)
    active = state["active"]
    if not active or state["paused"]:
        return dict(state="paused" if state["paused"] else "inactive", alerts=0)
    plan, context = _plan(engine, service)
    _approved(box, active, context, service)
    knowledge_fleet.require_current(engine, active["record"])
    training, check = _inputs(plan, len(state["rounds"]), engine.clock(), state["rounds"])
    batch = gaps.load(Path(plan["directory"]) / "incoming", engine.clock())
    gaps.separate(training, batch)
    gaps.separate(check, batch)
    rule = _rule(active["record"])
    carry = None
    timeline = {}
    if "history_days" in context:
        batch, carry = _carry(store, service, context, rule, batch, check, engine.clock())
        gaps.separate(training, batch)
        gaps.separate(check, batch)
        timeline = {e.id: dict(at=e.at, fact=e.fact) for e in batch.events}
    new, false_alerts = [], 0
    detected = incomplete = reviewed = 0
    for event, prior in rules.matches(rule, batch):
        if event.status == "detected":
            detected += 1
        elif event.status == "unresolved":
            incomplete += 1
        elif event.reviewed_at:
            reviewed += 1
            false_alerts += int(event.verdict == "normal")
        else:
            alert = dict(id=event.id, at=event.at, fact=event.fact, prior=prior, approval=active["approval"])
            if timeline:
                alert.update(timeline=[timeline[k] for k in (*prior, event.id)],
                             span_seconds=event.at - timeline[prior[0]]["at"])
            new.append(alert)
    with store.atomic():
        require(_locked(store, service) == state, "concurrent change")
        _approved(box, active, context, service)
        knowledge_fleet.require_current(engine, active["record"])
        if carry:
            key, previous, updated = carry
            require(store.get(key, {}) == previous, "concurrent input")
            if updated != previous:
                store.put(key, updated)
        if false_alerts:
            state["corrections"] = sorted(_false_examples(batch, rule))
            _pause(state, box, service)
        emitted = 0
        if not state["paused"]:
            for row in new:
                key = "defense-alert:" + digest([service, plan["scope"], row["id"]])
                if store.get(key):
                    continue
                store.put(key, row)
                state["alerts"].append(row)
                emitted += 1
            if emitted:
                box.notify(KIND, f"Supplemental alerts for {service}",
                           f"{emitted} new matches for {rule.when}. Review with immunity adapt status {service}.",
                           severity="warning")
        state["alerts"] = state["alerts"][-gaps.LIMIT:]
        report = dict(state="paused" if state["paused"] else "active", alerts=emitted, reviewed=reviewed,
                      already_detected=detected, incomplete=incomplete, false_alerts=false_alerts, enforcement=False)
        if state.get("scan") != report or state.get("scan_input") != batch.fingerprint:
            knowledge.record(engine, knowledge.defense, service, active["record"], report["state"],
                             active["approval"], scan=report, inputs=[batch.fingerprint])
        state["scan_input"] = batch.fingerprint
        state["scan"] = report
        store.put(_key(service), state)
    return report


def withdraw(engine, box, service):
    """Stop even if source files or configuration are no longer available."""
    _box(engine, box)
    store = engine.store
    with store.atomic():
        state = _locked(store, service)
        require(state["pending"] or state["active"], "no defense to withdraw")
        if state["pending"]:
            box.withdraw(state["pending"]["approval"])
        for item in (state["pending"], state["active"]):
            if item:
                state["rounds"][item["record"]["number"] - 1]["state"] = "withdrawn"
                knowledge.record(engine, knowledge.defense, service, item["record"], "withdrawn", item["approval"])
        store._run("DELETE FROM kv WHERE key=?", ("defense-history:" + service,))
        state.update(active=None, pending=None, paused=False, corrections=[])
        state["last"]["state"] = "withdrawn"
        store.put(_key(service), state)
    return dict(state="withdrawn", enforcement=False)


def status(engine, box, service):
    state = _read(engine.store, service)
    require(state["rounds"] or service in engine.config.get("defense_reviews", {}), "unknown defense plan")
    active = state["active"]
    phase = "paused" if state["paused"] else "active" if active else "inactive"
    try:
        plan, context = _plan(engine, service)
        if active:
            _approved(box, active, context, service)
            knowledge_fleet.require_current(engine, active["record"])
            _inputs(plan, len(state["rounds"]), engine.clock(), state["rounds"])
    except ERRORS:
        phase = "stale"
    return dict(service=service, state=phase, enforcement=False, rounds=state["rounds"], last=state.get("last"),
                active=active["approval"] if active else None,
                rule=active["record"]["candidate"]["rule"] if active else None,
                pending=state["pending"]["approval"] if state["pending"] else None,
                scan=state.get("scan"), alerts=state["alerts"])


def run(defender):
    """A bad feed must not stop another service or expose its error text to the inbox."""
    results = []
    for service, plan in defender.engine.config.get("defense_reviews", {}).items():
        if not isinstance(plan, dict) or plan.get("automatic") is not True:
            continue
        row = {}
        try:
            row["service"] = name(service)
            row["learning"] = learn(defender, service, scheduled=True)["state"]
        except ERRORS:
            row["learning"] = "unavailable"
        try:
            row["scan"] = scan(defender.engine, defender.outbox, service)
        except ERRORS:
            row["scan"] = dict(state="unavailable")
        results.append(row)
    return dict(results=results, enforcement=False)
