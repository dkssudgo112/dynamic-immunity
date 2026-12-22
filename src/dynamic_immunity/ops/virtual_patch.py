"""Temporary, service-local vetoes with disjoint checks, an outbox grant and a bounded pilot."""
from __future__ import annotations

from pathlib import Path
import sqlite3

from .. import knowledge
from .. import config
from ..control.gaps import read_object
from ..control.model import digest, exact, name, require
from ..defender.providers import ProviderError
from ..feeds import attestation, code_review
from ..feeds import response as evidence
from ..immune import virtual_rules as rules
from ..outbox import Outbox
from . import response

KIND = "virtual-patch"
LIVE = ("pilot", "active")
BUSY = (*LIVE, "awaiting_approval", "observing", "qualifying")
ERRORS = (*response.FAILURES, ProviderError, sqlite3.Error)
# Seconds before requesting approval and target time to a request. Never bypass the gates.
TIMING = {"emergency": (0, 900), "high": (1800, 3600), "internal": (3600, 21600),
          "standard": (86400, 86400)}
HEARTBEAT = 300


def _key(key):
    return "virtual:" + name(key)


def _lock(store, key):
    store._run("UPDATE kv SET value=value WHERE key=?", (_key(key),))
    return store.get(_key(key), {})


def _plan(engine, key):
    plan = engine.config.get("virtual_patches", {}).get(name(key))
    require(isinstance(plan, dict), "unknown virtual patch")
    mode = plan.get("mode")
    require(mode in ("runtime", "source"), "select runtime or source")
    keys = ("update", "advisory", "target", "mode", "training", "validation", "author", "automatic",
            "health", "health_env", "pilot_percent", "soak_seconds", "ttl_seconds")
    exact(plan, (*keys, "source") if mode == "source" else keys)
    require(plan["author"] in ("ai", "local", "feed", "auto") and type(plan["automatic"]) is bool)
    rules.fields(plan["target"])
    require(Path(plan["health"]).is_absolute())
    from ..control.model import secret
    secret(plan["health_env"])
    for field, low, high in (("pilot_percent", 1, 25), ("soak_seconds", 30, 3600), ("ttl_seconds", 600, 604800)):
        require(type(plan[field]) is int and low <= plan[field] <= high, "invalid virtual patch limit")
    require(plan["ttl_seconds"] > plan["soak_seconds"] + HEARTBEAT)
    entry = response._entry(engine, plan["update"])
    service = name(engine.config.get("virtual_service"))
    require(entry["response"]["service"] == service, "service mismatch")
    try:
        disk = config.load(engine.home)
    except SystemExit:
        raise ValueError("unreadable configuration") from None
    for k in ("virtual_service", "virtual_patches", "mode", "defender", "learning"):
        require(digest(disk.get(k)) == digest(engine.config.get(k)), "reload changed configuration")
    response._configured(engine, plan["update"], entry)
    if plan["advisory"] == "auto" or "witness" in entry["response"]:
        plan = attestation.bind(engine, key, plan, entry)
    require(evidence.IDENTIFIER.fullmatch(plan["advisory"]) and plan["advisory"] == plan["advisory"].upper())
    return plan, entry


def _binding(engine, key, plan, entry):
    case = evidence.inspect(engine, plan["update"], [plan["advisory"]], include_project=False,
                            protection=(key, plan))
    require(case.get("witness", "verified") == "verified", "independent verification required")
    require(not case.get("witness") or plan["author"] != "feed", "feed authors disabled during watch")
    require("case" in case and case["state"] not in ("incident_response_required", "exposure_unconfirmed"),
            "no verified vulnerable deployment")
    review = dict(provider="none", counts={})
    if plan["mode"] == "source":
        review = code_review.inspect(engine.store, plan["source"])
        domain = plan["target"].partition(".")[0]
        require(any(f.partition(".")[0] == domain for f in review["counts"]), "no review for this domain")
    signals = evidence.detection_context(entry["response"], [plan["advisory"]], case["version"], engine.clock())
    missed = signals.get("missed", 0)
    external = case["exposure"] == "external"
    exploited = plan["advisory"] in case["kev"]
    if external and (exploited or missed):
        priority = "emergency"
    elif external or exploited or missed:
        priority = "high"
    else:
        priority = "internal" if case["exposure"] == "internal" else "standard"
    binding = dict(service=case["service"], advisory=plan["advisory"], target=plan["target"],
                   runtime_sha256=case["runtime_sha256"], version=case["version"])
    return dict(name=key, binding=binding, update=plan["update"], package=case["package"],
                ecosystem=case["ecosystem"], incident=case["case"], mode=plan["mode"], review=review,
                exposure=case["exposure"], kev=exploited, missed=missed, priority=priority,
                config=_scope(engine, plan, entry), evidence=digest([case["ids"], signals, case["origin"]]),
                pilot_percent=plan["pilot_percent"], soak_seconds=plan["soak_seconds"], ttl=plan["ttl_seconds"])


def _scope(engine, plan, entry):
    scope = [plan, engine.config["mode"], entry["watch"], entry["response"]["runtime"],
             entry["response"].get("record")]
    if "witness" in entry["response"]:
        scope.append(entry["response"]["witness"])
    return digest(scope)


def arena_risk(engine, key):
    """Resolve only the risk of an operator-linked web deployment, never its grant."""
    plan, entry = _plan(engine, key)
    require(plan["target"] == "web.request", "a server defense needs a web deployment")
    context = _binding(engine, key, plan, entry)
    return context["priority"], digest(context)


def _ticket(record):
    identity, binding = record["context"], record["context"]["binding"]
    grade = record["checks"]["validation"]
    # Leave existing single-condition tickets byte-for-byte valid through an upgrade.
    coverage = ""
    if groups := grade.get("groups"):
        counts = ", ".join(str(g["unique"]) for g in groups)
        coverage = f"{len(groups)} alternatives in one grant. Unique independent cases per condition: {counts}.\n"
    title = f"Temporary protection for {binding['service']} | {binding['advisory']}?"
    body = (
        f"{identity['priority']} | {identity['exposure']} | {identity['mode']} | {identity['review']['provider']}\n"
        f"{identity['ecosystem']} {identity['package']} {binding['version']} | {binding['target']}\n"
        f"{coverage}"
        f"Independent checks {grade['protected']}/{grade['positive']}, false positives "
        f"{grade['false_positives']}/{grade['normal']}. Pilot {identity['pilot_percent']}%, "
        f"minimum {identity['soak_seconds']}s, then expand on healthy observations. "
        f"Maximum {identity['ttl']}s. Withdraw on errors or verified repair. No software install.\n"
        f"Inspect exact conditions locally with immunity virtual status {identity['name']}.\n"
        f"Case {identity['incident']}\nEvidence {digest(record)}"
    )
    return title, body, dict(action=KIND, name=identity["name"], proof=digest(record), summary=digest([title, body]))


def _grant(store, row):
    # Reading a decision on a request must not pump channels or expire unrelated requests.
    rows = store._all("SELECT * FROM outbox_approvals WHERE id=?", (row["approval"],))
    require(rows, "approval unavailable")
    grant = Outbox._public(rows[0])
    title, body, payload = _ticket(row["record"])
    require(grant["kind"] == KIND and Outbox.verify(grant) and grant["payload"] == payload
            and grant["title"] == title and grant["body"] == body, "approval binding changed")
    return grant


def _verified(store, key, row):
    grant = _grant(store, row)
    require(grant["decision"] == "approved" and grant["by"]
            and grant["created"] <= grant["resolved_at"] < grant["expires"]
            and grant["payload"]["name"] == key and row["record"]["checks"]["passed"], "not approved")
    return grant


def _stop(engine, box, row, reason):
    """Retire only this overlay. Keep private evidence and aggregate feedback for later proposals."""
    if row.get("approval") and row["state"] == "awaiting_approval":
        box.withdraw(row["approval"])
    row.update(state=reason, ended=int(engine.clock()))
    row["hits"] = _count(engine.store, row)
    if row.get("record"):
        history = row["history"]
        selector = row["record"]["proposal"]["selector"]
        history.append(dict(state=reason, selector=digest(selector), excluded=rules.failed_scope(selector),
                            evidence=digest(row["record"]), incident=row["record"]["context"]["incident"],
                            hits=row["hits"], seconds=row["ended"] - row["started"], at=row["ended"]))
        del history[:-32]
    box.notify(KIND, f"Temporary protection {row['name']} | {reason}",
               "Inspect the current deployment and any outstanding advisory locally.",
               severity="info" if reason == "fixed" else "warning")
    engine.store.put(_key(row["name"]), row)
    knowledge.record(engine, knowledge.patch, row)
    return row


def _replay(engine, key, record):
    plan, entry = _plan(engine, key)
    context = _binding(engine, key, plan, entry)
    require(context == record["context"], "evidence changed")
    if plan["author"] == "feed":
        require(rules.from_feed(engine, plan, context, []) == record["proposal"], "draft changed")
    checks = rules.verify(engine, plan, context["binding"], record["proposal"])
    require(checks["passed"] and checks == record["checks"], "independent checks changed")


def _request(engine, box, row):
    record = row["record"]
    identifier = box.request_approval(KIND, *_ticket(record))
    row.update(approval=identifier, state="awaiting_approval", requested=int(engine.clock()),
               proof=digest(record))
    engine.store.put(_key(row["name"]), row)
    knowledge.record(engine, knowledge.patch, row)
    return row


def _box(engine, box):
    require(box is not None and box.store is engine.store, "local approval store required")


def prepare(defender, key, *, focus=(), scheduled=False):
    engine, box = defender.engine, defender.outbox
    _box(engine, box)
    plan, entry = _plan(engine, key)
    require(not scheduled or plan["automatic"], "automatic preparation disabled")
    if focus and plan["advisory"] not in focus:
        return dict(name=key, state="out_of_scope")
    context = _binding(engine, key, plan, entry)
    binding = context["binding"]
    # New traffic and KEV updates must not retry a denied rule or repeatedly spend a model budget.
    attempt = digest([context["config"], binding, context["review"]])
    draft = None
    if plan["author"] == "feed":
        current = engine.store.get(_key(key), {})
        if current.get("state") in BUSY or current.get("attempt") == attempt:
            return current
        draft = rules.from_feed(engine, plan, context, current.get("history", []))
    now = int(engine.clock())
    with engine.store.atomic():
        old = _lock(engine.store, key)
        retry = not scheduled and old.get("state") in ("interrupted", "qualification_failed")
        if old.get("state") in BUSY or (old.get("attempt") == attempt and not retry):
            return old
        if draft:
            require(old == current)
        history = old.get("history", [])
        delay, budget = TIMING[context["priority"]]
        row = dict(name=key, state="qualifying", attempt=attempt, started=now, earliest=now+delay,
                   due=now+budget, history=history, hits=0)
        engine.store.put(_key(key), row)
    try:
        # Missing, changed or overlapping panels must not trigger paid attempts.
        rules.check_panels(plan, binding)
        author = None
        if plan["author"] in ("ai", "auto"):
            try:
                author = defender.gap_author(scheduled=scheduled, failover=True)
            except ProviderError:
                if plan["author"] == "ai":
                    raise
        hints = dict(target=plan["target"], mode=context["mode"], priority=context["priority"],
                     exposure=context["exposure"], missed=context["missed"], findings=context["review"]["counts"])
        if draft:
            proposal = draft
        else:
            proposal = rules.propose(plan, binding, hints, history, author)
        checks = rules.verify(engine, plan, binding, proposal)
        record = dict(context=context, proposal=proposal, checks=checks)
        require(_plan(engine, key)[0] == plan and _binding(engine, key, plan, entry) == context,
                "deployment changed during qualification")
    except ERRORS:
        with engine.store.atomic():
            if _lock(engine.store, key) == row:
                _stop(engine, box, row, "qualification_failed")
        raise
    with engine.store.atomic():
        require(_lock(engine.store, key) == row, "concurrent change")
        row["record"] = record
        if not checks["passed"]:
            return _stop(engine, box, row, "rejected")
        if engine.clock() < row["earliest"]:
            row.update(state="observing")
            engine.store.put(_key(key), row)
            knowledge.record(engine, knowledge.patch, row)
            return row
        return _request(engine, box, row)


def resolve(engine, box, resolved):
    """A grant authorizes only this bounded pilot and its health-gated expansion."""
    identifier = resolved.get("id")
    failure = dict(approval=identifier, done=False)
    try:
        _box(engine, box)
        key = name(resolved["payload"]["name"])
        row = engine.store.get(_key(key), {})
        require(row.get("approval") == identifier and row["state"] == "awaiting_approval")
        grant = _grant(engine.store, row)
        require(grant["decision"] and resolved["decision"] == grant["decision"]
                and resolved["payload"] == grant["payload"])
        result = grant["decision"]
        if result == "approved":
            try:
                _verified(engine.store, key, row)
                require(engine.clock() < grant["expires"])
                _replay(engine, key, row["record"])
            except ERRORS:
                result = "stale"
        with engine.store.atomic():
            require(_lock(engine.store, key) == row and _grant(engine.store, row)["decision"] == grant["decision"])
            if result != "approved" or engine.clock() >= grant["expires"]:
                reason = "expired" if result == "approved" else result
                _stop(engine, box, row, reason)
                return dict(failure, state=reason)
            now = int(engine.clock())
            row.update(state="pilot", approved=grant["resolved_at"], activated=now,
                       expires=int(grant["resolved_at"]) + row["record"]["context"]["ttl"],
                       heartbeat=now + HEARTBEAT, probes=0)
            engine.store.put(_key(key), row)
            knowledge.record(engine, knowledge.patch, row, grant)
        return dict(approval=identifier, done=True, state="pilot")
    except ERRORS:
        return failure


def _runtime(engine, plan, record):
    context, binding = record["context"], record["context"]["binding"]
    entry = response._entry(engine, context["update"])
    if "witness" in entry["response"]:
        template = engine.config["virtual_patches"][context["name"]]
        plan = attestation.bind(engine, context["name"], template, entry, context=context)
    require(_scope(engine, plan, entry) == context["config"] and engine.config.get("virtual_service") == binding["service"])
    live = evidence.runtime(entry, engine.clock())
    require(all(live[k] == binding[k] for k in ("service", "version"))
            and live["sha256"] == binding["runtime_sha256"] and live["exposure"] == context["exposure"],
            "runtime no longer matches the approval")


def _bounds(row, grant, now):
    context = row["record"]["context"]
    require(row["approved"] == grant["resolved_at"] and row["proof"] == grant["payload"]["proof"])
    require(int(grant["resolved_at"]) <= row["activated"] <= now
            and row["expires"] == int(grant["resolved_at"]) + context["ttl"] and now < row["expires"])
    require(row["heartbeat"] == row.get("last_probe", row["activated"]) + HEARTBEAT and now < row["heartbeat"])
    if row["state"] == "active":
        require(row["probes"] >= 2 and row["last_probe"] - row["first_probe"] >= context["soak_seconds"])


def attest(key_env, report):
    """The independent service monitor authenticates its own observations."""
    from ..control.model import mac, secret
    exact(report, ("approval", "proof", "observed", "healthy", "false_positives", "samples"))
    require(type(report["healthy"]) is bool and all(type(report[k]) is int and report[k] >= 0
            for k in ("observed", "false_positives", "samples")))
    return dict(report=report, mac=mac(secret(key_env), ["di.virtual.health.v1", report]))


def health_report(plan, approval, proof, activated, now, last_probe=0):
    """Read one authenticated observation for a specific local approval."""
    import hmac
    path = Path(plan["health"])
    if not path.exists():
        return
    packet = read_object(path)
    exact(packet, ("report", "mac"))
    report = packet["report"]
    require(hmac.compare_digest(packet["mac"], attest(plan["health_env"], report)["mac"]),
            "untrusted health observation")
    if report["approval"] != approval or report["proof"] != proof:
        return  # A prior grant's file cannot authorize an expansion or renew the lease.
    at = report["observed"]
    require(activated <= at <= now and now - at < HEARTBEAT and at >= last_probe)
    return report


def _observe(plan, row, now):
    report = health_report(plan, row["approval"], row["proof"], row["activated"], now, row.get("last_probe", 0))
    if not report:
        return
    at = report["observed"]
    if report["false_positives"]:
        return "false_positive"
    if not report["healthy"]:
        return "unhealthy"
    if at == row.get("last_probe") or not report["samples"]:
        return
    row.setdefault("first_probe", at)
    row.update(last_probe=at, probes=row["probes"] + 1, heartbeat=at + HEARTBEAT)
    if row["probes"] >= 2 and at - row["first_probe"] >= plan["soak_seconds"]:
        row["state"] = "active"


def _update_stamp(store, record):
    ctx = record["context"]
    row = store.get(response._key(ctx["update"]), {})
    if row.get("case", {}).get("case") != ctx["incident"]:
        row = store.get(response.PREFIX + "archive:" + ctx["incident"], {})
    ticket = row.get("approval")
    return ticket, store.get("update-run:" + ticket) if ticket else None


def _deployment(engine, box, record):
    """Require a verified deployment of the exact incident, release and live artifact."""
    ctx = record["context"]
    update = response.status(engine, box, ctx["update"])
    if update.get("case", {}).get("case") != ctx["incident"]:
        if not engine.store.get(response.PREFIX + "archive:" + ctx["incident"]):
            return None
        update = response.status(engine, box, ctx["update"], ctx["incident"])
    outcome, case = update.get("outcome", {}), update.get("case", {})
    if update.get("state") == "deployment_uncertain" and outcome == {"state": "started"}:
        # The registered updater has claimed the operation. A replacement can be
        # visible during its probes, before a commit or a rollback is known.
        return "installing"
    if not (update.get("state") == "deployed" and outcome.get("verified") and outcome.get("done")
            and outcome.get("case") == ctx["incident"] == case.get("case") and case.get("state") == "matched"):
        return None
    approval = box.get(update["approval"])
    require(approval and approval["decision"] == "approved" and approval["kind"] == "update"
            and approval["by"] and box.verify(approval) and approval["payload"]["action"] == "update"
            and approval["payload"]["name"] == outcome["name"] == ctx["update"]
            and outcome["approval"] == approval["id"])
    proof = approval["payload"]["response"]
    require(proof["case"] == ctx["incident"] and proof["evidence"] == digest(case)
            and proof["qualified"] == update["qualification"] and case["target"] in case["fixed"])
    live = evidence.runtime(response._entry(engine, ctx["update"]), engine.clock())
    if (live["service"] == ctx["binding"]["service"] and live["version"] == case["target"]
            and live["sha256"] == proof["qualified"]["artifact"]):
        return "fixed"
    return None


def monitor(engine, box, key):
    _box(engine, box)
    store = engine.store
    row = store.get(_key(key), {})
    state = row.get("state")
    if state not in BUSY:
        return row or dict(name=key, state="not_prepared")
    now = engine.clock()
    if state == "qualifying" and now - row["started"] < 600:
        return row
    if state == "awaiting_approval":
        grant = box.get(row["approval"])
        if grant and grant["decision"]:
            resolve(engine, box, grant)
            return store.get(_key(key))
    reason = None
    updated = dict(row)
    stamp = _update_stamp(store, row["record"]) if "record" in row else None
    try:
        plan, _ = _plan(engine, key)
        deployment = _deployment(engine, box, row["record"]) if state != "qualifying" else None
        if state == "qualifying":
            reason = "interrupted"
        elif deployment == "fixed":
            reason = "fixed"
        elif state in LIVE and now >= row["expires"]:
            reason = "expired"
        elif state in LIVE and now >= row["heartbeat"]:
            reason = "health_timeout"
        elif deployment == "installing":
            # Never renew, expand or bind the old grant to a new binary. The request
            # gate still checks the exact live hash and rejects expired authority.
            if state in LIVE:
                _bounds(row, _verified(store, key, row), now)
                reason = _observe(plan, dict(row), now)
            if not reason:
                return row
        elif state == "observing":
            _runtime(engine, plan, row["record"])
            if now >= row["earliest"]:
                _replay(engine, key, row["record"])
        elif state == "awaiting_approval":
            _grant(store, row)
            _runtime(engine, plan, row["record"])
        else:
            _bounds(row, _verified(store, key, row), now)
            _runtime(engine, plan, row["record"])
            if plan["mode"] == "source":
                require(code_review.inspect(store, plan["source"]) == row["record"]["context"]["review"])
            if rules.conflicts(engine, plan["target"], row["record"]["proposal"]["selector"], deployed=True):
                reason = "false_positive"
            else:
                reason = _observe(plan, updated, now)
    except ERRORS:
        reason = "stale"
    with store.atomic():
        current = _lock(store, key)
        if current != row:
            return current
        if stamp is not None and stamp != _update_stamp(store, row["record"]):
            # A deployment started or finished during observation. Discard this mixed snapshot.
            return current
        if reason:
            return _stop(engine, box, row, reason)
        if state == "observing" and now >= row["earliest"]:
            return _request(engine, box, row)
        if updated != row:
            store.put(_key(key), updated)
            if updated["state"] != state:
                knowledge.record(engine, knowledge.patch, updated)
                box.notify(KIND, f"Temporary protection expanded for {key}", "Pilot health checks passed.")
    return updated


def status(engine, key):
    row = engine.store.get(_key(key), {})
    require(row or key in engine.config.get("virtual_patches", {}), "unknown virtual patch")
    effective = False
    if row.get("state") in LIVE:
        try:
            _bounds(row, _verified(engine.store, key, row), engine.clock())
            plan, _ = _plan(engine, key)
            _runtime(engine, plan, row["record"])
            effective = engine.config["mode"] == "enforce"
        except ERRORS:
            pass
    if row:
        row.update(hits=_count(engine.store, row), shadow_matches=_count(engine.store, row, shadow=True))
    return dict({"name": key, "state": "not_prepared"}, **row, enforcing=effective)


def withdraw(engine, box, key, *, false_positive=False):
    _box(engine, box)
    with engine.store.atomic():
        row = _lock(engine.store, key)
        require(row.get("state") in BUSY, "no protection to withdraw")
        return _stop(engine, box, row, "false_positive" if false_positive else "withdrawn")


def in_pilot(approval, principal, percent):
    return int(digest(["di.virtual.cohort.v1", approval, principal])[:8], 16) % 100 < percent


def _counter(row, shadow):
    return "virtual-count:" + digest([row["name"], row["attempt"], row["started"], shadow])


def _count(store, row, shadow=False):
    return store.get(_counter(row, shadow), 0)


def veto(engine, target, principal, values):
    """Evaluate locally. Never grant access or call models, deployment tools or remote systems."""
    if engine.config.get("mode") != "enforce" or not principal:
        return None
    for key, plan in engine.config.get("virtual_patches", {}).items():
        if not isinstance(plan, dict) or plan.get("target") != target:
            continue
        try:
            row = engine.store.get(_key(key), {})
            state = row.get("state")
            if state not in (*LIVE, "observing", "awaiting_approval"):
                continue
            record = row["record"]
            if not rules.matches(record["proposal"]["selector"], values):
                continue
            with engine.store.atomic():
                current = _lock(engine.store, key)
                if current != row:
                    continue
                if state not in LIVE:
                    engine.store.put(_counter(row, True), _count(engine.store, row, True) + 1)
                    continue
                grant = _verified(engine.store, key, current)
                _bounds(current, grant, engine.clock())
                if current["state"] == "pilot" and not in_pilot(current["approval"], principal, plan["pilot_percent"]):
                    continue
                require(current["record"] == record and record["context"]["binding"]["target"] == target)
                _runtime(engine, plan, record)
                engine.store.put(_counter(row, False), _count(engine.store, row) + 1)
                return key
        except ERRORS:
            continue  # An unverified overlay has no authority. Native authorization still runs.
    return None


def check_operation(engine, target, actor, resource, qualifier):
    """Add a veto at a trusted application boundary before performing an operation."""
    require(target in rules.OPERATIONS and all(isinstance(v, str) and v for v in (actor, resource, qualifier)))
    hit = veto(engine, target, actor, dict(resource=resource, qualifier=qualifier))
    return dict(decision="deny" if hit else "pass", virtual_patch=hit)


def tick(defender):
    results = []
    engine = defender.engine
    for key, plan in engine.config.get("virtual_patches", {}).items():
        try:
            row = monitor(engine, defender.outbox, key)
            if (plan.get("automatic") is True and row["state"] not in BUSY
                    and "advisory_watch" not in engine.config):
                row = prepare(defender, key, scheduled=True)
            results.append(dict(name=key, state=row["state"]))
        except ERRORS:
            results.append(dict(state="unavailable"))
    return dict(results=results)


def after_update(engine, box, update_name):
    for key, plan in engine.config.get("virtual_patches", {}).items():
        if isinstance(plan, dict) and plan.get("update") == update_name:
            try:
                monitor(engine, box, key)
            except ERRORS:
                # The update receipt is already committed. The next regular monitor rechecks it.
                continue
