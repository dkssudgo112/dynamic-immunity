"""One deployment or one live issuance per independently checked, countersigned approval."""
from __future__ import annotations

from . import release
from .model import HEX, SUBJECTS, digest, exact, mac, require
from .object_access import SLOT, identifier

FORMAT = "di.object-control.v1"
ALERT = "di.credential-witness.v1"
WINDOW = 900


def _packet(access, operation, proof, key, deadline):
    now = int(access.site.clock())
    body = dict(format=FORMAT, binding=access.binding, operation=operation, proof=proof,
                issued=now, expires=deadline)
    packet = {"body": body, "validation": release.sign("validation", body, key)}
    _verify(access, packet)
    return packet


def validate_access(access, cases, key):
    """The independent operator supplies labelled cases from the real authority, not model votes."""
    require(type(cases) is list and 2 <= len(cases) <= 1024, "independent access checks required")
    coverage = {(target, action): {} for target, actions in access.actions.items() for action in actions}
    checked = set()
    for case in cases:
        exact(case, ("context", "expected"))
        context = case["context"]
        expected = case["expected"]
        require(expected in ("pass", "deny") and digest(context) not in checked)
        checked.add(digest(context))
        # A missing object, bad credential or unavailable authority never counts as a correct denial.
        permitted, _ = access.inspect(context)
        require(permitted == (expected == "pass"), "object replay disagrees with independent evidence")
        from .node import claims, scope
        ids = claims(access.site.cfg, {k: context[k] for k in SUBJECTS if k in context})
        require(ids[scope(context["target"])], "missing authenticated principal")
        subjects = coverage[context["target"], context["action"]].setdefault(context["resource"], {})
        subjects[expected] = context["actor"]
    for resources in coverage.values():
        require(any(len(pair) == 2 and pair["pass"] != pair["deny"] for pair in resources.values()),
                "each action needs a permitted and different refused actor on the same object")
    proof = {"cases": len(cases), "coverage": len(coverage),
             "evidence": mac(access.key, ["di.object-replay.v1", cases])}
    return _packet(access, "enable", proof, key, int(access.site.clock()) + 3600)


def witness(access, evidence, key):
    """Separate security monitor. Only a confirmed, fresh issuer finding may be attested."""
    exact(evidence, ("tenant", "system", "issuer", "actor", "ref", "issued", "observed", "event", "verdict"))
    require(evidence["verdict"] == "compromised" and type(evidence["observed"]) is int
            and type(evidence["issued"]) is int and identifier(evidence["event"]))
    item = access.current(evidence["ref"])
    require(all(item[k] == evidence[k] for k in ("tenant", "system", "issuer", "actor", "ref", "issued"))
            and item["issued"] <= evidence["observed"] <= access.site.clock() < evidence["observed"] + WINDOW,
            "issuer finding mismatch or stale")
    body = dict(format=ALERT, binding=access.binding, issuance=access.issuance(item),
                observed=evidence["observed"], expires=item["expires"],
                evidence=mac(access.key, [ALERT, evidence]))
    alert = {"body": body, "signature": release.sign("witness", body, key)}
    _verify_alert(access, alert)
    return alert


def _verify_alert(access, alert):
    access.pinned()
    exact(alert, ("body", "signature"))
    body = alert["body"]
    exact(body, ("format", "binding", "issuance", "observed", "expires", "evidence"))
    require(body["format"] == ALERT and body["binding"] == access.binding
            and HEX.fullmatch(body["issuance"]) and HEX.fullmatch(body["evidence"])
            and type(body["observed"]) is int and type(body["expires"]) is int
            and body["observed"] <= access.site.clock() < min(body["expires"], body["observed"] + WINDOW),
            "invalid or expired compromise evidence")
    release.verify("witness", body, alert["signature"], access.site.cfg)
    return body


def _same(access, alert, ref):
    item = access.current(ref)
    require(access.issuance(item) == alert["issuance"] and item["expires"] == alert["expires"]
            and item["issued"] <= alert["observed"], "credential was changed or reissued")
    return item


def validate_credential(access, alert, ref, key):
    """Independent reader confirms the exact issuance. No user-supplied token or command is signed."""
    proof = _verify_alert(access, alert)
    _same(access, proof, ref)
    return _packet(access, "revoke", alert, key, min(proof["expires"], proof["observed"] + WINDOW))


def _verify(access, packet, *, installed=False):
    access.pinned()
    exact(packet, ("body", "validation"))
    body = packet["body"]
    exact(body, ("format", "binding", "operation", "issued", "expires", "proof"))
    require(body["format"] == FORMAT and body["binding"] == access.binding
            and type(body["issued"]) is int and type(body["expires"]) is int
            and (installed or body["issued"] <= access.site.clock() < body["expires"]),
            "expired or mismatched object approval")
    proof = body["proof"]
    if body["operation"] == "enable":
        exact(proof, ("cases", "coverage", "evidence"))
        require(body["expires"] == body["issued"] + 3600 and HEX.fullmatch(proof["evidence"])
                and proof["coverage"] == sum(map(len, access.actions.values()))
                and 2 * proof["coverage"] <= proof["cases"] <= 1024)
    else:
        require(not installed and body["operation"] == "revoke")
        alert = _verify_alert(access, proof)
        require(alert["observed"] <= body["issued"] and body["expires"] == min(
            alert["expires"], alert["observed"] + WINDOW))
    release.verify("validation", body, packet["validation"], access.site.cfg)
    return body


def _ticket(access, packet):
    body = packet["body"]
    proof = body["proof"]
    binding = digest(packet)
    scope = f"{access.tenant}/{access.system}"
    if body["operation"] == "enable":
        title = f"Enable object checks on {scope}?"
        detail = f"{access.mode}, {proof['coverage']} actions, {proof['cases']} independent checks."
    else:
        title = f"Revoke a single credential on {scope}?"
        detail = (f"Issuer {access.issuer}. Issuance {proof['body']['issuance']}. "
                  "Isolate this issuance and revoke it permanently. No account-wide logout.")
    return title, f"Site {access.site.cfg['node']}. {detail} Check scope and countersign digest {binding}.", {
        "action": "control", "binding": binding, "tenant": access.tenant, "operation": body["operation"]}


def request(access, packet, box):
    require(box.store is access.site.store)
    body = _verify(access, packet)
    if body["operation"] == "revoke":
        require(access.active(), "object guard not installed")
    ttl = int(body["expires"] - access.site.clock())
    require(ttl > 0)
    return box.request_approval("control", *_ticket(access, packet), timeout_seconds=ttl)


def _decision(access, packet, box, ticket):
    require(box.store is access.site.store)
    row = release.acknowledged(box, ticket, digest(packet), access.site.clock())
    title, detail, payload = _ticket(access, packet)
    require(row["by"] and row["title"] == title and row["body"] == detail and row["payload"] == payload,
            "approval content changed")
    return {"format": FORMAT, "packet": digest(packet), "ticket": ticket,
            "decision": digest([row["by"], row["via"], row["resolved_at"], row["expires"]])}


def approve(access, packet, box, ticket, expected_digest, key):
    _verify(access, packet)
    require(expected_digest == digest(packet), "review the exact approval digest")
    decision = _decision(access, packet, box, ticket)
    signed = {"packet": packet, "decision": decision, "approval": release.sign("approval", decision, key)}
    verify_signed(access, signed)
    return signed


def verify_signed(access, signed, *, installed=False):
    exact(signed, ("packet", "decision", "approval"))
    body = _verify(access, signed["packet"], installed=installed)
    decision = signed["decision"]
    exact(decision, ("format", "packet", "ticket", "decision"))
    require(decision["format"] == FORMAT and decision["packet"] == digest(signed["packet"])
            and HEX.fullmatch(decision["decision"]) and identifier(decision["ticket"]))
    release.verify("approval", decision, signed["approval"], access.site.cfg)
    return body


def apply(access, signed, box, *, ref=None):
    """Commit isolation before the external write. A crash must not lead to a second write."""
    site = access.site
    store = site.store
    body = verify_signed(access, signed)
    ticket = signed["decision"]["ticket"]
    if body["operation"] == "revoke":
        require(access.active() and callable(access.directory.revoke_if_current))
        alert = body["proof"]["body"]
        item = _same(access, alert, ref)
        issuance = alert["issuance"]
    else:
        require(ref is None)
    require(not store.conn.in_transaction, "apply outside a caller transaction")
    with store.atomic():
        store._run("UPDATE kv SET value=value WHERE key='control_owner'")
        require(signed["decision"] == _decision(access, signed["packet"], box, ticket)
                and site.clock() < body["expires"], "approval changed or expired")
        if body["operation"] == "enable":
            require(not store.get(SLOT), "object guard already installed")
            store.put(SLOT, signed)
            site._record(0, "object_enabled", digest(signed))
            return {"state": "active"}
        require(store._run("""INSERT OR IGNORE INTO control_credential_actions
            VALUES(?,?,?,'executing',?,?)""", (issuance, ticket, access.binding, int(site.clock()),
                                               item["expires"])).rowcount == 1, "issuance already claimed")
        site._record(0, "credential_isolated", issuance)
    try:
        # The issuer must check the entire generation and deadline atomically with its write.
        if site.clock() < body["expires"]:
            access.directory.revoke_if_current(dict(item), body["expires"], site.clock)
    except Exception:
        # Even a timeout can mean the write committed. Read back instead of retrying.
        pass
    return reconcile(access, ticket, ref, after_write=True)


def reconcile(access, ticket, ref, *, after_write=False):
    site = access.site
    rows = site.store._all("SELECT * FROM control_credential_actions WHERE ticket=? AND binding=?",
                           (ticket, access.binding))
    require(len(rows) == 1, "unknown credential action")
    issuance = rows[0]["issuance"]
    try:
        fresh = access.credential(ref)
    except Exception:
        fresh = None
    if fresh and (access.issuance(fresh) != issuance or fresh["expires"] != rows[0]["expires"]):
        require(after_write, "read back the approved issuance")
        fresh = None
    state = "revoked" if fresh and fresh["state"] == "revoked" else "unconfirmed"
    with site.store.atomic():
        changed = site.store._run("""UPDATE control_credential_actions SET state=?,updated=?
            WHERE ticket=? AND state=? AND state<>?""",
            (state, int(site.clock()), ticket, rows[0]["state"], state))
        if changed.rowcount:
            site._record(0, "credential_" + state, issuance)
        state = site.store._all("SELECT state FROM control_credential_actions WHERE ticket=?", (ticket,))[0]["state"]
    return {"state": state, "ticket": ticket}


def status(access):
    store = access.site.store
    return {"active": access.active(), "binding": access.binding,
            "incidents": [dict(r) for r in store._all(
                "SELECT * FROM control_object_incidents ORDER BY ts DESC LIMIT 100")],
            "responses": [dict(r) for r in store._all(
                "SELECT * FROM control_credential_actions ORDER BY updated DESC LIMIT 100")]}
