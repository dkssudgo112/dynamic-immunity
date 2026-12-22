"""Independent local enforcement. No central RPC, LLM or vendor administrator token on the decision path."""
from __future__ import annotations

import json
import secrets

from . import persistence, release, stream
from .model import (
    IMMUTABLE,
    PERSISTENCE,
    PRESENCE,
    RECOVERY,
    SUBJECTS,
    TARGETS,
    digest,
    exact,
    follows,
    name,
    require,
    secret,
    subject,
)
from .object_access import FIELDS, SLOT, Access
from .policy import assess, samples


def claims(config, request):
    require(isinstance(request, dict) and set(request) <= set(SUBJECTS) | {"target"}, "invalid operation context")
    key = secret(config["identity_env"])
    return {k: subject(key, config["tenant"], k, request.get(k)) for k in SUBJECTS}


def scope(target):
    domain, action = target.split(".")
    if domain == "host":
        return "asset"
    return "session" if action == "session" else "actor"


def recovery_ticket(config, request, key, now):
    target = request["target"]
    ids = claims(config, request)
    require(target in RECOVERY and target in config["targets"] and ids["actor"] and ids["asset"],
            "a recovery operation needs both actor and resource")
    body = {"context": digest([target, ids]), "node": config["node"], "tenant": config["tenant"],
            "issued": int(now), "expires": int(now) + 120, "nonce": secrets.token_hex(32)}
    signature = release.sign("recovery", body, key)
    release.verify("recovery", body, signature, config)
    return {"body": body, "signature": signature}


def _scopes(target, matched):
    kind = scope(target)
    if kind == "asset":
        # Never infer a host isolation target solely from another product's log.
        return {("asset", v["asset"]) for v in matched if v["fact"].startswith("host.") and v["asset"]}
    if kind == "session":
        domain = target.split(".")[0] + "."
        return {(kind, v[kind]) for v in matched if v["fact"].startswith(domain) and v[kind]}
    return {(kind, v[kind]) for v in matched if v[kind]}


def restrictions(policy, signals, targets, now):
    """Compile a bounded time lease. Its end is derived from evidence time, not polling time."""
    if not policy:
        return []
    result = {}
    for clause in policy["clauses"]:
        matched = stream.evidence(signals, clause)
        if not matched:
            continue
        # Polling a live session must never renew a restriction based on old evidence.
        signals_at = [v["time"] for v in matched if v["fact"] not in PRESENCE and v["fact"] != PERSISTENCE]
        if not signals_at:
            continue
        deadline = min(int(now), max(signals_at)) + policy["ttl"]
        if deadline <= now:
            continue
        for target in sorted(set(policy["targets"]) & set(targets)):
            for kind, owner in sorted(_scopes(target, matched)):
                entry = {"target": target, "kind": kind, "subject": owner, "until": deadline,
                         "tenant": policy["tenant"], "revision": policy["revision"]}
                key = (target, kind, owner)
                if key not in result or deadline > result[key]["until"]:
                    result[key] = entry
    return list(result.values())


class Node:
    def __init__(self, store, settings, clock, *, authority=None):
        self.store, self.cfg, self.clock = store, settings, clock
        require("registration" not in settings, "registered adapters require a product guard")
        release.pins(settings)
        name(settings["node"])
        require(settings["audience"] == settings["node"], "wrong local destination")
        require(settings.get("targets") and all(t in TARGETS for t in settings["targets"]), "invalid node scope")
        require(settings["node"] != "central", "central service cannot act as a node")
        require(type(settings.get("max_subjects", 512)) is int and 1 <= settings.get("max_subjects", 512) <= 10000,
                "invalid local containment budget")
        stream.bind(store, settings)
        self.objects = Access(self, authority) if "object_access" in settings else None
        require(self.objects or authority is None, "missing object configuration")
        if self.objects:
            self.objects.active()   # Reject a changed scope before it could omit a previously protected target.
        store._run("""CREATE TABLE IF NOT EXISTS control_leases(
            id TEXT PRIMARY KEY, revision INTEGER, target TEXT, kind TEXT, subject TEXT,
            until_ts INTEGER, status TEXT, receipt TEXT)""")
        store._run("CREATE INDEX IF NOT EXISTS control_target ON control_leases(revision,target,subject,until_ts)")
        store._run("CREATE TABLE IF NOT EXISTS control_recovery(nonce TEXT PRIMARY KEY, deadline INTEGER)")
        store._run("""CREATE TABLE IF NOT EXISTS control_audit(
            ts INTEGER, revision INTEGER, kind TEXT, reference TEXT)""")
        self._version = None
        self.active = None
        self.sync()

    def _record(self, revision, kind, reference):
        self.store._run("INSERT INTO control_audit VALUES (?,?,?,?)",
                        (int(self.clock()), revision, kind, reference))

    def history(self):
        return [dict(row) for row in self.store._all(
            "SELECT * FROM control_audit ORDER BY rowid DESC LIMIT 100")]

    def sync(self):
        """Verify on startup and changes, including when another process committed the rollout."""
        with self.store.batch():
            # Another process can enroll this home after this node was constructed.
            # Never dispatch via an earlier scope that omits the newly protected operation.
            installed = self.store.get(SLOT)
            if installed:
                require(self.objects and installed["packet"]["body"]["binding"] == self.objects.binding,
                        "reload approved object configuration")
            slot = self.store.get("control_slot", {})
            version = digest(slot.get("current"))
            if version != self._version:
                current = slot.get("current")
                self.active = (self._check(current, installed=True) if current else None)
                self._version = version
            return slot

    def _check(self, artifact, *, installed=False):
        policy = release.verify_release(artifact, self.cfg, self.clock(), installed=installed)
        canary = self.cfg["node"] == self.cfg["canary"]
        require((artifact["release"]["ring"] == "canary") == canary, "wrong deployment ring")
        require(set(policy["targets"]) & set(self.cfg["targets"]), "no approved local target")
        require(any(scope(target) == "actor" or any(f.startswith(target.split(".")[0] + ".")
                    for clause in policy["clauses"] for f in clause)
                    for target in set(policy["targets"]) & set(self.cfg["targets"])), "no supported local subject")
        require(policy["ttl"] <= self.cfg.get("max_ttl", 300), "lease exceeds site maximum")
        return policy

    def install(self, artifact):
        policy = self._check(artifact)
        slot = self.sync()
        require(policy["revision"] > slot.get("high", 0), "replayed or revoked release")
        follows(policy, self.active)
        require(not slot.get("current") or slot.get("healthy"), "prior release is still in observation")
        state = {"current": artifact, "previous": slot.get("current"), "high": policy["revision"],
                 "start": int(self.clock()), "rounds": 0, "samples": 0, "errors": 0, "healthy": False}
        with self.store.atomic():
            require(self.store.get("control_slot", {}) == slot, "concurrent rollout")
            if self.active:
                leases = self.store._all("SELECT * FROM control_leases WHERE revision=? AND until_ts>?",
                                         (self.active["revision"], self.clock()))
                for row in leases:
                    self._issue({"target": row["target"], "kind": row["kind"], "subject": row["subject"],
                                 "until": row["until_ts"], "tenant": policy["tenant"], "revision": policy["revision"]})
            self.store.put("control_slot", state)
            self._record(policy["revision"], "installed", digest(artifact))
            # Keep valid containment across additive upgrades.
            self.store._run("UPDATE control_events SET processed=0 WHERE tenant=? AND ts>?",
                            (self.cfg["tenant"], self.clock() - stream.WINDOW))
            self.sync()
            self.drain()
        return self.status()

    def _issue(self, action):
        key = digest(action)
        if self.store._run("INSERT OR IGNORE INTO control_leases VALUES (?,?,?,?,?,?,?,?)",
                           (key, action["revision"], action["target"], action["kind"], action["subject"],
                            action["until"], "waiting", "")).rowcount:
            return key

    def drain(self):
        slot = self.sync()
        policy = self.active
        now = self.clock()
        issued, refused = [], []
        subjects = set()

        def contain(pivot, events, approved=policy):
            for action in restrictions(approved, events, self.cfg["targets"], now):
                if action["subject"] not in subjects and len(subjects) >= self.cfg.get("max_subjects", 512):
                    refused.append(action["target"])
                    continue
                subjects.add(action["subject"])
                key = self._issue(action)
                if key:
                    issued.append(key)
        extra = {}
        with self.store.atomic():
            require(self.store.get("control_slot", {}) == slot, "concurrent rollout")
            if policy:
                subjects.update(row["subject"] for row in self.store._all(
                    "SELECT DISTINCT subject FROM control_leases WHERE revision=? AND until_ts>?",
                    (policy["revision"], now)))
            result = stream.process(self.store, self.cfg["tenant"], now, contain)
            if "inventory" in self.cfg:
                report, signals, _ = persistence.refresh(self.store, self.cfg, now)
                extra["inventory"] = report
                clauses = [c for c in policy["clauses"] if PERSISTENCE in c] if policy else []
                if clauses and signals:
                    audit = slot["current"]["release"]["signed"]["validated"]["body"]["audit"]
                    require(audit["inventory"] == persistence.policy_binding(self.cfg), "inventory binding changed")
                    selected = dict(policy, clauses=clauses)
                    for actor, current in signals.items():
                        # No inferred identity from a session, workstation or IP. Either arrival order works.
                        rows = self.store._all(
                            "SELECT data FROM control_events WHERE tenant=? AND actor=? AND ts>? AND ts<=? "
                            "ORDER BY ts,id LIMIT 257", (self.cfg["tenant"], actor, now - stream.WINDOW, now))
                        if len(rows) > 256:
                            refused.append("inventory")
                            continue
                        witnesses = [json.loads(row["data"]) for row in rows]
                        witnesses = [e for e in witnesses if e["zone"] != current["zone"]
                                     and e["source"] != current["source"] and e["fact"] != PERSISTENCE]
                        if witnesses:
                            contain(current, [*witnesses, current], selected)
            if issued:
                self._record(policy["revision"], "issued", digest(sorted(issued)))
            if refused:
                self._record(policy["revision"], "budget_exceeded", digest(sorted(refused)))
            self.store._run("DELETE FROM control_leases WHERE until_ts<=?", (now,))
            self.store._run("DELETE FROM control_recovery WHERE deadline<=?", (now,))
            self.store._run("DELETE FROM control_audit WHERE ts<?", (now - 90 * 86400,))
        return {"processed": result["processed"], "issued": len(issued), "over_budget": len(refused), **extra}

    def check(self, request: dict, ticket=None) -> dict:
        with self.store.atomic():
            return self._check_operation(request, ticket)

    def _check_operation(self, request, ticket):
        self.sync()
        target = request.get("target")
        if self.objects and target in self.objects.actions:
            ids = claims(self.cfg, {k: v for k, v in request.items() if k not in FIELDS})
            return self._decide(target, ids, ticket, context=request)
        ids = claims(self.cfg, request)
        return self._decide(target, ids, ticket)

    def _decide(self, target, ids, ticket, *, context=None):
        """Caller holds the transaction and has derived identities from authenticated local context."""
        require(target in self.cfg["targets"], "unregistered local target")
        require(ids[scope(target)], "missing trusted subject for this operation")
        if target in IMMUTABLE:
            return {"decision": "deny", "reason": "immutable"}
        if target in RECOVERY:
            require(ids["asset"], "missing recovery resource")
            if not ticket:
                return {"decision": "deny", "reason": "independent recovery authorization required"}
            exact(ticket, ("body", "signature"))
            body = ticket["body"]
            exact(body, ("context", "node", "tenant", "issued", "expires", "nonce"))
            now = self.clock()
            require(body["context"] == digest([target, ids]) and body["tenant"] == self.cfg["tenant"]
                    and body["node"] == self.cfg["node"] and body["issued"] <= now < body["expires"]
                    and body["expires"] - body["issued"] <= 120, "invalid recovery context")
            release.verify("recovery", body, ticket["signature"], self.cfg)
            require(self.store._run("INSERT OR IGNORE INTO control_recovery VALUES(?,?)",
                                    (body["nonce"], body["expires"])).rowcount, "replayed recovery authorization")
            self._record(0, "recovery", digest(ticket))
            return {"decision": "pass", "reason": "separate recovery approval"}
        if self.active:
            matches = self.store._all("SELECT id,kind,subject,until_ts FROM control_leases "
                                      "WHERE revision=? AND target=? AND subject=? AND until_ts>? "
                                      "ORDER BY until_ts DESC LIMIT 1",
                                      (self.active["revision"], target, ids[scope(target)], self.clock()))
            for row in matches:
                if ids.get(row["kind"]) == row["subject"]:
                    return {"decision": "deny", "reason": "containment", "lease": row["id"],
                            "until": row["until_ts"]}
        if self.objects and target in self.objects.actions:
            return self.objects.decide(context)
        return {"decision": "pass", "reason": "continue native authorization"}

    def pending(self):
        """Only a trusted local bridge can resolve pseudonyms to vendor objects."""
        self.sync()
        if not self.active:
            return []
        return [dict(row) for row in self.store._all(
            "SELECT id,revision,target,kind,subject,until_ts FROM control_leases "
            "WHERE revision=? AND status='waiting' AND until_ts>? ORDER BY until_ts,id LIMIT 128",
            (self.active["revision"], self.clock())) if row["target"] in self.cfg["targets"]]

    def acknowledge(self, identifier, outcome):
        require(outcome in ("applied", "failed"), "invalid receipt")
        self.sync()
        with self.store.atomic():
            require(self.active and self.store._run(
                "UPDATE control_leases SET status=?,receipt=? WHERE id=? AND status='waiting' AND until_ts>? AND revision=?",
                (outcome, str(int(self.clock())), identifier, self.clock(), self.active["revision"])).rowcount,
                "unknown, expired or already acknowledged action")
            self._record(self.active["revision"], outcome, identifier)

    def probe(self, external, *, service_ok=True):
        """A failed independent service or label check rolls back locally, even with no central process."""
        slot = self.sync()
        require(self.active, "no release installed")
        require("rolled_back" not in slot, "rolled-back release is in quarantine")
        rows = [] if external is None and service_ok is False else samples(external)
        report = assess(self.active, rows)
        now = int(self.clock())
        require(now >= slot.get("end", slot["start"]), "clock moved backwards")
        if service_ok:
            require(report["detected"] + report["missed"] >= 2 and report["normal"] + report["false_positive"] >= 2,
                    "both labelled outcomes required")
        failed = not service_ok or report["false_positive"] or report["missed"]
        if not failed:
            for clause in self.active["clauses"]:
                require(sum(set(clause) <= set(r["facts"]) for r in rows if r["label"] == "incident") >= 2,
                        "probe does not cover every branch")
        if failed:
            prior = slot["previous"]
            if prior:
                self._check(prior, installed=True)
            state = {"high": slot["high"], "current": prior, "previous": None, "healthy": bool(prior),
                     "rolled_back": self.active["revision"], "errors": 1, "start": now, "end": now,
                     "rounds": 0, "samples": 0}
        else:
            state = dict(slot, end=now, rounds=slot["rounds"] + 1, samples=slot["samples"] + len(rows),
                         first=slot.get("first", now))
            state["healthy"] = state["rounds"] >= 2 and now - state["first"] >= max(30, self.cfg.get("soak_seconds", 60))
        with self.store.atomic():
            require(self.store.get("control_slot") == slot, "concurrent observation")
            self.store.put("control_slot", state)
            if failed:
                self._record(slot["high"], "rollback", digest(report))
                self.store._run("DELETE FROM control_leases WHERE revision=?", (self.active["revision"],))
                self.store._run("UPDATE control_events SET processed=0 WHERE ts>?", (now - stream.WINDOW,))
            elif state["healthy"] and not slot["healthy"]:
                self._record(slot["high"], "healthy", digest(report))
            self.sync()
            if failed and self.active:
                self.drain()
        return {"rolled_back": bool(failed), "grade": report, "status": self.status()}

    def attest(self, key):
        slot = self.sync()
        require(self.cfg["node"] == self.cfg["canary"] and slot.get("healthy") and not slot.get("errors"),
                "canary not healthy")
        signed = slot["current"]["release"]["signed"]
        health = {field: slot[field] for field in ("start", "end", "samples", "errors", "rounds")}
        health.update(start=slot["first"], canary=self.cfg["node"], grant=digest(signed))
        proof = {"health": health, "witness": release.sign("witness", health, key)}
        release.check_witness(proof, signed, self.cfg, self.clock())
        return proof

    def status(self):
        slot = self.sync()
        return {"node": self.cfg["node"], "high": slot.get("high", 0),
                "active": self.active["revision"] if self.active else None, "healthy": slot.get("healthy", False),
                "rollback": slot.get("rolled_back"), "waiting": len(self.pending())}
