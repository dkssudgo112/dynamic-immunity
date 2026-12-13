"""Independent local authority for atomic adapter+policy installation and per-operation checks."""
from __future__ import annotations

import time

from ..control import adapters, release
from ..control.model import FACTS, digest, exact, name, require
from . import bridge, discovery, learning, trial


def identity(profile):
    return digest([profile["tenant"], profile["system"]])


def current(artifact):
    return artifact["release"]["signed"]["validated"]["body"]["policy"]


class Guard:
    """One site's gate. Only trust callers which already authenticated the actor and operation."""
    def __init__(self, store, config, clock=time.time):
        self.store, self.cfg, self.clock = store, config, clock
        self.profile = config["registration"]
        self.node = name(config["node"])
        self.canary = self.node == config["canary"]
        require(config["tenant"] == self.profile["tenant"])
        release.pins(config)
        self.prefix = "adapter_site_" + identity(self.profile) + "_"
        self.slot = self.prefix + "slot"
        self._version, self.active = None, None
        self.sync()

    def _verify(self, artifact, installed=False):
        policy = release.verify_release(artifact, self.cfg, self.clock(), installed=installed)
        require((artifact["release"]["ring"] == "canary") == self.canary, "wrong deployment ring")
        return policy

    def sync(self):
        with self.store.batch():
            slot = self.store.get(self.slot, {})
            require(not slot or slot["node"] == self.node, "use a separate home for this site")
            version = digest(slot.get("current"))
            if version != self._version:
                self.active = self._verify(slot["current"], True) if slot.get("current") else None
                self._version = version
            return slot

    def _transition(self, old, new, event):
        with self.store.atomic():
            require(self.store.get(self.slot, {}) == old, "concurrent rollout")
            key = self.prefix + "history"
            row = {"at": int(self.clock()), "event": event, "high": new["high"],
                   "active": current(new["current"])["revision"] if new.get("current") else None}
            self.store.put(key, ([row] + self.store.get(key, []))[:100])
            self.store.put(self.slot, new)
            self.sync()

    def install(self, artifact, probes):
        policy = self._verify(artifact)
        old = self.sync()
        require(policy["revision"] > old.get("high", 0), "replayed or withdrawn adapter")
        require(not old.get("current") or old.get("healthy"), "previous release still in observation")
        parent = self.active
        if old.get("withdrawn_release") and policy["parent"] == digest(current(old["withdrawn_release"])):
            # A failed fleet release may still be the publisher's latest parent.
            # Accept only a strictly newer reviewed descendant, never re-install the withdrawn bytes.
            parent = self._verify(old["withdrawn_release"], installed=True)
            require(parent["revision"] == old["high"], "wrong withdrawn lineage")
            if self.active:
                learning.preserves(policy, self.active)
        learning.follows(policy, parent, self.profile)
        trial.probe(artifact, probes, self.cfg)
        self._transition(old, {"current": artifact, "previous": old.get("current"), "node": self.node,
                               "high": policy["revision"], "start": int(self.clock()), "rounds": 0,
                               "samples": 0, "healthy": False}, "installed")

    def _rollback(self, old, reason):
        prior = old["previous"]
        if prior:
            self._verify(prior, installed=True)
        self._transition(old, {"current": prior, "previous": None, "node": self.node, "high": old["high"],
                               "withdrawn_release": old["current"],
                               "healthy": bool(prior), "withdrawn": old["high"], "reason": reason}, "rollback")
        return "rollback"

    def monitor(self, probes, health):
        """Fresh, site-owned service health and an independent replay are both mandatory."""
        slot = self.sync()
        if not self.active or slot.get("withdrawn"):
            return "waiting"
        now = int(self.clock())
        try:
            exact(health, ("node", "system", "revision", "at", "ok"))
            require(health["node"] == self.node and health["system"] == self.profile["system"]
                    and type(health["revision"]) is int and health["revision"] == self.active["revision"]
                    and type(health["at"]) is int and slot["start"] <= health["at"] <= now
                    and now - health["at"] <= 30 and type(health["ok"]) is bool)
        except discovery.UNSAFE:
            if now - slot["start"] < 30 and not slot.get("rounds"):
                return "awaiting_health"
            return self._rollback(slot, "missing_health")
        if not health["ok"]:
            return self._rollback(slot, "unhealthy")
        try:
            report = trial.probe(slot["current"], probes, self.cfg)
        except discovery.UNSAFE:
            return self._rollback(slot, "failed_replay")
        if health["at"] <= slot.get("end", -1):
            return "same_health"
        new = dict(slot, first=slot.get("first", health["at"]), end=health["at"],
                   rounds=slot["rounds"] + 1, samples=slot["samples"] + report["rows"])
        new["healthy"] = (new["rounds"] >= 2 and
                          new["end"] - new["first"] >= max(30, self.cfg.get("soak_seconds", 60)))
        self._transition(slot, new, "healthy" if new["healthy"] else "observing")
        return "healthy" if new["healthy"] else "observing"

    def witness(self, key):
        slot = self.sync()
        require(self.canary and slot.get("healthy") and not slot.get("withdrawn"), "pilot not healthy")
        signed = slot["current"]["release"]["signed"]
        health = {"grant": digest(signed), "canary": self.node, "start": slot["first"], "end": slot["end"],
                  "samples": slot["samples"], "errors": 0, "rounds": slot["rounds"]}
        proof = {"health": health, "witness": release.sign("witness", health, key)}
        release.check_witness(proof, signed, self.cfg, self.clock())
        return proof

    def check(self, event, *, actor, target):
        require(target in self.profile["targets"], "operation outside the registered scope")
        with self.store.atomic():
            self.sync()
            if not self.active:
                return {"decision": "pass", "reason": "native authorization only", "revision": None}
            try:
                result = learning.evaluate(self.active, event, actor, target, int(self.clock()))
                result["reason"] = ("learned condition" if result["would_deny"] else
                                    "unseen workflow" if result["novel"] else "known workflow")
            except discovery.UNSAFE:
                result = {"decision": "deny" if self.active["mode"] == "gate" else "pass",
                          "would_deny": False, "revision": self.active["revision"], "target": target,
                          "schema_drift": True, "novel": True, "reason": "invalid operation binding"}
            self._count(result)
            return result

    def _count(self, result, operation=None):
        counters = self.store.get(self.prefix + "observations", {})
        if counters.get("revision") != result["revision"]:
            counters = {"revision": result["revision"], "total": 0, "novel": 0, "denied": 0, "drift": 0}
        counters["total"] += 1
        counters["novel"] += int(result["novel"])
        counters["denied"] += int(result["decision"] == "deny")
        counters["drift"] += int(result["schema_drift"])
        counters["last_check"] = int(self.clock())
        if not result["schema_drift"]:
            counters.setdefault("target_at", {})[result["target"]] = counters["last_check"]
        if operation and self.profile["interface"].get("plugin", {}).get("id", "").startswith("haproxy-"):
            route = counters.setdefault("services", {}).setdefault(operation, {"total": 0, "denied": 0})
            route["total"] += 1
            route["denied"] += int(result["decision"] == "deny")
            route["at"] = counters["last_check"]
        self.store.put(self.prefix + "observations", counters)

    def operation(self, request):
        fields = ("tenant", "system", "contract", "actor", "target", "at", "operation", "body")
        dry_run = "dry_run" in request
        exact(request, (*fields, "dry_run") if dry_run else fields)
        if dry_run:
            require(request["dry_run"] is True and request["operation"] == "admitPod"
                    and request["target"] == "cloud.write"
                    and self.profile["interface"]["plugin"]["id"].startswith("pod-"))
        require(all(self.profile[k] == request[k] for k in ("tenant", "system", "contract")))
        actor, target, op = request["actor"], request["target"], request["operation"]
        require(type(actor) is str and actor and actor.isprintable() and actor == actor.strip() and len(actor) <= 128)
        require(type(request["at"]) is int and abs(request["at"] - int(self.clock())) <= 5)
        with self.store.atomic():
            self.sync()
            require(self.active and self.active["mode"] == "gate", "no active gate")
            require(self.active["interface"]["operations"][op]["target"] == target)
            drift = False
            try:
                vector = bridge.request_vector(self.active, op, request["body"])
                deny = learning.restricted(self.active, vector, target)
            except discovery.UNSAFE:
                drift = deny = True
            result = {"decision": "deny" if deny else "pass", "schema_drift": drift,
                      "novel": drift, "revision": self.active["revision"]}
            if not dry_run:
                self._count(dict(result, target=target), op)
            return result

    def evidence(self, event, *, actor, target, destination, source):
        """Opt-in one-way bridge to existing multi-domain correlation. No raw event leaves this gate."""
        require(self.profile["mode"] == "gate", "observation cannot trigger live cross-domain action")
        require(destination["tenant"] == self.profile["tenant"] and source == self.profile["system"])
        settings = destination["sources"][source]
        require(settings["domain"] == self.profile["domain"] and settings["format"] == "json")
        adapters.validate_ingress(destination)
        fact = settings["map"].get(target)
        require(fact in FACTS and fact.startswith(settings["domain"] + "."))
        with self.store.atomic():
            self.sync()
            if not self.active:
                return None
            now = int(self.clock())
            result = learning.evaluate(self.active, event, actor, target, now)
            if not result["would_deny"]:
                return None
            return adapters.seal(destination, adapters.normalize(destination, source, {
                "event": target, "actor": actor, "time": now, "id": digest(event)}))

    def status(self):
        slot = self.sync()
        return {"node": self.node, "active": self.active["revision"] if self.active else None,
                "mode": self.profile["mode"], "healthy": slot.get("healthy", False),
                "withdrawn": slot.get("withdrawn"), "reason": slot.get("reason"),
                "high": slot.get("high", 0), "rounds": slot.get("rounds", 0),
                "observations": self.store.get(self.prefix + "observations", {}),
                "history": self.store.get(self.prefix + "history", [])[:10]}


class Endpoint:
    """A fixed, local operation binding. Never trust a model or remote caller to choose a site."""
    def __init__(self, worker):
        self.guard = worker.guard
        self.cfg = {"targets": worker.profile["targets"], "clients": worker.cfg["clients"],
                    "identity_env": worker.cfg["panel_env"], "monitor_env": worker.cfg.get("monitor_env")}

    def telemetry(self):
        """A monitor gets scoped counters and release health, never a decision or an actor."""
        with self.guard.store.atomic():
            slot = self.guard.sync()
            status = self.guard.status()
            return {**{k: self.guard.profile[k] for k in ("tenant", "system", "contract", "domain", "targets")},
                    **{k: status[k] for k in ("node", "active", "high", "healthy", "mode", "observations")},
                    "pilot": self.guard.canary, "health_at": slot.get("end")}

    def check(self, request):
        if "operation" in request:
            return self.guard.operation(request)
        if "contract" in request:
            exact(request, ("target", "actor", "tenant", "system", "event", "contract"))
            require(all(request[k] == self.guard.profile[k] for k in ("tenant", "system", "contract")))
            with self.guard.store.atomic():
                slot = self.guard.sync()
                require(self.guard.active and self.guard.active["mode"] == "gate" and not self.guard.canary
                        and slot["healthy"] and slot["high"] == self.guard.active["revision"]
                        and 0 <= self.guard.clock() - slot["end"] < 30, "no healthy command policy")
                return self.guard.check(request["event"], actor=request["actor"], target=request["target"])
        exact(request, ("target", "actor", "tenant", "system", "event"))
        require(all(request[key] == self.guard.profile[key] for key in ("tenant", "system")))
        return self.guard.check(request["event"], actor=request["actor"], target=request["target"])
