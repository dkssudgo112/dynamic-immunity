"""Separate role workers exchange immutable decisions through an operator-owned artifact directory."""
from __future__ import annotations

import subprocess
from pathlib import Path

from ..control import gates, release, service
from ..control.model import canonical, digest, name, require
from ..defender.authors import adapter_route as writer
from ..defender.inbox import Inbox
from ..defender.providers import ProviderError
from ..immune import hyper
from . import discovery as d
from . import learning, site, trial

ROLES = ("designer", "validator", "approver", "publisher", "pilot", "site")
FAILURES = d.UNSAFE + (ProviderError, RecursionError, subprocess.SubprocessError)


def read_optional(path):
    try:
        return service.read(path)
    except FileNotFoundError:
        return None


def config_at(path):
    config = service.read(path)
    require(isinstance(config, dict))
    config.setdefault("role", "designer")
    require(config["role"] in ROLES, "unknown adapter worker role")
    require(isinstance(config.get("spec"), dict))
    for field in ("training", "evaluation", "probes", "health", "exchange", "key", "feedback"):
        if field in config:
            require(type(config[field]) is str and config[field], "expected a local path")
            source = Path(config[field])
            if not source.is_absolute():
                source = Path(path).resolve().parent / source
            config[field] = str(source.resolve())
    if config["role"] == "designer":
        config.setdefault("exchange", str(Path(path).resolve().parent / "exchange"))
        spec = config["spec"]
        if "targets" not in spec:
            require(spec.get("mode", "observe") == "observe", "gate targets need explicit registration")
            rows = service.read(config["training"])
            require(isinstance(rows, list) and rows and len(rows) <= d.LIMIT)
            spec["targets"] = sorted({row["target"] for row in rows})
    profile = d.contract(config["spec"])
    require("exchange" in config)
    if config["role"] in ("designer", "approver", "site"):
        require("key" not in config, "never give this worker a signing key")
    trust = config.get("trust", {})
    if config["role"] != "designer" or trust:
        require(trust["tenant"] == profile["tenant"])
        release.pins(trust)
    return config


def site_config(config):
    require(config["role"] in ("pilot", "site"))
    node = name(config["node"])
    require((config["role"] == "pilot") == (node == config["trust"]["canary"]), "role and node disagree")
    return {**config["trust"], "registration": d.contract(config["spec"]),
            "node": node, "panel_env": config["panel_env"]}


class Worker:
    scheduled = False       # the timer runs it, and nobody sits in front of it
    def __init__(self, engine, config, outbox=None):
        self.engine, self.store, self.outbox = engine, engine.store, outbox
        self.cfg, self.spec = config, config["spec"]
        self.role = config["role"]
        self.profile = d.contract(self.spec)
        self.scope = site.identity(self.profile)
        self.trust = {**config.get("trust", {}), "registration": self.profile}
        self.folder = Path(config["exchange"]) / self.scope
        self.prefix = "onboard_" + self.scope + "_"
        self.clock = engine.clock
        with self.store.atomic():
            bound = self.store.get("adapter_home_role")
            require(bound is None or bound == self.role, "use a separate home for each adapter role")
            if bound is None:
                self.store.put("adapter_home_role", self.role)
        self.guard = (site.Guard(self.store, site_config(config), self.clock)
                      if self.role in ("site", "pilot") else None)

    def _read(self, kind):
        return read_optional(self.folder / (kind + ".json"))

    def _write(self, kind, value):
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        data = canonical(value)
        require(len(data) <= service.FILE_LIMIT)
        gates.atomic_write(self.folder / (kind + ".json"), data)

    def _prior(self):
        artifact = self._read("fleet")
        if artifact is None:
            require(not self.store.get(self.prefix + "highest"), "missing verified release history")
            return None
        require(artifact["release"]["ring"] == "fleet")
        policy = release.verify_release(artifact, self.trust, self.clock(), installed=True)
        highest = self.store.get(self.prefix + "highest", 0)
        require(policy["revision"] >= highest, "stale fleet pointer")
        if policy["revision"] > highest:
            self.store.put(self.prefix + "highest", policy["revision"])
        return policy

    def _training(self):
        """A private operator-owned append-only feed supplements the initial labelled panel."""
        rows = service.read(self.cfg["training"])
        require(isinstance(rows, list))
        if self.cfg.get("feedback"):
            from ..control.model import parse
            with Path(self.cfg["feedback"]).open("rb") as source:
                while True:
                    line = source.readline(65537)
                    if not line:
                        break
                    require(len(line) <= 65536, "oversized feedback record")
                    if not line.endswith(b"\n"):
                        break
                    require(len(rows) < d.LIMIT, "rotate the reviewed panel")
                    rows.append(parse(line))
        return d.samples(rows, self.profile)

    def tick(self):
        if self.guard:
            result = self._deploy()
        else:
            action = {"designer": self._design, "validator": self._validate, "approver": self._request,
                      "publisher": self._publish}[self.role]
            result = action()
        result.update(role=self.role, system=self.profile["system"], at=int(self.clock()))
        self.store.put(self.prefix + "last", result)
        return result

    def _writer(self, now, reviewer=None):
        return writer(self.cfg, self.store, now, self.engine.config.get("defender"), reviewer=reviewer)

    def _design(self):
        """Learning reruns on new reviewed observations and periodically exercises existing defenses."""
        require(self.engine.config["learning"]["enabled"], "learning is disabled in this home")
        rows = self._training()
        dataset = digest(rows)
        now = int(self.clock())
        stamp = self.store.get(self.prefix + "design", {})
        proposal, research_calls = None, 0
        period = self.cfg.get("exercise_seconds", 21600)
        require(type(period) is int and 60 <= period <= 2592000)
        if stamp.get("dataset") == dataset and stamp.get("contract") == self.profile["contract"]:
            if now < stamp["next"]:
                return {"stage": "unchanged", "revision": stamp.get("revision")}
            saved = self.store.get(self.prefix + "candidate")
            result = {"stage": "rehearsal", "revision": stamp.get("revision")}
            if saved:
                provider = self._writer(now) if self.cfg.get("research") is True else None
                metrics, better = trial.rehearse(self.spec, saved["policy"], rows, provider)
                result.update(metrics)
                if better and self._prior() == saved["policy"]:
                    # The live parent must already have completed its rollout. Never displace a pending review.
                    proposal, research_calls = better, metrics["model_calls"]
                history = self.prefix + "exercises"
                self.store.put(history, ([dict(result, at=now)] + self.store.get(history, []))[:64])
                if self._read("candidate") is None:
                    self._write("candidate", saved)
            self.store.put(self.prefix + "design", {**stamp, "next": now + period})
            if proposal is None:
                return result
        # Ignore unknown system text when choosing the writer. Only the private role config opts in.
        prior = self._prior()
        owner = self.store.get(self.prefix + "revision", 0)
        revision = max(owner, prior["revision"] if prior else 0) + 1
        learner = hyper.current(self.engine) if self.engine.config["learning"].get("authored", True) else None
        provider = self._writer(now)
        reviewer = self._writer(now, self.profile["reviewer"]) if "reviewer" in self.profile else None
        attempt = digest([self.profile["contract"], dataset])
        require(attempt not in self.store.get(self.prefix + "hold", []),
                "previously rejected evidence requires new reviewed cases")
        failed = self.store.get(self.prefix + "failed", {})
        again = failed.get("attempt") == attempt
        if self.scheduled and provider and again and now < failed["until"]:
            return {"stage": "waiting_to_retry", "until": failed["until"]}
        try:
            result, calls = trial.inspect_candidate(self.spec, rows, learner, provider, prior, revision,
                                                    proposed_mapping=proposal, reviewer=reviewer)
        except trial.HeldOutFailure:
            self.store.put(self.prefix + "hold", ([attempt] + self.store.get(self.prefix + "hold", []))[:64])
            raise
        except Exception:
            # The timer comes round every minute, and each round pays the author. The same examples wait twice as long each time.
            times = failed["times"] + 1 if again else 1
            self.store.put(self.prefix + "failed", {"attempt": attempt, "times": times, "until": now + min(86400, 300 * 2 ** min(times - 1, 9))})
            raise
        draft = result["policy"]
        report = {"stage": "candidate", "revision": revision, "candidate": digest(result),
                  "reviewer": draft["mapping"].get("review", {}).get("author"),
                  "projections": {op: item["author"] for op, item in draft.get("projection", {}).items()},
                  "author": draft["mapping"]["author"], "source_format": draft["mapping"]["format"],
                  "capabilities": d.capabilities(self.spec),
                  "adapter": digest(draft["mapping"]), "model_calls": calls + research_calls,
                  "normal_patterns": len(draft["normal"]), "rules": sum(map(len, draft["rules"].values())),
                  "training": result["training"], "holdout": result["holdout"]}
        with self.store.atomic():
            require(self.store.get(self.prefix + "revision", 0) == owner, "concurrent registration")
            self._write("candidate", result)
            self.store.put(self.prefix + "revision", revision)
            self.store.put(self.prefix + "candidate", result)
            self.store.put(self.prefix + "design", {"contract": self.profile["contract"], "dataset": dataset,
                                                    "revision": revision, "next": now + period})
        if self.outbox:
            self.outbox.notify("control", "Adapter ready for independent review",
                               f"Review {self.profile['system']} v{revision}. Digest {digest(result)}.",
                               dedupe="adapter-" + digest(result))
        return report

    def review(self):
        require(self.role == "approver", "review in the approval home")
        packet = self._read("validated")
        policy = release.check_validation(packet, self.trust, self.clock())
        mapping = policy["mapping"]
        audit = packet["body"]["audit"]
        decision = self.store.get(self.prefix + "review", {})
        require(decision.get("binding") == digest(packet), "approval ticket has a different binding")
        decoded = {}
        for target, rules in policy["rules"].items():
            decoded[target] = []
            for rule in rules:
                bits = int(rule["mask"], 16)
                decoded[target].append({col["path"]: token for i, col in enumerate(mapping["columns"])
                                        for j, token in enumerate(col["values"])
                                        if bits & (1 << (i * d.MAX_VALUES + j))})
        return {**decision, "system": policy["system"], "mode": policy["mode"], "revision": policy["revision"],
                "expires": packet["body"]["expires"], "targets": policy["targets"], "adapter": mapping,
                "normal_patterns": len(policy["normal"]), "conditions": decoded,
                "optimization": audit.get("optimization"),
                "interface": policy.get("interface"), "projection": policy.get("projection"),
                "independent_before": audit["before"], "independent_after": audit["after"]}

    def renew(self):
        """Manually retry an expired validation or unanswered ticket, never carry a decision forward."""
        if self.role == "approver":
            return self._request(renew=True)
        require(self.role == "validator", "renew in the approval or validation home")
        prior = self._read("validated")
        release.check_validation(prior, self.trust, self.clock(), installed=True)
        require(self.clock() >= prior["body"]["expires"], "validation is still live")
        return self._validate(expired=prior["body"]["audit"]["candidate"])

    def _validate(self, expired=None):
        candidate = self._read("candidate")
        if not candidate:
            return {"stage": "awaiting_candidate"}
        if expired:
            require(expired == digest(candidate), "candidate changed, perform a new validation")
        elif self.store.get(self.prefix + "validated") == digest(candidate) and self._read("validated"):
            return {"stage": "already_validated"}
        prior = self._prior()
        trust = dict(self.trust, panel_env=self.cfg["panel_env"])
        packet = trial.validate(candidate, self.spec, self._training(),
                                service.read(self.cfg["evaluation"]), trust, self.cfg["key"], self.clock(), prior)
        self._write("validated", packet)
        self.store.put(self.prefix + "validated", digest(candidate))
        audit = packet["body"]["audit"]
        return {"stage": "validated", "revision": candidate["policy"]["revision"],
                "optimization": audit.get("optimization"),
                "before": audit["before"], "after": audit["after"], "binding": digest(packet)}

    def _request(self, renew=False):
        packet = self._read("validated")
        if not packet:
            return {"stage": "awaiting_validation"}
        now = self.clock()
        slot = self.prefix + "review"
        with self.store.atomic():
            saved = self.store.get(slot, {})
            if renew:
                require(saved.get("binding") == digest(packet) and
                        self.outbox.get(saved["ticket"])["decision"] == "expired",
                        "only unanswered expired tickets can be renewed")
            if renew or saved.get("binding") != digest(packet):
                identifier = release.request(packet, self.trust, self.outbox, now)
                saved = {"binding": digest(packet), "ticket": identifier}
                self.store.put(slot, saved)
            decision = self.outbox.get(saved["ticket"])["decision"]
        return {"stage": decision or "awaiting_approval", **saved}

    def sign(self, identifier, key):
        """An explicit operator action. No key in a background approval worker."""
        require(self.role == "approver" and self.store.get(self.prefix + "review", {}).get("ticket") == identifier)
        packet = self._read("validated")
        signed = release.approve(packet, self.trust, self.outbox, identifier, key, self.clock())
        require(signed["decision"]["grant"] == self.store.get(self.prefix + "review")["binding"])
        self._write("approved", signed)
        return {"stage": "countersigned", "ticket": identifier}

    def _publish(self):
        approved = self._read("approved")
        if not approved:
            return {"stage": "awaiting_countersignature"}
        binding = digest(approved)
        if self.store.get(self.prefix + "published") == binding:
            return {"stage": "published"}
        now = self.clock()
        policy = release.check_approval(approved, self.trust, now)
        learning.follows(policy, self._prior(), self.profile)
        slot = self.prefix + "canary"
        if self.store.get(slot) != binding:
            self._write("pilot", release.publish(approved, self.trust, self.cfg["key"], now))
            self.store.put(slot, binding)
            return {"stage": "pilot_published", "revision": policy["revision"]}
        proof = self._read("witness")
        if not proof or proof.get("health", {}).get("grant") != binding:
            return {"stage": "awaiting_pilot"}
        artifact = release.publish(approved, self.trust, self.cfg["key"], now, proof)
        with self.store.atomic():
            self._write("fleet", artifact)
            self.store.put(self.prefix + "published", binding)
            self.store.put(self.prefix + "highest", policy["revision"])
        return {"stage": "fleet_published", "revision": policy["revision"]}

    def _deploy(self):
        site_node = self.guard
        probes = None
        try:
            probes = read_optional(self.cfg["probes"])
        except FAILURES:
            pass
        error = False
        try:
            artifact = self._read("pilot" if site_node.canary else "fleet")
            slot = site_node.sync()
            if artifact and artifact != slot.get("current") and site.current(artifact)["revision"] > slot.get("high", 0):
                site_node.install(artifact, probes)
        except FAILURES:
            error = True
        try:
            health = service.read(self.cfg["health"])
        except FAILURES:
            health = None
        stage = site_node.monitor(probes, health)
        if stage == "healthy" and site_node.canary:
            self._write("witness", site_node.witness(self.cfg["key"]))
        elif stage == "rollback" and site_node.canary:
            # Revoke an unconsumed pilot attestation on this transport immediately.
            self._write("witness", {})
        status = site_node.status()
        if self.outbox and status["observations"].get("drift"):
            self.outbox.notify("control", "Adapter schema drift", f"Check {site_node.node} for new product fields.",
                               severity="warning", dedupe=f"adapter-drift-{self.scope}-{status['high']}")
        if self.outbox and (error or stage == "rollback"):
            self.outbox.notify("control", "Adapter rollout needs review", f"Site {site_node.node}. Stage {stage}.",
                               severity="warning", dedupe=f"onboard-{self.scope}-{status['high']}-{stage}")
        return {"stage": stage, "installation_error": error,
                **{k: v for k, v in status.items() if k != "history"}}

    def status(self):
        result = {"registration": d.capabilities(self.spec), "last": self.store.get(self.prefix + "last"),
                  "role": self.role}
        if self.guard:
            result.update(self.guard.status())
        if self.role == "designer":
            result["research"] = self.store.get(self.prefix + "design", {})
            result["model_budget"] = self.store.get("adapter_calls", {})
            result["exercises"] = self.store.get(self.prefix + "exercises", [])[:5]
        return result


def register(engine, path, outbox=None):
    path = str(Path(path).resolve(strict=True))
    config = config_at(path)
    require(config["role"] == "designer", "only design work can be registered with Defender")
    worker = Worker(engine, config, outbox)
    registered = engine.store.get("adapter_registry", {})
    require(len(registered) < 64 or worker.scope in registered, "registration limit")
    # Do not enroll failed sign-ins or failed examples for unattended retries.
    result = worker.tick()
    with engine.store.atomic():
        registry = engine.store.get("adapter_registry", {})
        registry[worker.scope] = {"path": path, "pin": digest(config)}
        require(len(registry) <= 64, "registration limit")
        engine.store.put("adapter_registry", registry)
    if engine.config["learning"]["enabled"]:
        interval = (engine.config.get("defender", {}).get("timers") or {}).get("onboard", 60)
        if interval and interval > 0:
            Inbox(engine.store, engine.clock).schedule("onboard", "onboard", interval, first_in=interval)
    return result


def refresh(engine, outbox=None):
    """Timers can only run pinned, non-signing designer jobs. A single bad registration cannot starve the rest."""
    summaries = []
    for handle, entry in engine.store.get("adapter_registry", {}).items():
        try:
            cfg = config_at(entry["path"])
            require(cfg["role"] == "designer" and digest(cfg) == entry["pin"], "configuration changed")
            worker = Worker(engine, cfg, outbox)
            worker.scheduled = True
            summaries.append(worker.tick())
        except FAILURES:
            summaries.append({"stage": "review_required", "registration": handle})
            if outbox:
                outbox.notify("control", "Adapter registration requires review",
                              f"Inspect registration {handle} locally.", severity="warning", dedupe="review-" + handle)
    return summaries
