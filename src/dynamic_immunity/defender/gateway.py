"""Model access policy shared by the Defender, application adapters, research and explicit exercises."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
from pathlib import Path

from . import credentials, transport
from .catalog import ACTIONS, CLIS, DEFAULT_LIMITS, MODEL, PRESETS, ROLES, check, endpoint, offline, valid_id
from .meter import Meter, charge
from .providers import REGISTRY, Provider, ProviderError, Refused

PROBE = "Reply only with the exact text in the user message. No quotes or formatting."


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _money(value):
    return type(value) in (int, float) and 0 <= value <= 100000 and math.isfinite(value)


def _limits(obj):
    bounds = {"daily_calls": 10000000, "daily_tokens": 10**12, "max_input_bytes": 2000000, "max_output_tokens": 131072}
    check(isinstance(obj, dict) and set(obj) <= set(bounds) | {"daily_usd"}, "invalid AI limit")
    for k, v in obj.items():
        if k == "daily_usd":
            check(_money(v), "invalid daily USD ceiling")
        else:
            check(type(v) is int and 0 <= v <= bounds[k] and (k.startswith("daily_") or v > 0),
                  "invalid call, byte or token limit")


def _selection(values, allowed):
    check(isinstance(values, list) and all(isinstance(v, str) and v in allowed for v in values)
          and len(values) == len(set(values)), "unknown or repeated AI permission")


def validate(policy):
    check(isinstance(policy, dict) and set(policy) == {"mode", "profiles", "routes", "limits"})
    check(policy["mode"] in ("off", "local", "routed"))
    _limits(policy["limits"])
    profiles = policy["profiles"]
    check(isinstance(profiles, dict) and len(profiles) <= 64, "at most 64 AI profiles")
    for name, cfg in profiles.items():
        check(valid_id(name) and isinstance(cfg, dict) and set(cfg) <= {
            "provider", "url", "model", "auth", "allow", "actions", "price", "limits", "region"})
        kind = cfg.get("provider")
        check(kind in PRESETS and (name not in PRESETS or name == kind), "use a distinct profile name")
        preset = PRESETS[kind]
        model = cfg.get("model")
        check(isinstance(model, str) and ((not model and kind in CLIS) or MODEL.fullmatch(model)), "invalid model ID")
        _selection(cfg.get("allow"), set(ROLES.values()))
        _selection(cfg.get("actions", []), ACTIONS)
        _limits(cfg.get("limits", {}))
        price = cfg.get("price", {})
        check(isinstance(price, dict) and set(price) in (set(), {"flat_usd"}, {"input_per_million", "output_per_million"})
              and all(_money(v) for v in price.values()), "supply both token prices or one call price")
        if kind in CLIS:
            check("input_per_million" not in price, "CLI calls require flat pricing")
        refs = cfg.get("auth")
        check(isinstance(refs, list) and 1 <= len(refs) <= 8 and len(set(refs)) == len(refs), "invalid keys")
        local = False
        if kind in CLIS or kind == "bedrock":
            check(not cfg.get("url"), "this client has no configurable endpoint")
            if kind == "bedrock":
                check(re.fullmatch("[a-z]{2}(-[a-z]+){1,3}-[0-9]", cfg.get("region", "")), "supply an AWS region")
        else:
            _, local = endpoint(cfg.get("url"))
            if preset.url and not endpoint(preset.url)[1]:
                check(cfg["url"] == preset.url, "use a custom profile and dedicated credentials for another endpoint")
        for ref in refs:
            credentials.validate(ref)
            if kind in CLIS and kind != "claude":
                check(ref == "cli", "this client uses its own sign-in")
            elif kind == "bedrock":
                check(ref.startswith("aws:"), "choose an AWS profile")
            else:
                check(ref != "cli" and not ref.startswith("aws:") and (ref != "none" or local),
                      "only numeric loopback supports unauthenticated inference")
    check(isinstance(policy["routes"], dict))
    for role, order in policy["routes"].items():
        check(role in ROLES, "unknown AI role")
        _selection(order, profiles)
        for alias in order:
            p = profiles[alias]
            check(ROLES[role] in p["allow"], "profile does not grant this data class")
            if role == "patch":
                check(p["provider"] in ("codex", "claude"), "workspace editing requires a coding CLI")
    return policy


def local_only(profile):
    return bool(profile.get("url") and endpoint(profile["url"])[1])


class Gateway:
    def __init__(self, settings, store=None, env=None, *, staging=False):
        self.settings = settings
        self.managed = "gateway" in settings
        self.policy = validate(settings["gateway"]) if self.managed else None
        self.store = store
        self.env = os.environ if env is None else env
        self.staging = staging
        self.limits = {**DEFAULT_LIMITS, **self.policy["limits"]} if self.managed else {}
        self.meter = Meter(store)
        self.home = self.meter.path.parent if self.meter.path else None

    def current(self):
        """A stale worker must stop sending as soon as its on-disk permissions change."""
        if self.home is None or self.staging:
            return
        config = self.home / "config.json"
        try:
            if not self.managed and not config.exists():
                return
            settings = json.loads(config.read_bytes()).get("defender", {})
            if self.managed and settings.get("gateway") != self.policy:
                self.meter.deny("configuration_changed")
            if not self.managed and ("gateway" in settings or offline(settings)):
                self.meter.deny("configuration_changed")
        except (OSError, ValueError, TypeError, AttributeError):
            self.meter.deny("configuration_unreadable")

    def allowed(self, name, role):
        if offline(self.settings):
            return False
        if not self.managed:
            return True
        profile = self.policy["profiles"].get(name)
        if not profile or self.policy["mode"] == "local" and not local_only(profile):
            return False
        if role in ("probe", "models"):
            return True
        return name in self.policy["routes"].get(role, []) and ROLES.get(role) in profile["allow"]

    def client(self, name, role=None, legacy=None):
        return Client(self, name, role, legacy)

    def grant(self, name, action):
        return not self.managed or action in self.policy["profiles"].get(name, {}).get("actions", [])

    def sees(self, name, data):
        """Whether a profile may read this class of data. Without a policy, every connected model may."""
        return not self.managed or data in self.policy["profiles"].get(name, {}).get("allow", [])

    def used(self, role):
        """How much of today's budget is gone for a role: that of all profiles together, or that of its freshest profile."""
        if not self.managed:
            return 0.0
        profiles = [n for n in self.policy["routes"].get(role, []) if n in self.policy["profiles"]]
        return max(self.meter.used(self.limits), min((self.meter.used(self.policy["profiles"][n].get("limits", {}), n) for n in profiles), default=0.0))

    def private_paths(self):
        paths = set()
        for p in (self.policy or {}).get("profiles", {}).values():
            for ref in p["auth"]:
                if ref.startswith(("file:", "dotenv:")):
                    paths.add(Path(ref.split(":", 2 if ref.startswith("dotenv:") else 1)[-1]).resolve())
        return paths

    def summary(self):
        """Aggregate only. No URLs, credential references, role inputs or generated text."""
        usage = self.meter.usage()
        return {"mode": self.policy["mode"] if self.managed else "off" if offline(self.settings) else "legacy",
                "denied": sum(usage["denied"].values()), "limits": self.limits,
                **{k: usage[k] for k in ("calls", "cost_usd", "estimated_calls", "unpriced_calls", "input", "output")}}

    def identity(self, name):
        if not self.managed or name not in self.policy["profiles"]:
            return name
        cfg = self.policy["profiles"][name]
        return (cfg.get("url") or cfg["provider"], cfg["model"])

    def _check(self, client, role, operation, size):
        self.current()
        if not self.allowed(client.name, role):
            self.meter.deny("role_or_egress")
        if self.managed:
            if self.staging and role not in ("probe", "models"):
                self.meter.deny("setup_only")
            if operation in ("patch", "explore"):
                expected = "patch" if operation == "patch" else "survey"
                if role != expected or client.kind != "cli" or "workspace" not in client.profile["allow"]:
                    self.meter.deny("operation")
            elif (operation == "models") != (role == "models"):
                self.meter.deny("operation")
            limit = client.profile.get("limits", {}).get("max_input_bytes", self.limits["max_input_bytes"])
            if size > min(self.limits["max_input_bytes"], limit):
                self.meter.deny("input_size")

    def invoke(self, client, role, operation, system, prompt, cwd, timeout, reserve=None):
        if role == "probe":
            check(system == PROBE and re.fullmatch(r"DI-[0-9a-f]{16}", prompt), "synthetic challenges only")
        size = len(system.encode()) + len(prompt.encode())
        self._check(client, role, operation, size)
        cfg = client.profile
        limits = cfg.get("limits", {})
        cap = min(self.limits.get("max_output_tokens", 4096), limits.get("max_output_tokens", 131072))
        price = cfg.get("price", {})
        if operation == "models":
            counts, price = (0, 0), {"flat_usd": 0}
        else:
            counts = (size + 128, cap)
        if client.kind == "cli" and ("daily_tokens" in self.limits or "daily_tokens" in limits):
            self.meter.deny("cli_token_limit_unverifiable")
        if self.managed and self.store is None:
            raise ProviderError("a metered AI home is required")
        failure = "no eligible credential or profile cooling down"
        for index, ref in enumerate(cfg.get("auth", ["cli"])):
            slot = client.slot(index)
            if role != "probe" and self.meter.health(slot).get("until", 0) > time.time():
                continue
            try:
                secret = credentials.resolve(ref, self.env)
            except ProviderError:
                failure = "credential unavailable"
                continue
            if secret and len(secret) >= 8 and (secret in prompt or secret in system):
                self.meter.deny("credential_in_input")
            self.current()
            if reserve:
                reserve()
            ticket = self.meter.reserve(client.name, role, counts, charge(price, counts), self.limits, limits)
            start = time.monotonic()
            status, usage, retry = "failed", None, False
            try:
                if client.legacy or client.kind == "cli":
                    backend = client.legacy or client.native(secret, operation)
                    check(operation in ("complete", "explore", "patch"), "operation unavailable")
                    if operation == "complete":
                        result = backend.complete(system, prompt, role=role, timeout=timeout)
                    else:
                        result = getattr(backend, operation)(system, prompt, cwd, timeout=timeout)
                elif operation == "models":
                    result = transport.models(cfg, secret, timeout)
                    usage = (0, 0)
                    if secret:
                        check(all(secret not in name for name in result), "model list contained a credential")
                else:
                    result, usage = transport.invoke(cfg, ref, secret, system, prompt, cap, timeout)
                if operation != "models":
                    check(isinstance(result, str) and result.strip() and len(result) <= 256000, "invalid reply")
                    if secret:
                        check(secret not in result, "reply contained a credential")
                if role == "probe":
                    check(result.strip() == prompt, "probe response mismatch")
                    self.meter.mark(client.verification, "verified")
                if self.managed:
                    self.meter.mark(slot, "ok")
                if operation == "complete" and role != "probe":
                    self.meter.mark(client.verification, "verified")
                status = "ok"
                return result
            except transport.Unavailable as exc:
                status = exc.code
                retry = True
            except Refused:
                status = "refused"
                raise Refused("the model declined the request") from None
            except (OSError, TimeoutError):
                status = "transport_error"
                retry = True
            except Exception as exc:  # noqa: BLE001 - normalize vendor SDK failures without leaking payloads
                # A vendor error can contain the full request, key or CLI stderr.
                if not self.managed and isinstance(exc, ProviderError):
                    raise ProviderError("provider unavailable") from None
                status = "invalid_reply" if isinstance(exc, (ProviderError, ValueError, KeyError, TypeError)) else "failed"
            finally:
                self.meter.finish(ticket, status, time.monotonic() - start, usage,
                                  charge(price, usage) if usage is not None else None)
            if self.managed:
                self.meter.mark(slot, status, {"auth": 600, "rate": 60}.get(status, 20))
                if role == "probe":
                    self.meter.mark(client.verification, status)
            failure = status
            if not retry:
                break
        raise ProviderError(failure)


class Client(Provider):
    """One profile, optionally bound to one role. No raw transport escapes through Roster."""
    def __init__(self, gateway, name, role=None, legacy=None):
        self.gateway, self.name, self.role, self.legacy = gateway, name, role, legacy
        self.profile = gateway.policy["profiles"][name] if gateway.managed else {}
        self.driver = self.profile.get("provider", name)
        self.kind = getattr(legacy, "kind", "cli" if self.driver in CLIS else "api")
        self.model = self.profile.get("model", getattr(legacy, "model", ""))
        self.can_explore = getattr(legacy, "can_explore", self.driver in CLIS and "workspace" in self.profile.get("allow", []))
        self.can_patch = getattr(legacy, "can_patch", self.driver in ("codex", "claude"))
        self.verification = _digest(["probe", name, self.profile if gateway.managed else {"model": self.model}])

    def slot(self, index):
        return _digest(["key", self.verification, index])

    def native(self, secret="", operation="complete"):
        from .authors import COMMON, CREDENTIALS
        env = {k: v for k, v in self.gateway.env.items() if k.upper() in COMMON.union(CREDENTIALS[self.driver])}
        if self.driver == "claude":
            env["IMMUNITY_CLAUDE_CLI_API_KEY"] = secret
        return REGISTRY[self.driver]({"model": self.model, "isolated_author": operation == "complete"}, env)

    def available(self):
        if self.legacy:
            return self.legacy.available()
        if not self.gateway.allowed(self.name, "probe"):
            return False, "disabled by AI policy"
        for ref in self.profile["auth"]:
            try:
                secret = credentials.resolve(ref, self.gateway.env)
                if self.kind == "cli":
                    return self.native(secret).available()
                if self.driver == "bedrock":
                    import importlib.util
                    if not importlib.util.find_spec("boto3"):
                        return False, "install the bedrock extra"
                return True, "configured"
            except ProviderError:
                continue
        return False, "credential unavailable"

    def ready(self):
        from .authors import ready
        if self.legacy:
            return ready(self.legacy)
        if not self.available()[0]:
            return False
        if self.kind != "cli":
            return True
        for ref in self.profile["auth"]:
            try:
                return ready(self.native(credentials.resolve(ref, self.gateway.env)))
            except ProviderError:
                continue
        return False

    def complete(self, system, prompt, *, role="triage", timeout=180, _reserve=None):
        return self.gateway.invoke(self, self.role or role, "complete", system, prompt, None, timeout, _reserve)

    def explore(self, system, prompt, cwd, *, timeout=900):
        return self.gateway.invoke(self, self.role or "survey", "explore", system, prompt, cwd, timeout)

    def patch(self, system, prompt, cwd, *, timeout=1800):
        return self.gateway.invoke(self, self.role or "patch", "patch", system, prompt, cwd, timeout)

    def models(self):
        return self.gateway.invoke(self, "models", "models", "", "", None, 30)


class Routed(Provider):
    """One bounded application operation. A caller's label cannot upgrade the assigned role."""

    def __init__(self, clients):
        check(clients, "no available model for this role")
        self.clients = clients
        self.name, self.model = clients[0].name, clients[0].model

    def available(self):
        return True, "configured"

    def complete(self, *args, **kwargs):
        for client in self.clients:
            try:
                result = client.complete(*args, **kwargs)
                self.name, self.model = client.name, client.model
                return result
            except Refused:
                raise
            except ProviderError:
                continue
        raise ProviderError("no approved model completed the request")


def select(settings, store, role, *, name=None, model=None, legacy=None):
    """Share the installation ledger even for isolated, temporary exercises."""
    gw = Gateway(settings, store)
    if gw.managed:
        check(not model, "configure the model on its AI profile")
        order = gw.policy["routes"].get(role, [])
        if name and name != "defender":
            check(name in order, "profile is outside this AI route")
            order = [name]
        clients = [gw.client(n, role) for n in order if gw.allowed(n, role)]
        return Routed([client for client in clients if client.available()[0]])
    check(legacy is not None and not offline(settings), "configure this AI role or enable an authorized provider")
    check(legacy.available()[0], "model is not configured")
    return gw.client(legacy.name, role, legacy)
