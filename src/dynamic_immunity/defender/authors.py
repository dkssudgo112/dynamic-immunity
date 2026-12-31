"""Explicit, budgeted code authors. Only completion calls, never patch or explore."""
from __future__ import annotations

import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path

from ..control.model import Refused, require
from .catalog import offline, valid_id
from .gateway import Client, Gateway
from .providers import REGISTRY, CliProvider, ProviderError, Refused as ModelRefused, Roster

FLAGS = {
    "codex": ("--ignore-user-config", "--ephemeral", "--sandbox", "--disable"),
    "claude": ("--bare", "--strict-mcp-config", "--setting-sources", "--tools", "--no-session-persistence"),
    "agy": ("--sandbox", "--disable-slash-commands", "--mode"),
    "gemini": ("--approval-mode", "--extensions"),
}
NAMES = (*FLAGS, "openai", "anthropic", "google")
COMMON = frozenset(("PATH", "HOME", "TMPDIR", "TMP", "TEMP", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "LANG",
                    "LC_ALL", "USER", "USERNAME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA",
                    "APPDATA", "PROGRAMFILES", "PROGRAMDATA", "PATHEXT", "COMSPEC", "XDG_CONFIG_HOME"))
CREDENTIALS = {"claude": ("IMMUNITY_CLAUDE_CLI_API_KEY",),
               "codex": ("CODEX_HOME",), "gemini": ("GEMINI_CLI_HOME",), "agy": ()}


def names(value):
    require(type(value) is list and 0 < len(value) <= len(NAMES) and
            all(x in NAMES for x in value) and len(set(value)) == len(value), "unknown or repeated code author")
    return value


def isolated(provider):
    if isinstance(provider, Client):
        if provider.legacy is None:
            return provider
        return provider.gateway.client(provider.name, provider.role, isolated(provider.legacy))
    if not isinstance(provider, CliProvider):
        return provider
    allowed = COMMON.union(CREDENTIALS[provider.name])
    env = {k: v for k, v in provider.env.items() if k.upper() in allowed}
    return type(provider)({"isolated_author": True, "model": provider.model}, env)


@lru_cache(maxsize=24)
def _compatible(name, path, modified, environment):
    # Never parse/version-compare a vendor banner or echo the output, which may contain local paths.
    argv = [path, *(["exec"] if name == "codex" else []), "--help"]
    with tempfile.TemporaryDirectory(prefix="immunity-check-") as scratch:
        try:
            run = subprocess.run(argv, cwd=scratch, env=dict(environment), timeout=10, input=b"",
                                 capture_output=True, check=False)
            return run.returncode == 0 and all(f.encode() in run.stdout + run.stderr for f in FLAGS[name])
        except (OSError, subprocess.SubprocessError):
            return False


def ready(provider):
    if isinstance(provider, Client):
        return provider.ready()
    if not isinstance(provider, CliProvider):
        return True
    available, path = provider.available()
    try:
        env = tuple(sorted((k, v) for k, v in provider.env.items() if k.upper() in COMMON))
        return available and _compatible(provider.name, path, Path(path).stat().st_mtime_ns, env)
    except OSError:
        return False


def roster(order, models, defender=None, store=None):
    """Reuse the Defender registry without autoselecting other installed tools or custom executables."""
    names(order)
    require(isinstance(models, dict) and all(n in NAMES and type(m) is str and len(m) <= 120
            and m.isprintable() and (not m or not m.startswith("-")) for n, m in models.items()),
            "invalid author model selection")
    settings = {"openai": {"max_completion_tokens": 1800},
                "anthropic": {"max_tokens": 1800}}
    for key in order:
        custom = ((defender or {}).get("settings") or {}).get(key, {})
        if key not in FLAGS and custom.get("base_url"):
            settings.setdefault(key, {})["base_url"] = custom["base_url"]
    configured = Roster({"defender": {"providers": order, "models": models, "settings": settings}}, store=store)
    configured.providers = [isolated(p) for p in configured.providers]
    return configured


def inventory(models=None):
    configured = roster(list(NAMES), models or {})
    found = {p.name: p for p in configured.providers}
    return [{"name": n, "kind": REGISTRY[n].kind,
             "state": ("not_configured" if n not in found else "unchecked" if ready(found[n]) else "incompatible")}
            for n in NAMES]


class Route:
    """Constrain fallback to an explicit ordered list. Reserve each attempt before invoking a model."""
    def __init__(self, providers, reserve):
        self.providers = providers
        self.reserve = reserve
        self.name = providers[0].name if providers else ""
        self.attempts = []

    def retry(self):
        if len(self.providers) > 1:
            self.providers = self.providers[1:] + self.providers[:1]

    def complete(self, system, prompt, *, accept=None, **kwargs):
        for provider in self.providers:
            if not ready(provider):
                continue
            if not isinstance(provider, Client):
                self.reserve()
            self.attempts.append(provider.name)
            try:
                if isinstance(provider, Client):
                    raw = provider.complete(system, prompt, _reserve=self.reserve, **kwargs)
                else:
                    raw = provider.complete(system, prompt, **kwargs)
                if not isinstance(raw, str) or not raw.strip() or len(raw) > 16384:
                    raise ProviderError("invalid author response")
                raw = raw.strip()
                if raw.startswith(("```json\n", "```\n")) and raw.endswith("```"):
                    raw = raw.split("\n", 1)[1][:-3].strip()
                if accept is not None:
                    try:
                        accept(raw)
                    except ValueError:
                        continue
                self.name = provider.name
                return raw
            except (Refused, ModelRefused):
                raise
            except (ProviderError, OSError, ValueError, TypeError, AttributeError, KeyError):
                continue
        raise ProviderError("no selected author completed the request")


def attribution(value):
    # An offline reader can validate provenance without installing the source site's profiles.
    return value == "local" or bool(valid_id(value))


def _managed(config, store, defender, reviewer):
    gateway = Gateway(defender, getattr(store, "ai_account", store))
    role = "adapter_review" if reviewer else "adapter"
    preferred = reviewer or config.get("provider", "local")
    order = gateway.policy["routes"].get(role, [])
    require(not (config.get("model") or config.get("models")), "choose models in the AI profile")
    if preferred != "defender":
        order = [preferred] if reviewer else [preferred, *config.get("fallback", [])]
    require(order and len(set(order)) == len(order) and all(gateway.allowed(n, role) for n in order),
            "no approved AI route for this adapter")
    if not reviewer and (other := config.get("spec", {}).get("reviewer")):
        require(all(gateway.identity(n) != gateway.identity(other) for n in order),
                "choose a different model for independent review")
    return [gateway.client(name, role) for name in order]


def adapter_route(config, store, now, defender=None, *, reviewer=None):
    """The role is an allowlist. A normal Defender 'auto' fallback cannot spend the adapter budget."""
    vendor = config.get("provider", "local")
    if not reviewer and vendor == "local":
        require(not config.get("fallback"), "select a primary author first")
        return None
    require(not offline(defender or {}), "AI disabled")
    if "gateway" in (defender or {}):
        return _budget(config, store, now, _managed(config, store, defender, reviewer))
    if reviewer:
        order = names([reviewer])
    else:
        vendor = config.get("provider", "local")
        fallback = config.get("fallback", [])
        require(isinstance(fallback, list) and (not fallback or vendor in NAMES),
                "choose an explicit primary provider before configuring fallback")
        if vendor == "local":
            return None
        if vendor == "defender":
            order = names(((defender or {}).get("roles") or {}).get("adapter", []))
            enabled = defender.get("providers") or ["auto"]
            require("auto" in enabled or set(order) <= set(enabled), "adapter author disabled in Defender")
        else:
            order = names([vendor, *fallback])
        require(config.get("spec", {}).get("reviewer") not in order, "reviewer cannot be an adapter writer")
    models = dict((defender or {}).get("models", {}))
    models = {k: v for k, v in models.items() if k in order}
    models.update(config.get("models", {}))
    if not reviewer and config.get("model"):
        models[order[0]] = config["model"]
    pool = roster(order, models, defender, getattr(store, "ai_account", store))
    return _budget(config, store, now, pool.providers)


def _budget(config, store, now, providers):
    limit = config.get("calls_per_day")
    require(limit is None or type(limit) is int and limit >= 1, "bad writer budget")

    def reserve():
        day = int(now // 86400)
        with store.atomic():
            budget = store.get("adapter_calls", {})
            count = budget.get("calls", 0) if budget.get("day") == day else 0
            require(limit is None or count < limit, "adapter writer budget exhausted")
            store.put("adapter_calls", {"day": day, "calls": count + 1})

    return Route(providers, reserve)
