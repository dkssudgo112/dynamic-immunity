"""Explicit, budgeted code authors. Only completion calls, never patch or explore."""
from __future__ import annotations

import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path

from ..control.model import require
from .providers import REGISTRY, CliProvider, ProviderError, Roster

FLAGS = {
    "codex": ("--ignore-user-config", "--ephemeral", "--sandbox", "--disable"),
    "claude": ("--strict-mcp-config", "--setting-sources", "--tools", "--no-session-persistence"),
    "agy": ("--sandbox", "--disable-slash-commands", "--mode"),
    "gemini": ("--approval-mode", "--extensions"),
}
NAMES = (*FLAGS, "openai", "anthropic", "google")
COMMON = frozenset(("PATH", "HOME", "TMPDIR", "TMP", "TEMP", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "LANG",
                    "LC_ALL", "USER", "USERNAME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA",
                    "APPDATA", "PROGRAMFILES", "PROGRAMDATA", "PATHEXT", "COMSPEC", "XDG_CONFIG_HOME"))
CREDENTIALS = {"claude": ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_OAUTH_TOKEN"),
               "codex": ("CODEX_HOME",), "gemini": ("GEMINI_CLI_HOME",), "agy": ()}


def names(value):
    require(type(value) is list and 0 < len(value) <= len(NAMES) and
            all(x in NAMES for x in value) and len(set(value)) == len(value), "unknown or repeated code author")
    return value


def isolated(provider):
    if not isinstance(provider, CliProvider):
        return provider
    allowed = COMMON.union(CREDENTIALS[provider.name])
    env = {k: v for k, v in provider.env.items() if k.upper() in allowed}
    if provider.name == "claude" and provider.env.get("IMMUNITY_CLAUDE_CLI_API_KEY"):
        env["ANTHROPIC_API_KEY"] = provider.env["IMMUNITY_CLAUDE_CLI_API_KEY"]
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
    if not isinstance(provider, CliProvider):
        return True
    available, path = provider.available()
    try:
        env = tuple(sorted((k, v) for k, v in provider.env.items() if k.upper() in COMMON))
        return available and _compatible(provider.name, path, Path(path).stat().st_mtime_ns, env)
    except OSError:
        return False


def roster(order, models):
    """Reuse the Defender registry without autoselecting other installed tools or custom executables."""
    names(order)
    require(isinstance(models, dict) and all(n in NAMES and type(m) is str and len(m) <= 120
            and m.isprintable() and (not m or not m.startswith("-")) for n, m in models.items()),
            "invalid author model selection")
    settings = {"openai": {"max_completion_tokens": 1800, "base_url": "https://api.openai.com/v1"},
                "anthropic": {"max_tokens": 1800}}
    configured = Roster({"defender": {"providers": order, "models": models, "settings": settings}})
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

    def complete(self, system, prompt, **kwargs):
        for provider in self.providers:
            if not ready(provider):
                continue
            self.reserve()
            self.attempts.append(provider.name)
            try:
                raw = provider.complete(system, prompt, **kwargs)
                if not isinstance(raw, str) or not raw.strip() or len(raw) > 16384:
                    raise ProviderError("invalid author response")
                raw = raw.strip()
                if raw.startswith(("```json\n", "```\n")) and raw.endswith("```"):
                    raw = raw.split("\n", 1)[1][:-3].strip()
                self.name = provider.name
                return raw
            except (ProviderError, OSError, ValueError, TypeError, AttributeError, KeyError):
                continue
        raise ProviderError("no selected author completed the request")


def adapter_route(config, store, now, defender=None, *, reviewer=None):
    """The role is an allowlist. A normal Defender 'auto' fallback cannot spend the adapter budget."""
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
    pool = roster(order, models)
    limit = config.get("calls_per_day", 2)
    require(type(limit) is int and 1 <= limit <= 16, "bad writer budget")

    def reserve():
        day = int(now // 86400)
        with store.atomic():
            budget = store.get("adapter_calls", {})
            count = budget.get("calls", 0) if budget.get("day") == day else 0
            require(count < limit, "adapter writer budget exhausted")
            store.put("adapter_calls", {"day": day, "calls": count + 1})

    return Route(pool.providers, reserve)
