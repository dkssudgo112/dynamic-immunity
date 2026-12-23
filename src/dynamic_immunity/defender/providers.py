"""Model providers for the AI defender.

The defender works with whatever is connected: a coding-agent CLI the operator
is already signed in to (``claude``, ``codex``, ``agy``, ``gemini``) or an API
key. One provider is enough. With two or more, large actions are cross-checked
by a second, different model, so a trick tuned for one model is less likely to
carry the decision.

Every provider is used the same way: a system text, a prompt, one text reply.
The defender's tools are *not* given to the provider as native tools. The loop
in ``loop.py`` asks for one JSON action per step and runs it itself, which
keeps the tool surface identical across providers and entirely under this
project's control. CLI agents are started with their own tools switched off or
read-only, in an empty working directory, because the prompt contains text an
attacker wrote.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

DEFAULT_ORDER = ("claude", "codex", "agy", "gemini", "anthropic", "openai", "google")
# Effort per role for the Anthropic API. Triage has to be quick; investigation and code reading are
# where depth pays off.
ROLE_EFFORT = {"triage": "medium", "investigate": "high", "review": "high", "survey": "high", "patch": "high"}


class ProviderError(Exception):
    """The provider could not produce a usable reply. The caller may try another one."""


class Refused(ProviderError):
    """The model declined the request."""


@dataclass
class Reply:
    text: str
    provider: str
    seconds: float


def extract_json(text: str) -> dict[str, Any]:
    """Find the first JSON object in a model reply, tolerating prose and code fences around it."""
    decoder = json.JSONDecoder()
    index = text.find("{")
    while index != -1:
        try:
            value, _ = decoder.raw_decode(text[index:])
        except ValueError:
            index = text.find("{", index + 1)
            continue
        if isinstance(value, dict):
            return value
        index = text.find("{", index + 1)
    raise ProviderError("reply contained no JSON object")


_INVOKE = re.compile(r'<invoke\s+name=["\']([^"\']+)["\'][^>]*>(.*?)(?:</invoke>|$)', re.S)
_PARAMETER = re.compile(r'<parameter\s+name=["\']([^"\']+)["\'][^>]*>(.*?)(?:</parameter>|$)', re.S)


def extract_tool_call(text: str) -> dict[str, Any]:
    """The defender's tool call, from the requested JSON object or an XML tool-call block.

    Some models occasionally fall back to ``<invoke name="..."><parameter ...>`` markup when
    they should have replied with JSON. The content is read the same way, still gated by the
    toolbox's permission checks and every validator behind it; a reply with neither form is
    still refused.
    """
    try:
        data = extract_json(text)
    except ProviderError:
        data = None
    if isinstance(data, dict) and data.get("tool"):
        return data
    match = _INVOKE.search(text)
    if not match:
        if isinstance(data, dict):
            return data
        raise ProviderError("reply contained no tool call")
    args: dict[str, Any] = {}
    for item in _PARAMETER.finditer(match.group(2)):
        raw = item.group(2).strip()
        if raw.startswith("```"):
            raw = re.sub(r"^```[A-Za-z0-9_-]*\s*", "", raw)
            raw = re.sub(r"\s*```$", "", raw)
        try:
            args[item.group(1).strip()] = json.loads(raw)
        except ValueError:
            args[item.group(1).strip()] = raw
    return {"thought": text[:match.start()].strip()[:400], "tool": match.group(1).strip(), "args": args}


class Provider:
    name = "base"
    kind = "cli"

    def __init__(self, settings: Mapping[str, Any] | None = None, env: Mapping[str, str] | None = None) -> None:
        self.settings = dict(settings or {})
        self.env = dict(os.environ if env is None else env)
        self.model = str(self.settings.get("model") or "")

    def available(self) -> tuple[bool, str]:
        raise NotImplementedError

    def complete(self, system: str, prompt: str, *, role: str = "triage", timeout: int = 180) -> str:
        raise NotImplementedError

    def explore(self, system: str, prompt: str, cwd: Path, *, timeout: int = 900) -> str:
        """Let the provider read files under ``cwd`` on its own. Only agent CLIs can do this."""
        raise ProviderError(f"{self.name} cannot read files on its own")

    def patch(self, system: str, prompt: str, cwd: Path, *, timeout: int = 1800) -> str:
        """Let the provider edit files under ``cwd`` (a throwaway working copy). Only agent CLIs can."""
        raise ProviderError(f"{self.name} cannot edit files")

    can_explore = False
    can_patch = False


# ── agent CLIs ────────────────────────────────────────────
class CliProvider(Provider):
    binary = ""

    def available(self) -> tuple[bool, str]:
        path = shutil.which(self.settings.get("binary") or self.binary, path=self.env.get("PATH"))
        return (True, path) if path else (False, f"'{self.binary}' not found on PATH")

    def _binary(self) -> str:
        return shutil.which(self.settings.get("binary") or self.binary, path=self.env.get("PATH")) or self.binary

    def _run(self, argv: list[str], stdin: str, cwd: Path, timeout: int) -> str:
        env = dict(self.env)
        # Keep local collectors, site checks and fleet signing out of model subprocesses.
        for key in list(env):
            if key.upper().startswith("DI_") or key.upper() in (
                    "IMMUNITY_FLEET_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN"):
                del env[key]
        claude_key = env.pop("IMMUNITY_CLAUDE_CLI_API_KEY", None)
        if self.name == "claude":
            if not claude_key:
                raise ProviderError("use an operator-provided Claude Code API key")
            env["ANTHROPIC_API_KEY"] = claude_key
            for key in ("ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX",
                        "CLAUDE_CODE_USE_FOUNDRY"):
                env.pop(key, None)
        env.pop("CLAUDECODE", None)  # lets a Claude Code session start a nested, separate one
        isolated = self.settings.get("isolated_author")
        try:
            done = subprocess.run(argv, input=stdin, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", cwd=str(cwd), env=env, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise ProviderError(f"{self.name} timed out after {timeout}s") from exc
        except OSError as exc:
            raise ProviderError(f"{self.name} could not start: {exc}") from exc
        if isolated and (done.returncode != 0 or len(done.stdout) > 256000):
            raise ProviderError("author CLI failed or returned an oversized result")
        if done.returncode != 0 and not done.stdout.strip():
            raise ProviderError(f"{self.name} exited {done.returncode}: {done.stderr.strip()[-300:]}")
        return done.stdout


class ClaudeCli(CliProvider):
    name = "claude"
    binary = "claude"
    can_explore = True
    can_patch = True

    def available(self) -> tuple[bool, str]:
        if not self.env.get("IMMUNITY_CLAUDE_CLI_API_KEY"):
            return False, "set IMMUNITY_CLAUDE_CLI_API_KEY for automated Claude Code calls"
        return super().available()

    def _argv(self, system: str, tools: str, extra: list[str]) -> list[str]:
        # No setting sources and no MCP servers: the defender must not inherit the operator's personal
        # instructions, hooks or tools, nor instruction files planted in a repository it is reading.
        # It also makes each call far cheaper, because none of that context is sent.
        argv = [self._binary(), "-p", "--bare", "--output-format", "json", "--no-session-persistence",
                "--setting-sources", "", "--strict-mcp-config",
                "--system-prompt", system, "--tools", tools, *extra]
        if self.model:
            argv += ["--model", self.model]
        return argv

    def _result(self, raw: str) -> str:
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise ProviderError("claude returned non-JSON output") from exc
        if data.get("is_error"):
            raise ProviderError(f"claude reported an error: {str(data.get('result'))[:200]}")
        return str(data.get("result") or "")

    def complete(self, system: str, prompt: str, *, role: str = "triage", timeout: int = 180) -> str:
        with tempfile.TemporaryDirectory(prefix="immunity-") as scratch:
            return self._result(self._run(self._argv(system, "", []), prompt, Path(scratch), timeout))

    def explore(self, system: str, prompt: str, cwd: Path, *, timeout: int = 900) -> str:
        extra = ["--allowedTools", "Read,Grep,Glob"]
        return self._result(self._run(self._argv(system, "Read,Grep,Glob", extra), prompt, cwd, timeout))

    def patch(self, system: str, prompt: str, cwd: Path, *, timeout: int = 1800) -> str:
        extra = ["--allowedTools", "Read,Grep,Glob,Edit,Write", "--permission-mode", "acceptEdits"]
        return self._result(self._run(self._argv(system, "Read,Grep,Glob,Edit,Write", extra), prompt, cwd, timeout))


class CodexCli(CliProvider):
    name = "codex"
    binary = "codex"
    can_explore = True
    can_patch = True

    def _exec(self, system: str, prompt: str, cwd: Path, sandbox: str, timeout: int) -> str:
        with tempfile.TemporaryDirectory(prefix="immunity-") as scratch:
            out = Path(scratch) / "last-message.txt"
            argv = [self._binary(), "exec", "--sandbox", sandbox, "--skip-git-repo-check", "--ephemeral",
                    "--color", "never", "-o", str(out), "-C", str(cwd)]
            if self.settings.get("isolated_author"):
                argv += ["--ignore-user-config", "-c", 'approval_policy="never"', "-c", 'web_search="disabled"']
                for flag in ("shell_tool", "hooks", "apps", "multi_agent"):
                    argv.extend(["--disable", flag])
            if self.model:
                argv += ["-m", self.model]
            argv.append("-")
            self._run(argv, f"{system}\n\n{prompt}", cwd, timeout)
            if not out.is_file():
                raise ProviderError("codex wrote no final message")
            return out.read_text(encoding="utf-8", errors="replace")

    def complete(self, system: str, prompt: str, *, role: str = "triage", timeout: int = 180) -> str:
        # Text-only completions get the same isolated tool and environment policy on legacy routes.
        from .authors import isolated
        runner = self if self.settings.get("isolated_author") else isolated(self)
        with tempfile.TemporaryDirectory(prefix="immunity-") as empty:
            return runner._exec(system, prompt, Path(empty), "read-only", timeout)

    def explore(self, system: str, prompt: str, cwd: Path, *, timeout: int = 900) -> str:
        return self._exec(system, prompt, cwd, "read-only", timeout)

    def patch(self, system: str, prompt: str, cwd: Path, *, timeout: int = 1800) -> str:
        return self._exec(system, prompt, cwd, "workspace-write", timeout)


class GeminiCli(CliProvider):
    name = "gemini"
    binary = "gemini"
    can_explore = True

    def _exec(self, system: str, prompt: str, cwd: Path, timeout: int) -> str:
        argv = [self._binary(), "-p", "Follow the instructions given on standard input.", "-o", "json",
                "--approval-mode", "plan"]
        if self.settings.get("isolated_author"):
            argv += ["--extensions", "none"]
        if self.model:
            argv += ["-m", self.model]
        raw = self._run(argv, f"{system}\n\n{prompt}", cwd, timeout)
        try:
            data = extract_json(raw)
        except ProviderError:
            return raw
        if data.get("error"):
            raise ProviderError(f"gemini reported an error: {str(data['error'])[:200]}")
        return str(data.get("response") or raw)

    def complete(self, system: str, prompt: str, *, role: str = "triage", timeout: int = 180) -> str:
        with tempfile.TemporaryDirectory(prefix="immunity-") as empty:
            return self._exec(system, prompt, Path(empty), timeout)

    def explore(self, system: str, prompt: str, cwd: Path, *, timeout: int = 900) -> str:
        return self._exec(system, prompt, cwd, timeout)


class AgyCli(CliProvider):
    """Antigravity CLI. Only ``agy -p`` and ``--mode`` are documented; nothing else is assumed."""

    name = "agy"
    binary = "agy"
    can_explore = True

    def _exec(self, system: str, prompt: str, cwd: Path, timeout: int) -> str:
        argv = [self._binary(), "-p", f"{system}\n\n{prompt}", "--mode", "plan"]
        if self.settings.get("isolated_author"):
            argv += ["--sandbox", "--disable-slash-commands"]
            if self.model:
                argv += ["--model", self.model]
        return self._run(argv, "", cwd, timeout)

    def complete(self, system: str, prompt: str, *, role: str = "triage", timeout: int = 180) -> str:
        with tempfile.TemporaryDirectory(prefix="immunity-") as empty:
            return self._exec(system, prompt, Path(empty), timeout)

    def explore(self, system: str, prompt: str, cwd: Path, *, timeout: int = 900) -> str:
        return self._exec(system, prompt, cwd, timeout)


# ── API keys ──────────────────────────────────────────────
class AnthropicApi(Provider):
    """Claude through the official ``anthropic`` SDK, an optional dependency.

    Automation requires a separately provisioned API key.
    A request the model declines is retried on a
    fallback model inside the same call (server-side fallbacks).
    """

    name = "anthropic"
    kind = "api"
    default_model = "claude-opus-5-5"
    fallback_beta = "server-side-fallback-2026-07-01"

    def _sdk(self) -> Any:
        try:
            import anthropic  # optional: pip install "dynamic-immunity[anthropic]"
        except ImportError as exc:
            raise ProviderError("the 'anthropic' package is not installed") from exc
        major = str(getattr(anthropic, "__version__", "0")).split(".")[0]
        if not major.isdigit() or int(major) < 1:
            raise ProviderError(f"anthropic {anthropic.__version__} is too old; version 1.0 or newer is needed")
        return anthropic

    def available(self) -> tuple[bool, str]:
        if not self.env.get("ANTHROPIC_API_KEY") or self.env.get("ANTHROPIC_AUTH_TOKEN"):
            return False, "set ANTHROPIC_API_KEY without a session or alternate auth token"
        try:
            self._sdk()
        except ProviderError as exc:
            return False, str(exc)
        return True, self.model or self.default_model

    def complete(self, system: str, prompt: str, *, role: str = "triage", timeout: int = 180) -> str:
        anthropic = self._sdk()
        if not self.env.get("ANTHROPIC_API_KEY") or self.env.get("ANTHROPIC_AUTH_TOKEN"):
            raise ProviderError("a dedicated Anthropic API key is required")
        client = anthropic.Anthropic(api_key=self.env["ANTHROPIC_API_KEY"], timeout=float(timeout))
        try:
            response = client.beta.messages.create(
                model=self.model or self.default_model,
                max_tokens=int(self.settings.get("max_tokens", 16000)),
                betas=[self.fallback_beta],
                fallbacks="default",
                output_config={"effort": self.settings.get("effort") or ROLE_EFFORT.get(role, "medium")},
                system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
                messages=[{"role": "user", "content": prompt}],
            )
        except anthropic.RateLimitError as exc:
            raise ProviderError("anthropic rate limit reached") from exc
        except anthropic.APIStatusError as exc:
            raise ProviderError(f"anthropic returned HTTP {exc.status_code}") from exc
        except anthropic.APIConnectionError as exc:
            raise ProviderError("anthropic could not be reached") from exc
        if response.stop_reason == "refusal":
            raise Refused("the model declined this request")
        text = "".join(block.text for block in response.content if block.type == "text")
        if not text:
            raise ProviderError(f"anthropic returned no text (stop_reason={response.stop_reason})")
        return text


class HttpProvider(Provider):
    kind = "api"

    def _post(self, url: str, headers: dict[str, str], body: dict[str, Any], timeout: int) -> dict[str, Any]:
        request = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST",
                                         headers={"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            exc.close()
            raise ProviderError(f"{self.name} returned HTTP {exc.code}") from None
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            raise ProviderError(f"{self.name} request failed: {type(exc).__name__}") from None


class OpenAICompatible(HttpProvider):
    """Any endpoint that speaks the OpenAI chat-completions format, including local gateways."""

    name = "openai"

    def available(self) -> tuple[bool, str]:
        if not self.env.get("OPENAI_API_KEY"):
            return False, "OPENAI_API_KEY is not set"
        if not (self.model or self.env.get("IMMUNITY_OPENAI_MODEL")):
            return False, "no model configured (set defender.models.openai or IMMUNITY_OPENAI_MODEL)"
        return True, self.model or self.env["IMMUNITY_OPENAI_MODEL"]

    def complete(self, system: str, prompt: str, *, role: str = "triage", timeout: int = 180) -> str:
        base = (self.settings.get("base_url") or self.env.get("OPENAI_BASE_URL") or "https://api.openai.com/v1")
        body = {"model": self.model or self.env.get("IMMUNITY_OPENAI_MODEL", ""),
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}]}
        if "max_completion_tokens" in self.settings:
            body["max_completion_tokens"] = int(self.settings["max_completion_tokens"])
        elif "max_tokens" in self.settings:
            body["max_tokens"] = int(self.settings["max_tokens"])
        data = self._post(base.rstrip("/") + "/chat/completions",
                          {"Authorization": f"Bearer {self.env.get('OPENAI_API_KEY', '')}"}, body, timeout)
        try:
            choice = data["choices"][0]
            text = choice["message"].get("content") or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("openai reply had an unexpected shape") from exc
        if choice["message"].get("refusal") or choice.get("finish_reason") == "content_filter":
            raise Refused("the model declined this request")
        if not text:
            raise ProviderError("openai returned no text")
        return text


class GoogleApi(HttpProvider):
    name = "google"

    def _key(self) -> str:
        return self.env.get("GEMINI_API_KEY") or self.env.get("GOOGLE_API_KEY") or ""

    def available(self) -> tuple[bool, str]:
        if not self._key():
            return False, "GEMINI_API_KEY is not set"
        if not (self.model or self.env.get("IMMUNITY_GEMINI_MODEL")):
            return False, "no model configured (set defender.models.google or IMMUNITY_GEMINI_MODEL)"
        return True, self.model or self.env["IMMUNITY_GEMINI_MODEL"]

    def complete(self, system: str, prompt: str, *, role: str = "triage", timeout: int = 180) -> str:
        model = self.model or self.env.get("IMMUNITY_GEMINI_MODEL", "")
        base = self.settings.get("base_url") or "https://generativelanguage.googleapis.com/v1beta"
        body = {"systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": prompt}]}]}
        data = self._post(f"{base.rstrip('/')}/models/{model}:generateContent", {"x-goog-api-key": self._key()},
                          body, timeout)
        candidates = data.get("candidates") or []
        if not candidates:
            if (data.get("promptFeedback") or {}).get("blockReason"):
                raise Refused("the model declined this request")
            raise ProviderError("google returned no candidates")
        parts = (candidates[0].get("content") or {}).get("parts") or []
        text = "".join(str(p.get("text", "")) for p in parts)
        if not text:
            raise ProviderError("google returned no text")
        return text


REGISTRY: dict[str, type[Provider]] = {
    "claude": ClaudeCli, "codex": CodexCli, "agy": AgyCli, "gemini": GeminiCli,
    "anthropic": AnthropicApi, "openai": OpenAICompatible, "google": GoogleApi,
}


class Roster:
    """The providers that are connected right now, and who does which job."""

    def __init__(self, config: Mapping[str, Any], env: Mapping[str, str] | None = None,
                 providers: list[Provider] | None = None, *, store=None, scope=None) -> None:
        from .gateway import Gateway
        self.config = dict(config.get("defender") or {})
        self.env = dict(os.environ if env is None else env)
        site = (config.get("agent") or {}).get("control_client")
        if isinstance(site, dict) and isinstance(site.get("key_env"), str):
            self.env.pop(site["key_env"], None)
        for entry in (config.get("updates") or {}).values():
            spec = entry.get("response") if isinstance(entry, dict) else None
            witness = spec.get("witness") if isinstance(spec, dict) else None
            if isinstance(witness, dict) and isinstance(witness.get("key_env"), str):
                self.env.pop(witness["key_env"], None)
        for plan in (config.get("virtual_patches") or {}).values():
            if isinstance(plan, dict) and isinstance(plan.get("health_env"), str):
                self.env.pop(plan["health_env"], None)
        self.gateway = Gateway(self.config, store, self.env)
        self.scope = scope
        self.unavailable: dict[str, str] = {}
        self.providers = []
        if self.gateway.managed:
            for name in self.gateway.policy["profiles"]:
                if scope and not self.gateway.allowed(name, scope):
                    continue
                client = self.gateway.client(name, scope)
                ok, detail = client.available()
                if ok:
                    self.providers.append(client)
                else:
                    self.unavailable[name] = detail
            return
        if providers is not None:
            self.providers = [self.gateway.client(p.name, scope, p) for p in providers]
            return
        wanted = self.config.get("providers", ["auto"])
        names = list(DEFAULT_ORDER) if "auto" in wanted else wanted
        models = self.config.get("models") or {}
        self.providers = []
        for name in names:
            cls = REGISTRY.get(name)
            if cls is None:
                self.unavailable[name] = "unknown provider"
                continue
            settings = dict((self.config.get("settings") or {}).get(name) or {})
            settings.setdefault("model", models.get(name, ""))
            provider = cls(settings, self.env)
            ok, detail = provider.available()
            if ok:
                self.providers.append(self.gateway.client(name, scope, provider))
            else:
                self.unavailable[name] = detail

    def __bool__(self) -> bool:
        return bool(self.providers)

    def for_role(self, role: str) -> list[Provider]:
        """Managed routes are closed lists. Keep legacy preference ordering for unconverted homes."""
        if self.gateway.managed:
            order = self.gateway.policy["routes"].get(self.scope or role, [])
            return [p for name in order for p in self.providers if name == p.name]
        if role == "advisory":
            role = "investigate"
        preferred = (self.config.get("roles") or {}).get(role) or []
        chosen = [p for name in preferred for p in self.providers if p.name == name]
        return chosen + [p for p in self.providers if p not in chosen]

    COOLDOWN = 600.0

    def usable(self, role: str = "triage") -> list[Provider]:
        """Providers for a role that have not just failed."""
        now = time.time()
        resting = getattr(self, "_resting", {})
        return [p for p in self.for_role(role) if resting.get(p.name, 0.0) <= now]

    def _rest(self, provider: Provider, why: str) -> None:
        # A CLI on PATH is not necessarily signed in or reachable. One failure benches it for a while so a
        # broken provider does not add its full timeout to every run.
        resting = self.__dict__.setdefault("_resting", {})
        resting[provider.name] = time.time() + self.COOLDOWN
        self.__dict__.setdefault("last_error", {})[provider.name] = why[:200]

    def ask(self, role: str, system: str, prompt: str, *, timeout: int = 180,
            exclude: str = "") -> Reply:
        errors = []
        for provider in self.usable(role):
            if self.gateway.identity(provider.name) == self.gateway.identity(exclude):
                continue
            started = time.time()
            try:
                text = provider.complete(system, prompt, role=role, timeout=timeout)
            except Refused as exc:
                if self.gateway.managed:
                    raise
                errors.append(f"{provider.name}: {exc}")
                continue
            except ProviderError as exc:
                errors.append(f"{provider.name}: {exc}")
                self._rest(provider, str(exc))
                continue
            return Reply(text, provider.name, time.time() - started)
        raise ProviderError("; ".join(errors) or "no model is connected")

    def second_opinion(self, system: str, prompt: str, *, exclude: str, timeout: int = 180,
                       role: str = "review") -> Reply | None:
        """A reply from a different provider than ``exclude``, or None when only one is connected.

        ``role`` decides which data the provider must be allowed to see: ``review`` covers events, ``survey`` source code."""
        if not any(self.gateway.identity(p.name) != self.gateway.identity(exclude) for p in self.usable(role)):
            return None
        try:
            return self.ask(role, system, prompt, timeout=timeout, exclude=exclude)
        except ProviderError:
            return None

    def explorer(self) -> Provider | None:
        return next((p for p in self.usable("survey") if p.can_explore), None)

    def patcher(self) -> Provider | None:
        return next((p for p in self.for_role("patch") if p.can_patch), None)

    def describe(self) -> list[dict[str, str]]:
        now = time.time()
        resting = getattr(self, "_resting", {})
        errors = getattr(self, "last_error", {})
        rows = [{"name": p.name, "kind": p.kind,
                 "state": "failing" if resting.get(p.name, 0.0) > now else "connected",
                 "detail": errors.get(p.name) if resting.get(p.name, 0.0) > now else (p.model or "default model")}
                for p in self.providers]
        for row, client in zip(rows, self.providers):
            if row["state"] == "connected":
                state = self.gateway.meter.health(client.verification).get("state")
                row["state"] = "connected" if state == "verified" else state or "unchecked"
        rows += [{"name": n, "kind": REGISTRY[n].kind if n in REGISTRY else "?", "state": "not connected",
                  "detail": why} for n, why in self.unavailable.items()]
        return rows
