"""Offline AI presets. A catalog entry never grants egress, selects a model or looks up a secret."""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
from dataclasses import dataclass
from urllib.parse import urlsplit

from .providers import DEFAULT_ORDER, ProviderError

CLIS = ("codex", "claude", "agy", "gemini")
LOCAL = ("ollama", "lmstudio", "vllm", "llamacpp", "localai", "mlx")
ROLES = {
    "triage": "events", "investigate": "events", "review": "events",
    "advisory": "advisories", "research": "research", "adapter": "examples",
    "adapter_review": "examples", "normal_check": "synthetic", "arena": "simulation",
    "demo": "simulation", "survey": "source", "patch": "workspace",
}
ACTIONS = ("notify", "propose", "contain")
LABEL = re.compile(r"[a-z][a-z0-9_-]{0,47}")
MODEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:/@+-]{0,199}")
# Of one request. How many a day, how many tokens and what they may cost is for the operator to say, or to leave open.
DEFAULT_LIMITS = {"max_input_bytes": 128000, "max_output_tokens": 4096}


@dataclass(frozen=True)
class Preset:
    protocol: str
    url: str = ""
    env: str = ""


# Auth is bound to the preset origin. Nonstandard endpoints have their own credential references.
PRESETS = {
    "codex": Preset("cli"), "claude": Preset("cli", env="IMMUNITY_CLAUDE_CLI_API_KEY"),
    "agy": Preset("cli"), "gemini": Preset("cli"),
    "openai": Preset("chat", "https://api.openai.com/v1", "OPENAI_API_KEY"),
    "openai-responses": Preset("responses", "https://api.openai.com/v1", "OPENAI_API_KEY"),
    "anthropic": Preset("messages", "https://api.anthropic.com/v1", "ANTHROPIC_API_KEY"),
    "google": Preset("gemini", "https://generativelanguage.googleapis.com/v1beta", "GEMINI_API_KEY"),
    "azure": Preset("azure", env="AZURE_OPENAI_API_KEY"),
    "vertex": Preset("vertex", env="VERTEX_ACCESS_TOKEN"),
    "bedrock": Preset("bedrock"),
    "ollama": Preset("ollama", "http://127.0.0.1:11434"),
    "lmstudio": Preset("chat", "http://127.0.0.1:1234/v1"),
    "vllm": Preset("chat", "http://127.0.0.1:8000/v1"),
    "llamacpp": Preset("chat", "http://127.0.0.1:8080/v1"),
    "localai": Preset("chat", "http://127.0.0.1:8080/v1"),
    "mlx": Preset("chat", "http://127.0.0.1:8080/v1"),
    "litellm": Preset("chat", "http://127.0.0.1:4000/v1", "LITELLM_API_KEY"),
    "custom": Preset("chat"), "custom-responses": Preset("responses"),
    "custom-messages": Preset("messages"), "custom-gemini": Preset("gemini"),
}
for _name, _url, _env in (
    ("openrouter", "openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
    ("groq", "api.groq.com/openai/v1", "GROQ_API_KEY"),
    ("deepseek", "api.deepseek.com/v1", "DEEPSEEK_API_KEY"),
    ("mistral", "api.mistral.ai/v1", "MISTRAL_API_KEY"),
    ("xai", "api.x.ai/v1", "XAI_API_KEY"),
    ("together", "api.together.xyz/v1", "TOGETHER_API_KEY"),
    ("fireworks", "api.fireworks.ai/inference/v1", "FIREWORKS_API_KEY"),
    ("cerebras", "api.cerebras.ai/v1", "CEREBRAS_API_KEY"),
    ("cohere", "api.cohere.ai/compatibility/v1", "COHERE_API_KEY"),
    ("huggingface", "router.huggingface.co/v1", "HF_TOKEN"),
    ("deepinfra", "api.deepinfra.com/v1/openai", "DEEPINFRA_API_KEY"),
    ("nvidia", "integrate.api.nvidia.com/v1", "NVIDIA_API_KEY"),
    ("moonshot", "api.moonshot.ai/v1", "MOONSHOT_API_KEY"),
    ("moonshot-cn", "api.moonshot.cn/v1", "MOONSHOT_CN_API_KEY"),
    ("qwen", "dashscope-intl.aliyuncs.com/compatible-mode/v1", "DASHSCOPE_API_KEY"),
    ("qwen-cn", "dashscope.aliyuncs.com/compatible-mode/v1", "DASHSCOPE_CN_API_KEY"),
    ("zai", "api.z.ai/api/paas/v4", "ZAI_API_KEY"),
    ("venice", "api.venice.ai/api/v1", "VENICE_API_KEY"),
    ("novita", "api.novita.ai/openai/v1", "NOVITA_API_KEY"),
    ("baseten", "inference.baseten.co/v1", "BASETEN_API_KEY"),
    ("featherless", "api.featherless.ai/v1", "FEATHERLESS_API_KEY"),
    ("chutes", "llm.chutes.ai/v1", "CHUTES_API_KEY"),
    ("requesty", "router.requesty.ai/v1", "REQUESTY_API_KEY"),
    ("stepfun", "api.stepfun.ai/v1", "STEPFUN_API_KEY"),
    ("atlas", "api.atlascloud.ai/v1", "ATLASCLOUD_API_KEY"),
):
    PRESETS[_name] = Preset("chat", "https://" + _url, _env)


def check(condition, reason="invalid AI configuration"):
    if not condition:
        raise ProviderError(reason)


def valid_id(value):
    return isinstance(value, str) and LABEL.fullmatch(value) and value not in ("local", "defender", "auto", "builtin")


def endpoint(value):
    """Literal loopback is the sole cleartext exception. Refuse embedded credentials and URL parameters."""
    check(isinstance(value, str) and value.isascii() and 0 < len(value) <= 1024)
    try:
        url = urlsplit(value)
        host, port = url.hostname, url.port
    except ValueError:
        raise ProviderError("invalid AI endpoint") from None
    check(host and re.fullmatch(r"[a-zA-Z0-9.:-]+", host) and (port is None or 1 <= port <= 65535)
          and re.fullmatch(r"https?://[A-Za-z0-9.:\[\]-]+(/[A-Za-z0-9_./~-]*)?", value)
          and not {"..", "."}.intersection(url.path.split("/")) and "//" not in url.path,
          "use an origin and fixed API prefix without credentials, query or fragment")
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    check(url.scheme == "https" or loopback, "use HTTPS or a numeric loopback address")
    return url, loopback


def discovery(env=None):
    """Never execute a client or touch a credential store merely to list options."""
    env = os.environ if env is None else env
    result = []
    for name, preset in PRESETS.items():
        installed = name in CLIS and bool(shutil.which(name, path=env.get("PATH", "")))
        configured = bool(preset.env and env.get(preset.env))
        if name == "google":
            configured = configured or bool(env.get("GOOGLE_API_KEY"))
        result.append({"provider": name, "protocol": preset.protocol, "endpoint": preset.url,
                       "key_env": preset.env, "installed": installed, "key_present": configured,
                       "state": "unchecked" if installed or configured else "available_to_configure"})
    return result


def role_list(settings, role):
    if "gateway" in settings:
        return settings["gateway"]["routes"].get(role, [])
    return (settings.get("roles") or {}).get(role, [])


def offline(settings):
    if "gateway" in settings:
        return settings["gateway"].get("mode") == "off"
    return settings.get("providers", list(DEFAULT_ORDER)) == []
