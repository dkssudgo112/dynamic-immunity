"""Text-only inference transports. Bounded responses, no redirects, no ambient HTTP gateway or tools."""
from __future__ import annotations

import json
import re
from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection
from urllib.parse import quote

from .catalog import MODEL, PRESETS, check, endpoint
from .providers import ProviderError, Refused

LIMIT = 2 * 1024 * 1024


class Unavailable(ProviderError):
    def __init__(self, code):
        self.code = code
        super().__init__("model endpoint unavailable: " + code)


def request(base, path, headers, body, timeout):
    url, _ = endpoint(base)
    conn = HTTPSConnection if url.scheme == "https" else HTTPConnection
    target = url.path.rstrip("/") + path
    with closing(conn(url.hostname, url.port, timeout=timeout)) as client:
        data = json.dumps(body).encode() if body is not None else None
        client.request("POST" if data else "GET", target, body=data,
                       headers={"Accept": "application/json", "Content-Type": "application/json", **headers})
        with client.getresponse() as response:
            if not 200 <= response.status < 300:
                if response.status in (401, 403):
                    raise Unavailable("auth")
                if response.status == 429:
                    raise Unavailable("rate")
                if response.status >= 500 or response.status == 408:
                    raise Unavailable("temporary")
                raise ProviderError("unexpected HTTP status " + str(response.status))
            raw = response.read(LIMIT + 1)
    check(len(raw) <= LIMIT, "oversized AI response")
    reply = json.loads(raw)
    check(isinstance(reply, dict), "invalid model response")
    return reply


def _headers(protocol, secret):
    if protocol == "messages":
        return {"x-api-key": secret, "anthropic-version": "2023-06-01"}
    if protocol == "gemini":
        return {"x-goog-api-key": secret}
    if protocol == "azure":
        return {"api-key": secret}
    return {"Authorization": "Bearer " + secret} if secret else {}


def models(profile, secret, timeout):
    protocol = PRESETS[profile["provider"]].protocol
    check(protocol not in ("cli", "bedrock", "vertex"), "supply a model ID from this provider")
    reply = request(profile["url"], "/api/tags" if protocol == "ollama" else "/models",
                    _headers(protocol, secret), None, timeout)
    rows = reply.get("data", reply.get("models"))
    check(isinstance(rows, list), "model listing unavailable")
    choices = set()
    for row in rows[:4096]:
        value = row.get("id") or row.get("name")
        if isinstance(value, str) and MODEL.fullmatch(value):
            choices.add(value.removeprefix("models/") if protocol == "gemini" else value)
    return sorted(choices)


def payload(profile, system, prompt, maximum):
    name = profile["provider"]
    model = profile["model"]
    protocol = PRESETS[name].protocol
    messages = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
    if protocol == "responses":
        return "/responses", {"model": model, "store": False, "instructions": system,
                              "input": prompt, "max_output_tokens": maximum}
    if protocol == "messages":
        return "/messages", {"model": model, "system": system, "messages": messages[1:], "max_tokens": maximum}
    if protocol in ("gemini", "vertex"):
        target = "/models/" + quote(model.removeprefix("models/"), safe=".-_") + ":generateContent"
        return target, {"systemInstruction": {"parts": [{"text": system}]},
                        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                        "generationConfig": {"maxOutputTokens": maximum}}
    if protocol == "ollama":
        return "/api/chat", {"model": model, "messages": messages, "stream": False,
                             "options": {"num_predict": maximum}}
    field = "max_completion_tokens" if name in ("openai", "azure") else "max_tokens"
    return "/chat/completions", {"model": model, "messages": messages, field: maximum}


def _tokens(usage, first, second):
    counts = (usage.get(first), usage.get(second))
    if all(type(n) is int and 0 <= n < 10**9 for n in counts):
        return counts
    return None


def decode(protocol, reply):
    usage = reply.get("usage") or {}
    counts = _tokens(usage, "input_tokens", "output_tokens")
    if protocol == "responses":
        check(reply.get("status", "completed") == "completed", "incomplete response")
        parts = [p for item in reply["output"] if item["type"] == "message" for p in item["content"]]
        if any(part["type"] == "refusal" for part in parts):
            raise Refused("model declined")
        text = "".join(p["text"] for p in parts if p["type"] == "output_text")
    elif protocol == "messages":
        if reply.get("stop_reason") == "refusal":
            raise Refused("model declined")
        text = "".join(item["text"] for item in reply["content"] if item["type"] == "text")
    elif protocol in ("gemini", "vertex"):
        if reply.get("promptFeedback", {}).get("blockReason"):
            raise Refused("model declined")
        text = "".join(part.get("text", "") for part in reply["candidates"][0]["content"]["parts"]
                       if not part.get("thought"))
        meta = reply.get("usageMetadata", {})
        counts = _tokens(meta, "promptTokenCount", "candidatesTokenCount")
        if counts and type(meta.get("totalTokenCount")) is int:
            counts = (counts[0], max(counts[1], meta["totalTokenCount"] - counts[0]))
    elif protocol == "ollama":
        text = reply["message"]["content"]
        counts = _tokens(reply, "prompt_eval_count", "eval_count")
    elif protocol == "bedrock":
        text = "".join(item.get("text", "") for item in reply["output"]["message"]["content"])
        counts = _tokens(usage, "inputTokens", "outputTokens")
    else:
        choice = reply["choices"][0]
        if choice["message"].get("refusal") or choice.get("finish_reason") == "content_filter":
            raise Refused("model declined")
        text = choice["message"]["content"]
        counts = _tokens(usage, "prompt_tokens", "completion_tokens")
    check(isinstance(text, str) and 0 < len(text.strip()) <= 256000, "missing or oversized AI response")
    return text, counts


def invoke(profile, ref, secret, system, prompt, maximum, timeout):
    protocol = PRESETS[profile["provider"]].protocol
    if protocol == "bedrock":
        import boto3
        from botocore.config import Config
        region = profile["region"]
        check(re.fullmatch("[a-z]{2}(-[a-z]+){1,3}-[0-9]", region))
        session = boto3.Session(profile_name=ref[4:], region_name=region)
        options = Config(ignore_configured_endpoint_urls=True, retries={"total_max_attempts": 1},
                         connect_timeout=min(timeout, 10), read_timeout=timeout)
        with closing(session.client("bedrock-runtime", config=options)) as client:
            reply = client.converse(modelId=profile["model"], system=[{"text": system}],
                                    messages=[{"role": "user", "content": [{"text": prompt}]}],
                                    inferenceConfig={"maxTokens": maximum})
    else:
        path, body = payload(profile, system, prompt, maximum)
        reply = request(profile["url"], path, _headers(protocol, secret), body, timeout)
    return decode(protocol, reply)
