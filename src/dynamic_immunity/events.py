"""Events: one normalized record for "something is about to happen".

Adapters turn an HTTP request, an agent tool call or a host signal into an
Event. The engine only ever looks at ``event.view``.
"""

from __future__ import annotations

import re
import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import parse_qsl, urlsplit

from .normalize import has_null, norm_path, norm_text, path_template, truncate

SECRET_HEADERS = {"authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token", "set-cookie"}
SECRET_PARAMS = ("password", "passwd", "secret", "token", "apikey", "api_key", "authorization", "credential")
TEXT_TYPES = ("json", "x-www-form-urlencoded", "xml", "text/", "graphql")


@dataclass
class Event:
    surface: str
    kind: str
    principals: list[str]
    view: dict[str, Any]
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    dry_run: bool = False

    def to_json(self) -> str:
        return json.dumps(
            {"surface": self.surface, "kind": self.kind, "principals": self.principals, "view": self.view},
            ensure_ascii=False, sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str, **extra: Any) -> "Event":
        data = json.loads(text)
        return cls(surface=data["surface"], kind=data["kind"], principals=data["principals"], view=data["view"], **extra)


def _digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def fingerprint(headers: Mapping[str, str]) -> str:
    """A coarse client fingerprint that survives a change of IP address."""
    ordered = ",".join(k for k in headers)
    basis = "|".join(
        [headers.get("user-agent", ""), headers.get("accept", ""), headers.get("accept-language", ""),
         headers.get("accept-encoding", ""), ordered]
    )
    return hashlib.sha1(basis.encode("utf-8", "replace")).hexdigest()[:12]


def _redact_query(query: str) -> str:
    parts = []
    for name, value in parse_qsl(query, keep_blank_values=True):
        if any(s in name.lower() for s in SECRET_PARAMS):
            value = "<redacted>"
        parts.append(f"{name}={value}")
    return "&".join(parts)


_INDEX = re.compile(r"\[\d*\]$")
_PATH_PARAMS = re.compile(r";[^/]*")


def _whole(text: str) -> str:
    """``text`` without lone surrogates. JSON can spell one (``"\\ud800"``) and Python reads it, but such
    text cannot be written to the store, and an error there would let the request pass."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8")
    return text


def request_args(raw_query: str, body_text: str, content_type: str) -> list[str]:
    """The request's parameters as ``name=value``, wherever they were sent and however they were spelled.

    Applications differ in where they look: many read a form body or a JSON body the same way as the
    query, accept ``name[]`` for ``name``, and trim a value. A rule that names a parameter should not
    depend on which of these spellings a client chose. Query, form body and the top level of a JSON
    body are read; names lose a trailing ``[]``; names and values are decoded, case-folded and trimmed.
    """
    pairs: list[tuple[str, Any]] = list(parse_qsl(raw_query, keep_blank_values=True))
    if "urlencoded" in content_type:
        pairs += parse_qsl(body_text[:16384], keep_blank_values=True)
    elif "json" in content_type and body_text[:1] == "{":
        try:
            data = json.loads(body_text[:16384])
        except (ValueError, RecursionError):    # before Python 3.14 deep nesting ends in RecursionError
            data = None
        if isinstance(data, dict):
            pairs += [(_whole(k), _whole(v) if isinstance(v, str) else v) for k, v in data.items()
                      if isinstance(v, (str, int, float, bool))]
    out: set[str] = set()
    for name, value in pairs[:200]:
        key = _INDEX.sub("", norm_text(str(name), limit=128))
        if not key:
            continue
        text = "<redacted>" if any(s in key for s in SECRET_PARAMS) else norm_text(str(value), limit=200)
        out.add(f"{key}={text}")
    return sorted(out)


def route_of(path_clean: str) -> str:
    """The route a path names: without path parameters (``;v=1``) and without a trailing slash."""
    route = _PATH_PARAMS.sub("", path_clean or "/")
    return path_template(route.rstrip("/") or "/")


def upgrade_view(view: dict[str, Any]) -> dict[str, Any]:
    """Give a server view that was stored by an earlier version the fields newer rules match on."""
    if "path_clean" in view and "route" not in view:
        view["route"] = route_of(str(view.get("path_clean", "/")))
    if "query" in view and "args" not in view:
        view["args"] = request_args(str(view.get("query", "")), str(view.get("body", "")),
                                    str(view.get("content_type", "")))
    return view


def split_target(target: str) -> tuple[str, str]:
    """Split a request target into path and query the way an origin server does.

    ``urlsplit`` would read ``//admin/x`` as host "admin" and path "/x"; a web server reads it as a path.
    """
    target = target.split("#", 1)[0]
    if target.lower().startswith(("http://", "https://")):
        try:
            parts = urlsplit(target)
        except ValueError:
            # ``http://[`` is not an address ``urlsplit`` accepts. Read as a path it is still a request
            # that can be judged; left to raise, it would be one the guard lets pass unjudged.
            parts = None
        if parts is not None:
            return parts.path or "/", parts.query
    path, _, query = target.partition("?")
    return path or "/", query


def http_event(
    method: str,
    target: str,
    headers: Mapping[str, str],
    body: bytes | str = b"",
    client_ip: str = "0.0.0.0",
    *,
    dry_run: bool = False,
    ts: float | None = None,
) -> Event:
    """Build an event for an incoming HTTP request, before it reaches the application.

    Never raises. The adapters forward a request when the guard fails, so that an outage of the guard
    is not an outage of the service; a request that made the reader fail would be forwarded as well.
    A request that cannot be read comes back as an event that says so, and the engine refuses it.
    """
    try:
        return _http_event(method, target, headers, body, client_ip, dry_run=dry_run, ts=ts)
    except Exception as exc:
        view = {"method": str(method).upper()[:32], "path": "/", "path_clean": "/", "path_template": "/",
                "query": "", "target": "/", "body": "", "headers": {}, "ua": "", "host": "", "content_type": "",
                "param_names": [], "args": [], "route": "/", "length": 0, "has_null": False, "ip": str(client_ip),
                "unreadable": type(exc).__name__, "_secrets": ""}
        return Event("server", "http.request", [f"ip:{client_ip}", "fp:unreadable"], view,
                     ts=ts or time.time(), dry_run=dry_run)


def _http_event(
    method: str,
    target: str,
    headers: Mapping[str, str],
    body: bytes | str = b"",
    client_ip: str = "0.0.0.0",
    *,
    dry_run: bool = False,
    ts: float | None = None,
) -> Event:
    lowered = {str(k).lower(): truncate(str(v), 2048) for k, v in headers.items()}
    raw_path, raw_query = split_target(target)
    path, path_clean = norm_path(raw_path)
    query_raw = _redact_query(raw_query)
    query = norm_text(query_raw, plus=True)
    content_type = lowered.get("content-type", "")
    if isinstance(body, bytes):
        body_text = body[:65536].decode("utf-8", "replace") if body else ""
    else:
        body_text = body
    inspect_body = bool(body_text) and (not content_type or any(t in content_type for t in TEXT_TYPES))
    body_norm = norm_text(body_text, plus="urlencoded" in content_type) if inspect_body else ""
    safe_headers = {k: (_digest(v) if k in SECRET_HEADERS else v) for k, v in lowered.items()}
    view = {
        "method": method.upper(),
        "path": path,
        "path_clean": path_clean,
        "path_template": path_template(path_clean),
        "query": query,
        "target": path + ("?" + query if query else ""),
        "body": body_norm,
        "headers": safe_headers,
        "ua": norm_text(lowered.get("user-agent", "")),
        "host": lowered.get("host", ""),
        "content_type": content_type,
        "param_names": sorted({n.lower() for n, _ in parse_qsl(raw_query, keep_blank_values=True)}),
        "args": request_args(raw_query, body_text, content_type),
        "route": route_of(path_clean),
        "length": len(body) if body else 0,
        "has_null": has_null(target) or has_null(body_text[:4096]),
        "ip": client_ip,
        # Raw secrets are matched against honeytokens, then dropped before storage.
        "_secrets": " ".join(lowered.get(h, "") for h in SECRET_HEADERS) + " " + raw_query,
    }
    principals = [f"ip:{client_ip}", f"fp:{fingerprint(lowered)}"]
    return Event("server", "http.request", principals, view, ts=ts or time.time(), dry_run=dry_run)


def tool_event(
    session: str,
    tool: str,
    tool_input: Mapping[str, Any] | None,
    *,
    cwd: str = "",
    source: str = "claude-code",
    annotations: Mapping[str, Any] | None = None,
    agent_config: Mapping[str, Any] | None = None,
    dry_run: bool = False,
    ts: float | None = None,
) -> Event:
    """Build an event for an agent tool call, before the tool runs."""
    from .innate.classify import classify_tool_call

    tool_input = dict(tool_input or {})
    agent_config = agent_config or {}
    view = classify_tool_call(
        tool, tool_input, cwd=cwd, annotations=annotations or {},
        egress_allow=set(agent_config.get("egress_allow", [])),
        trusted_mcp=set(agent_config.get("trusted_mcp", [])),
    )
    view["source"] = source
    view["cwd"] = cwd
    return Event("agent", "tool.call", [f"session:{session}"], view, ts=ts or time.time(), dry_run=dry_run)


def host_event(kind: str, principal: str, fields: Mapping[str, Any], *, ts: float | None = None) -> Event:
    """Build an event for a host signal such as a failed login line or a touched canary file."""
    view = {k: (norm_text(v) if isinstance(v, str) else v) for k, v in fields.items()}
    view["signal"] = kind
    return Event("host", f"host.{kind}", [principal], view, ts=ts or time.time())


def stored_view(view: dict[str, Any]) -> dict[str, Any]:
    """The part of a view that is safe to keep on disk."""
    kept = {k: v for k, v in view.items() if not k.startswith("_")}
    for key in ("body", "input", "command"):
        if isinstance(kept.get(key), str):
            kept[key] = truncate(kept[key], 4096)
    return kept
