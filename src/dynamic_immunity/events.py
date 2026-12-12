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

# In this order: ``_secrets`` joins their values, and two processes should build the same text.
SECRET_HEADERS = ("authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token", "set-cookie")
SECRET_PARAMS = ("password", "passwd", "secret", "token", "apikey", "api_key", "authorization", "credential")
TEXT_TYPES = ("json", "x-www-form-urlencoded", "xml", "text/", "graphql")
INSPECTED_BYTES = 65536     # of a body, from its start
SNIFFED_BYTES = 2048        # of a body of an unnamed kind, to tell text from anything else
MULTIPART_PARTS = 200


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


def boundary_of(content_type: str) -> bytes:
    """The boundary a ``multipart/form-data`` content type names, as the bytes it is in the body."""
    for parameter in content_type.split(";")[1:]:
        name, _, value = parameter.partition("=")
        if name.strip().lower() == "boundary":
            value = value.strip()
            if value[:1] == '"':
                value = value[1:].split('"', 1)[0]
            return value.encode("latin-1", "replace") if 0 < len(value) <= 200 else b""
    return b""


def multipart_fields(body: bytes, boundary: bytes) -> list[tuple[str, str]]:
    """The fields of a ``multipart/form-data`` body as (name, value). For a file the value is the name
    it was sent under: what a file is called is something an application acts on, what is in it is not
    a parameter."""
    fields: list[tuple[str, str]] = []
    for piece in body.split(b"--" + boundary)[1:MULTIPART_PARTS + 1]:
        if piece[:2] == b"--":      # the closing line
            break
        head, found, content = piece.partition(b"\r\n\r\n")
        if not found:
            head, found, content = piece.partition(b"\n\n")
            if not found:
                continue
        name = filename = None
        for line in head.split(b"\n"):
            line = line.strip()
            if line[:20].lower() != b"content-disposition:":
                continue
            for parameter in line[20:].split(b";"):
                key, _, value = parameter.partition(b"=")
                key, value = key.strip().lower(), value.strip()
                if value[:1] == b'"':
                    value = value[1:].split(b'"', 1)[0]
                if key == b"name":
                    name = value
                elif key in (b"filename", b"filename*"):
                    filename = value
        if name is None and filename is None:
            continue
        if content[-2:] == b"\r\n":
            content = content[:-2]
        elif content[-1:] == b"\n":
            content = content[:-1]
        value = content if filename is None else filename
        fields.append(((name or b"").decode("utf-8", "replace"), value.decode("utf-8", "replace")))
    return fields


def looks_like_text(body: bytes) -> bool:
    """Is this body text? Its first bytes are, if they are UTF-8 without a zero byte. An application
    that reads a body as JSON or as a form whatever it is called reads text; an upload is not."""
    head = body[:SNIFFED_BYTES]
    if b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as exc:
        # A character cut in two by the limit is not a sign of anything.
        return len(body) > len(head) and exc.start >= len(head) - 3
    return True


def request_args(raw_query: str, body_text: str, content_type: str, fields: list[tuple[str, str]] | None = None,
                 any_json: bool = False) -> list[str]:
    """The request's parameters as ``name=value``, wherever they were sent and however they were spelled.

    Applications differ in where they look: many read a form body or a JSON body the same way as the
    query, accept ``name[]`` for ``name``, and trim a value. A rule that names a parameter should not
    depend on which of these spellings a client chose. Query, form body, the fields of a multipart
    body (``fields``) and the top level of a JSON body are read; names lose a trailing ``[]``; names
    and values are decoded, case-folded and trimmed. ``any_json`` reads a body that begins like JSON
    as JSON whatever its content type says.
    """
    pairs: list[tuple[str, Any]] = list(parse_qsl(raw_query, keep_blank_values=True))
    if fields:
        pairs += fields
    elif "urlencoded" in content_type:
        pairs += parse_qsl(body_text[:16384], keep_blank_values=True)
    elif ("json" in content_type or any_json) and body_text[:1] == "{":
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
    # A media type is not case-sensitive. Read as written, ``Application/JSON`` named no kind of body
    # the guard looks into, and the application read the JSON all the same.
    content_type = lowered.get("content-type", "").lower()
    raw = body if isinstance(body, bytes) else body.encode("utf-8", "replace")
    body_text = raw[:INSPECTED_BYTES].decode("utf-8", "replace") if isinstance(body, bytes) else body
    fields: list[tuple[str, str]] = []
    if raw and "multipart/form-data" in content_type:
        boundary = boundary_of(lowered.get("content-type", ""))
        if boundary:
            fields = multipart_fields(raw[:INSPECTED_BYTES], boundary)
    named = not content_type or any(t in content_type for t in TEXT_TYPES)
    if fields:
        # What the forms of a multipart body say, without what its files contain.
        inspected = "&".join(f"{name}={value}" for name, value in fields)
    elif body_text and (named or looks_like_text(raw)):
        # Text under a name the guard does not know is read too: an application that takes a body
        # for JSON whatever it is called would otherwise be reached past every rule about bodies.
        inspected = body_text
    else:
        inspected = ""
    body_norm = norm_text(inspected, plus="urlencoded" in content_type) if inspected else ""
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
        "args": request_args(raw_query, body_text, content_type, fields, any_json=bool(inspected)),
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


def _names_secret(name: str) -> bool:
    return any(s in name for s in SECRET_PARAMS)


def redact_body(text: str) -> str:
    """A body without the values of parameters whose names look like credentials.

    Rules see a body whole: an attack on a login form is in the password field. What is kept is
    another matter. A body is kept with a flagged request and with a sample of normal traffic, and
    a sample of normal traffic is somebody's ordinary login. In ``name=value&...`` and in
    ``"name": value`` the value goes; the name stays, so that what is kept still shows which
    parameters a request had.
    """
    if not _names_secret(text):
        return text
    parts = []
    for part in text.split("&"):
        name, found, _ = part.partition("=")
        parts.append(name + "=<redacted>" if found and _names_secret(name) else _redact_json(part))
    return "&".join(parts)


def _redact_json(text: str) -> str:
    """Replace the value after every ``"name":`` whose name looks like a credential.

    Every stretch between two quotation marks is tried as a name, also the stretch between the end of
    one string and the start of the next, so that an escaped quotation mark somewhere cannot put the
    reading out of step with the text.
    """
    out: list[str] = []
    at = 0
    start = text.find('"')
    while start >= 0:
        end = text.find('"', start + 1)
        if end < 0:
            break
        colon = end + 1
        while colon < len(text) and text[colon] == " ":
            colon += 1
        if colon < len(text) and text[colon] == ":" and _names_secret(text[start + 1:end]):
            value = colon + 1
            while value < len(text) and text[value] == " ":
                value += 1
            stop = value
            if stop < len(text) and text[stop] == '"':
                stop += 1
                while stop < len(text) and text[stop] != '"':
                    stop += 2 if text[stop] == "\\" else 1
                stop = min(len(text), stop + 1)
            elif stop < len(text) and text[stop] in "{[":
                # A value with values of its own goes whole: what is in it has names nobody listed.
                depth = 0
                while stop < len(text):
                    if text[stop] == '"':
                        stop += 1
                        while stop < len(text) and text[stop] != '"':
                            stop += 2 if text[stop] == "\\" else 1
                    elif text[stop] in "{[":
                        depth += 1
                    elif text[stop] in "}]":
                        depth -= 1
                        if depth == 0:
                            stop += 1
                            break
                    stop += 1
                stop = min(len(text), stop)
            else:
                while stop < len(text) and text[stop] not in ",} ":
                    stop += 1
            out.append(text[at:value])
            out.append('"<redacted>"')
            at = stop
            start = text.find('"', stop)
        else:
            start = end
    out.append(text[at:])
    return "".join(out)


def stored_view(view: dict[str, Any]) -> dict[str, Any]:
    """The part of a view that is safe to keep on disk."""
    kept = {k: v for k, v in view.items() if not k.startswith("_")}
    for key in ("body", "input", "command"):
        if isinstance(kept.get(key), str):
            kept[key] = truncate(kept[key], 4096)
    if isinstance(kept.get("body"), str) and "method" in kept:     # a request's body, not a tool's
        kept["body"] = redact_body(kept["body"])
    return kept
