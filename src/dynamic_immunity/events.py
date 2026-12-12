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
DISPOSITION_BYTES = 2048    # of a Content-Disposition line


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


def multipart_parts(body: bytes, boundary: bytes) -> list[bytes]:
    """A multipart body taken apart at its delimiter lines: what stands before the first one, then
    each part.

    A delimiter is a line of its own: ``--boundary``, perhaps ``--``, perhaps blanks, the end of the
    line. The same bytes in the middle of a line belong to a value; read as a delimiter they would
    end a field early and hide the fields after it. From the last part allowed on, the rest of the
    body is that part, whatever lines it has. An empty list means the body has no delimiter line.
    """
    marker = b"--" + boundary
    parts: list[bytes] = []
    start = search = 0
    found = False
    while len(parts) < MULTIPART_PARTS:
        at = body.find(marker, search)
        if at < 0:
            break
        search = at + len(marker)
        if at > 0 and body[at - 1:at] != b"\n":
            continue
        end = search
        if body[end:end + 2] == b"--":
            end += 2
        while body[end:end + 1] in (b" ", b"\t"):
            end += 1
        if body[end:end + 2] == b"\r\n":
            end += 2
        elif body[end:end + 1] == b"\n":
            end += 1
        elif end < len(body):
            continue
        parts.append(body[start:at])
        start = search = end
        found = True
    if not found:
        return []
    parts.append(body[start:])
    return parts


def _parameters(text: bytes, quotes: bool = True, escapes: bool = True) -> list[bytes]:
    """``text`` split at semicolons: all of them, or those outside quoted strings (``quotes``), where a
    backslash may keep a quotation mark from ending the string (``escapes``). Applications read a
    header in each of these ways."""
    parts: list[bytes] = []
    start = at = 0
    quoted = False
    while at < len(text):
        byte = text[at:at + 1]
        if quoted:
            if escapes and byte == b"\\":
                at += 1
            elif byte == b'"':
                quoted = False
        elif quotes and byte == b'"':
            quoted = True
        elif byte == b";":
            parts.append(text[start:at])
            start = at + 1
        at += 1
    parts.append(text[start:])
    return parts


def _unquoted(value: bytes) -> bytes:
    """What a quoted string that begins ``value`` says: up to its closing quotation mark, a backslash
    standing for the byte after it."""
    out = bytearray()
    at = 1
    while at < len(value):
        byte = value[at:at + 1]
        if byte == b"\\" and at + 1 < len(value):
            out += value[at + 1:at + 2]
            at += 2
            continue
        if byte == b'"':
            break
        out += byte
        at += 1
    return bytes(out)


def _disposition(head: bytes) -> tuple[bytes | None, bytes | None, bool]:
    """The ``name`` and the ``filename`` a part's Content-Disposition gives it, and whether the part
    is a file for certain: one such line, with a plain ``filename`` however the line is read.
    ``filename*`` alone does not make it one, because not every application knows it."""
    name = filename = None
    lines = 0
    certain = False
    for line in head.split(b"\n"):
        line = line.strip()[:DISPOSITION_BYTES]
        if line[:20].lower() != b"content-disposition:":
            continue
        lines += 1
        for parameter in _parameters(line[20:]):
            key, _, value = parameter.partition(b"=")
            key, value = key.strip().lower(), value.strip()
            if value[:1] == b'"':
                value = _unquoted(value)
            if key == b"name":
                name = value
            elif key in (b"filename", b"filename*"):
                filename = value
        certain = all(any(_names_a_file(parameter) for parameter in _parameters(line[20:], quotes, escapes))
                      for quotes, escapes in ((False, False), (True, False), (True, True)))
    return name, filename, certain and lines == 1


def _names_a_file(parameter: bytes) -> bool:
    """``filename=...`` with something after the ``=``. A bare ``filename`` is no file to an
    application that expects a value there, and it reads the part as a field."""
    key, found, value = parameter.partition(b"=")
    return key.strip().lower() == b"filename" and bool(found) and bool(value.strip())


def multipart_form(body: bytes, boundary: bytes) -> tuple[list[tuple[str, str]], str]:
    """Read a ``multipart/form-data`` body: its fields as (name, value), and what the form says as
    one text, ``name=value&...``.

    For a file the value is the name it was sent under: what a file is called is something an
    application acts on, what it contains is not a parameter, and it is not read. A part counts as
    a file only if it is one however its header is read (``_disposition``); a part that one
    application would take for a file and another for a field is read as a field, and its file
    name as well. Whatever in the body is no part a form would have (text before the first
    delimiter, a part without a name) is in the text too.
    """
    parts = multipart_parts(body, boundary)
    fields: list[tuple[str, str]] = []
    loose: list[bytes] = [part for part in parts[:1] if part.strip()]
    for part in parts[1:]:
        # The header ends at the first empty line, whichever way its lines end. Looking for one
        # kind of line end first took everything up to the first ``\r\n\r\n`` for the header, also
        # a value that began after ``\n\n``.
        crlf, lf = part.find(b"\n\r\n"), part.find(b"\n\n")
        if crlf >= 0 and (lf < 0 or crlf < lf):
            found, head, content = True, part[:crlf], part[crlf + 3:]
        elif lf >= 0:
            found, head, content = True, part[:lf], part[lf + 2:]
        else:
            found, head, content = False, part, b""
        name, filename, certain = _disposition(head) if found else (None, None, False)
        if name is None and filename is None:
            if part.strip():
                loose.append(part)
            continue
        if content[-2:] == b"\r\n":
            content = content[:-2]
        elif content[-1:] == b"\n":
            content = content[:-1]
        key = (name or b"").decode("utf-8", "replace")
        if not certain:
            fields.append((key, content.decode("utf-8", "replace")))
        if filename is not None:
            fields.append((key, filename.decode("utf-8", "replace")))
    said = [f"{name}={value}" for name, value in fields] + [piece.decode("utf-8", "replace") for piece in loose]
    return fields, "&".join(said)


def looks_like_text(body: bytes) -> bool:
    """Is this body text? It is if at most a tenth of its beginning is something text does not
    consist of. One zero byte in a form does not make it an image, and that byte is what the
    zero-byte rule is for; an image is such bytes all through."""
    text = body[:SNIFFED_BYTES].decode("utf-8", "replace")
    strange = len(text) - len(text.translate(_STRANGE))
    return strange * 10 <= len(text)


# What text does not consist of: control characters other than tab and the line ends, and what is left
# of bytes that are not UTF-8.
_STRANGE = {code: None for code in (*range(9), 11, 12, *range(14, 32), 0xFFFD)}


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
        authority = re.split("[/?]", target[target.index("//") + 2:], maxsplit=1)[0]
        try:
            # ``urlsplit`` normalizes a host that is not ASCII, and a long run of combining marks
            # makes that slow. No host is this long; one that claims to be is read as a path.
            if len(authority) > 255 and not authority.isascii():
                raise ValueError("no host is this long")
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
    said = ""
    if raw and "multipart/form-data" in content_type:
        boundary = boundary_of(lowered.get("content-type", ""))
        if boundary:
            fields, said = multipart_form(raw[:INSPECTED_BYTES], boundary)
    # Whether a zero byte in the body means anything. In what a form says it does. In a body that
    # is text and is called text (or is called nothing) it does; an upload sent under such a name is
    # no text and still an upload. Under any other name a zero byte itself means nothing: the
    # messages of binary protocols are mostly readable strings with a few of them in between. There
    # only a zero byte that was written out counts (``%00``), which no such protocol does.
    named = not content_type or any(t in content_type for t in TEXT_TYPES)
    textual = looks_like_text(raw)
    # Every body is read as text, whatever it is called and whatever it looks like. An application
    # that takes a body for JSON under any name, or that forgives a broken byte, would otherwise be
    # reached past every rule about bodies by a wrong content type or one stray byte.
    inspected = said or body_text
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
        # A zero byte in what a request says is a way to cut a text short where one reader stops and
        # the next does not. In a file, or in a body that is no text at all, it is what such data
        # is made of: every image has one in its first few bytes.
        "has_null": has_null(target) or has_null(
            inspected[:4096] if said or (named and textual) else
            inspected[:4096].replace("\x00", "") if textual else ""),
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


_SECRET_WORD = re.compile("|".join(SECRET_PARAMS))
_NAME_START = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-[].")
_NAME_LENGTH = 64
_TAG_LENGTH = 512       # how far the end of a tag is looked for
_NAMES_TRIED = 64


def _not_a_credential(name: str) -> bool:
    """A token that guards a form against forgery is named like a credential and is none: it is of
    use only with the session it belongs to, and it stands first in the forms of whole frameworks."""
    return "csrf" in name or "xsrf" in name or "authenticity" in name or name == "_token"


def redact_body(text: str) -> str:
    """A body up to the first value of a parameter whose name looks like a credential.

    Rules see a body whole: an attack on a login form is in the password field. What is kept is
    another matter. A body is kept with a flagged request and with a sample of normal traffic, and
    a sample of normal traffic is somebody's ordinary login. By the time a body is kept it has been
    decoded, and a decoded value can contain the very characters that would mark its end: a password
    with ``&`` in it, a quotation mark that was ``%22``. So nothing is kept from where the first such
    value begins. The parameters before it stay, and ``args`` still names every parameter the
    request had.

    A value begins after a name that contains one of ``SECRET_PARAMS`` and whatever gives a name its
    value in the notation at hand: ``password=``, ``"password": ``, ``<password>``, ``password: ``.
    """
    tried = 0
    at = 0
    while True:
        found = _SECRET_WORD.search(text, at)
        if found is None:
            return text
        at, end = found.start(), found.end()
        limit = min(len(text), end + _NAME_LENGTH)
        while end < limit and text[end] in _NAME_START:
            end += 1
        start = at
        while start > max(0, at - _NAME_LENGTH) and text[start - 1] in _NAME_START:
            start -= 1
        if text[start - 1:start] == "<" and start > 0:
            # The name of an element: its value begins where the tag ends, after whatever attributes
            # the tag has. ``<password type="text">`` gives the name no value by itself.
            close = text.find(">", end, end + _TAG_LENGTH)
            tried += 1
            if tried > _NAMES_TRIED or not _not_a_credential(text[start:end]):
                # A tag that does not end within reach is cut where its name ends.
                return text[:close + 1 if close >= 0 else end] + "<redacted>"
            at = end
            continue
        if text[start - 2:start] == "</" and start > 1:
            at = end        # the end of an element: what it held came before
            continue
        # The name may end in a quotation mark, and blanks may stand before what gives it its value.
        # Further words may not: "my secret recipe: salt" names no credential.
        if end < len(text) and text[end] in "\"'":
            end += 1
        while end < limit and text[end] == " ":
            end += 1
        if end < len(text) and text[end] in "=:>":
            tried += 1
            if tried > _NAMES_TRIED or not _not_a_credential(text[start:end].rstrip("\"' ")):
                end += 1
                while end < len(text) and text[end] == " ":
                    end += 1
                return text[:end] + "<redacted>"
            at = end
        else:
            at += 1


def stored_view(view: dict[str, Any]) -> dict[str, Any]:
    """The part of a view that is safe to keep on disk."""
    kept = {k: v for k, v in view.items() if not k.startswith("_")}
    for key in ("body", "input", "command"):
        if isinstance(kept.get(key), str):
            kept[key] = truncate(kept[key], 4096)
    if isinstance(kept.get("body"), str) and "method" in kept:     # a request's body, not a tool's
        kept["body"] = redact_body(kept["body"])
    return kept
