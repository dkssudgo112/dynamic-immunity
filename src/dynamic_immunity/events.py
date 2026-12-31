"""Events: one normalized record for "something is about to happen".

Adapters turn an HTTP request, an agent tool call or a host signal into an
Event. The engine only ever looks at ``event.view``.
"""

from __future__ import annotations

import binascii
import re
import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, urlsplit

from .normalize import MAX_FIELD, decode_layers, has_null, norm_text, path_details, path_template, truncate

# In this order: ``_secrets`` joins their values, and two processes should build the same text.
SECRET_HEADERS = ("authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token", "set-cookie")
SECRET_PARAMS = ("password", "passwd", "secret", "token", "apikey", "api_key", "authorization", "credential")
TEXT_TYPES = ("json", "x-www-form-urlencoded", "xml", "text/", "graphql")
INSPECTED_BYTES = 65536     # of a body, from its start
MULTIPART_PARTS = 200
DISPOSITION_BYTES = 2048    # of a Content-Disposition line
FILE_NAMES = 4              # of one part, read as fields


@dataclass
class Event:
    surface: str
    kind: str
    principals: list[str]
    view: dict[str, Any]
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    dry_run: bool = False
    # Query, body, content type and content encoding as they were sent, for an approved input contract. Not in the view:
    # rules do not see them, the edge does not build them and nothing keeps them. None if the event was rebuilt from a view.
    sent: tuple[str, str, str, str] | None = field(default=None, repr=False)
    # Names of parameters whose value was sent in another spelling than rules see. The application may have read another value.
    respelled: list[str] = field(default_factory=list, repr=False)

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


def _credential(name: str) -> bool:
    """Whether a parameter is named like a credential: by its name as it was sent, and as it reads
    once normalized. ``tok%2565n`` and a full-width ``token`` are ``token`` in what is kept, and a
    name is cut to 128 characters among the parameters but not in the query, so the word may stand
    only in what one of the two keeps. The value must not be kept beside either."""
    return _names_secret(name.lower()) or _names_secret(norm_text(name))


def _query(query: str) -> tuple[str, str]:
    """A query string as its parameters say it, twice: as rules see it, and as it is kept, where the
    value of a parameter whose name looks like a credential is replaced."""
    seen, kept = [], []
    for name, value in parse_qsl(query, keep_blank_values=True):
        seen.append(f"{name}={value}")
        kept.append(f"{name}=<redacted>" if _credential(name) else seen[-1])
    return "&".join(seen), "&".join(kept)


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


_BOUNDARY = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'+_-.")
_BOUNDARY_QUOTED = _BOUNDARY | frozenset("(),/:=? ")


def boundary_of(content_type: str) -> bytes:
    """The boundary of a ``multipart/form-data`` content type, as the bytes it is in the body: empty
    unless the header names one, once, in a way every reader takes alike.

    Applications do not agree on a header that says it twice (``boundary=A; boundary=B``), in another
    notation (``boundary*=``), with blanks around the ``=``, or under another media type that only
    mentions this one in a parameter. Whichever of them the guard followed, a client could send the
    parts the other way. Such a body is not taken apart: it is read as text, whole.
    """
    media, _, rest = content_type.partition(";")
    if media.strip(" \t").lower() != "multipart/form-data":
        return b""
    boundary = None
    for parameter in rest.split(";"):
        written, found, value = parameter.partition("=")
        name = written.strip(" \t").lower()
        if not name.startswith("boundary"):
            continue
        value = value.rstrip(" \t")
        if name != "boundary" or not found or boundary is not None or written != written.rstrip(" \t"):
            return b""
        if value[:1] == '"':
            if len(value) < 3 or value[-1] != '"' or value[-2] == " " or not _BOUNDARY_QUOTED.issuperset(value[1:-1]):
                return b""
            boundary = value[1:-1]
        elif not value or not _BOUNDARY.issuperset(value):
            return b""
        else:
            boundary = value
    return boundary.encode("ascii") if boundary and len(boundary) <= 200 else b""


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


def _parameters(text: bytes) -> list[bytes]:
    """``text`` split at the semicolons outside quoted strings, where a backslash keeps a quotation
    mark from ending the string."""
    parts: list[bytes] = []
    start = at = 0
    quoted = False
    while at < len(text):
        byte = text[at:at + 1]
        if quoted:
            if byte == b"\\":
                at += 1
            elif byte == b'"':
                quoted = False
        elif byte == b'"':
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


def _disposition(head: bytes) -> tuple[bytes | None, list[bytes]]:
    """The ``name`` and the file names a part's Content-Disposition gives it, read the forgiving way:
    any line that begins like one, parameters in any spelling. For a part that is not written the
    plain way (``_plain``), of which everything is read anyway."""
    name = None
    filenames: list[bytes] = []
    for line in head.split(b"\n"):
        line = line.strip()[:DISPOSITION_BYTES]
        if line[:20].lower() != b"content-disposition:":
            continue
        for parameter in _parameters(line[20:]):
            key, _, value = parameter.partition(b"=")
            key, value = key.strip().lower(), value.strip()
            if value[:1] == b'"':
                value = _unquoted(value)
            if key == b"name":
                name = value
            elif key in (b"filename", b"filename*") and len(filenames) < FILE_NAMES:
                filenames.append(value)
    return name, filenames


_TOKEN = frozenset(b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_NOT_IN_A_LINE = frozenset((*range(9), *range(10, 32), 127))    # control bytes other than the tab


def _plain(part: bytes) -> tuple[dict[bytes, bytes], bytes, bytes] | None:
    """A part written the way HTTP clients write one, taken apart: the parameters of its
    Content-Disposition, its header, its content. None for any other part.

    Plain is: header lines that end in CR LF, each ``Name: value`` with nothing before the name or
    the colon, an empty line after them; one Content-Disposition line, ``form-data`` and then
    ``name``, ``filename``, ``filename*``, each at most once, each ``key=value`` with nothing around
    the ``=``, the value a token or a quoted string with no quotation mark or backslash in it and
    no semicolon.

    A header written any other way is read differently by different applications: one takes a line
    for the continuation of the line before, another skips it; one ends a quoted string where
    another reads on; one knows a second ``filename``, another the first. So only a plain part can
    be a file whose content is left unread, and of a part that is not plain the header is read as
    well.
    """
    end = part.find(b"\r\n\r\n")
    if end < 0:
        return None
    disposition = None
    for line in part[:end].split(b"\r\n"):
        name, colon, value = line.partition(b":")
        if not colon or not name or not _TOKEN.issuperset(name) or not _NOT_IN_A_LINE.isdisjoint(line):
            return None
        if name.lower() == b"content-disposition":
            if disposition is not None or len(value) > DISPOSITION_BYTES:
                return None
            disposition = value
    if disposition is None:
        return None
    pieces = disposition.split(b";")
    if pieces[0].strip(b" \t").lower() != b"form-data":
        return None
    said: dict[bytes, bytes] = {}
    for piece in pieces[1:]:
        key, found, value = piece.strip(b" \t").partition(b"=")
        key = key.lower()
        if not found or key not in (b"name", b"filename", b"filename*") or key in said:
            return None
        if value[:1] == b'"' and key != b"filename*":
            if len(value) < 2 or value[-1:] != b'"' or b'"' in value[1:-1] or b"\\" in value[1:-1]:
                return None
            value = value[1:-1]
        elif not value or not _TOKEN.issuperset(value):
            return None
        said[key] = value
    return (said, part[:end], part[end + 4:]) if b"name" in said else None


def _is_a_file(said: dict[bytes, bytes]) -> bool:
    """Whether the parameters of a plain part make it a file to every application: a ``filename``
    that is not empty, and no ``filename*`` that some would read as an empty one. ``filename*``
    alone does not make a file, because not every application knows it."""
    if not said.get(b"filename"):
        return False
    extended = said.get(b"filename*")
    if extended is None:
        return True
    pieces = extended.split(b"'")       # charset'language'name
    return len(pieces) == 3 and bool(pieces[0]) and bool(pieces[2])


_NOT_BASE64 = bytes(range(256)).translate(None, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
_QUOTED_PRINTABLE = re.compile(rb"=(?:\r?\n|([0-9A-Fa-f]{2}))")


def _decoded(head: bytes, content: bytes) -> list[bytes]:
    """What the content of a part is to an application that follows the part's
    Content-Transfer-Encoding. Browsers do not send that header, but some applications decode
    base64 or quoted-printable when a part has it, and what they then read is not what was sent."""
    out: list[bytes] = []
    seen: set[bytes] = set()
    for line in head.split(b"\n"):
        line = line.strip()
        if line[:26].lower() != b"content-transfer-encoding:":
            continue
        how = line[26:].strip().lower()
        if how in seen:
            continue
        seen.add(how)
        if how == b"base64":
            # Forgiving: whatever is no base64 digit is skipped, the first ``=`` ends it.
            digits = content.split(b"=", 1)[0].translate(None, _NOT_BASE64)
            digits = digits[:len(digits) - (len(digits) % 4 == 1)]
            out.append(binascii.a2b_base64(digits + b"=" * (-len(digits) % 4)))
        elif how == b"quoted-printable":
            out.append(_QUOTED_PRINTABLE.sub(lambda m: bytes([int(m.group(1), 16)]) if m.group(1) else b"", content))
    return out


def multipart_form(body: bytes, boundary: bytes) -> tuple[list[tuple[str, str]], str]:
    """Read a ``multipart/form-data`` body: its fields as (name, value), and what the form says as
    one text, ``name=value&...``.

    For a file the value is the name it was sent under: what a file is called is something an
    application acts on, what it contains is not a parameter, and it is not read. A part is a file
    only if it is written the plain way (``_plain``) in a form that is plain all through, has a
    file name every application takes for one (``_is_a_file``), and holds nothing that could be
    read as a delimiter. Any other part is
    read as a field: its content, its content decoded where the part names an encoding
    (``_decoded``), its file names, and its header too if that is not plain. Whatever in the body
    is no part a form would have (text before the first delimiter, a part without a name) is in
    the text as well. So nothing a client sends is left unread because of how it was written;
    only a file written the way clients write files is.
    """
    parts = multipart_parts(body, boundary)
    marker = b"--" + boundary
    fields: list[tuple[str, str]] = []
    loose: list[bytes] = [part for part in parts[:1] if part.strip()]
    read = [_plain(part) for part in parts[1:]]
    # A part is where it is only if every reader took the parts before it apart alike. One part
    # whose header never ends is, to an application that reads on to the next empty line, the
    # owner of the next part's content, file or not. So a file is left unread only in a form that
    # is plain all through: nothing before the first delimiter, every part plain and without
    # anything in its content that could be a delimiter to somebody (a part that seems to end
    # later than it does hides the same), nothing after the last part but perhaps an empty rest.
    whole = not loose and all((plain is not None and marker not in plain[2]) or (at == len(read) - 1 and not parts[-1].strip())
                              for at, plain in enumerate(read))
    for part, plain in zip(parts[1:], read):
        if plain is not None:
            said, head, content = plain
            name: bytes | None = said[b"name"]
            filenames = [said[key] for key in (b"filename", b"filename*") if key in said]
            certain = whole and _is_a_file(said)
        else:
            # The header ends at the first empty line, whichever way its lines end. Looking for one
            # kind of line end first took everything up to the first ``\r\n\r\n`` for the header,
            # also a value that began after ``\n\n``.
            crlf, lf = part.find(b"\n\r\n"), part.find(b"\n\n")
            if crlf >= 0 and (lf < 0 or crlf < lf):
                found, head, content = True, part[:crlf], part[crlf + 3:]
            elif lf >= 0:
                found, head, content = True, part[:lf], part[lf + 2:]
            else:
                found, head, content = False, part, b""
            name, filenames = _disposition(head) if found else (None, [])
            if name is None and not filenames:
                if part.strip():
                    loose.append(part)
                continue
            loose.append(head)
            certain = False
        if content[-2:] == b"\r\n":
            content = content[:-2]
        elif content[-1:] == b"\n":
            content = content[:-1]
        key = (name or b"").decode("utf-8", "replace")
        if not certain:
            # A part that names a file in some way (by a name that is not empty: an empty one makes
            # a field of it to several) is a file to some application, and files are made of zero bytes. It is read, since to another application it may be a field, but
            # a zero byte in it is no sign of anything; one that is written out (``%00``) still is.
            # (``charset'language'name`` names what stands after its second apostrophe.)
            named = any(name.split(b"'", 2)[2] if name.count(b"'") >= 2 else name for name in filenames)
            for text in (content, *_decoded(head, content)):
                fields.append((key, (text.replace(b"\x00", b"") if named else text).decode("utf-8", "replace")))
        fields += [(key, filename.decode("utf-8", "replace")) for filename in filenames]
    said_text = [f"{name}={value}" for name, value in fields] + [piece.decode("utf-8", "replace") for piece in loose]
    return fields, "&".join(said_text)


def _says_null(text: str) -> bool:
    """A zero byte in the beginning of a body: the byte, one written as ``%00``, or, in what begins
    like JSON, one written the way JSON writes it."""
    return has_null(text) or (text.lstrip("\ufeff \t\r\n")[:1] in ("{", "[") and _JSON_NULL.search(text) is not None)


# ``\u0000`` after an even number of backslashes. After an odd number the backslash before the ``u``
# is itself escaped, and the text says a backslash and "u0000".
_JSON_NULL = re.compile(r"(?<!\\)(?:\\\\)*\\u0000")


def request_args(raw_query: str, body_text: str, content_type: str, fields: list[tuple[str, str]] | None = None,
                 any_json: bool = False, kept: bool = False) -> list[str]:
    """The request's parameters as ``name=value``: as rules see them, or (``kept``) as they are kept,
    with the value of a parameter whose name looks like a credential replaced."""
    return _request_args(raw_query, body_text, content_type, fields, any_json)[1 if kept else 0]


def _request_args(raw_query: str, body_text: str, content_type: str, fields: list[tuple[str, str]] | None,
                  any_json: bool) -> tuple[list[str], list[str], list[str], list[str]]:
    """The request's parameters as ``name=value``, wherever they were sent and however they were spelled.

    Applications differ in where they look: many read a form body or a JSON body the same way as the
    query, accept ``name[]`` for ``name``, and trim a value. A rule that names a parameter should not
    depend on which of these spellings a client chose. Query, form body, the fields of a multipart
    body (``fields``) and the top level of a JSON body are read; names lose a trailing ``[]``; names
    and values are decoded, case-folded and trimmed. ``any_json`` reads a body that begins like JSON
    as JSON whatever its content type says. A body whose type names several of these is read each way: with
    ``application/x-www-form-urlencoded+json`` some applications do the one and some the other.

    Returned twice: whole, for rules, and for keeping. An attack is sent in whichever parameter is
    weak, and that may well be one called ``token`` or ``password``. Rules that saw ``<redacted>``
    there saw nothing; what is written down still has it. The third list names the parameters whose
    value was sent in another spelling than the one returned, the fourth those whose value has several lines.
    """
    pairs: list[tuple[str, Any]] = list(parse_qsl(raw_query, keep_blank_values=True))
    pairs += fields or []
    if "urlencoded" in content_type:
        pairs += parse_qsl(body_text[:16384], keep_blank_values=True)
    if ("json" in content_type or any_json) and body_text[:1] == "{":
        try:
            data = json.loads(body_text[:16384])
        except (ValueError, RecursionError):    # before Python 3.14 deep nesting ends in RecursionError
            data = None
        if isinstance(data, dict):
            pairs += [(_whole(k), _whole(v) if isinstance(v, str) else v) for k, v in data.items()
                      if isinstance(v, (str, int, float, bool))]
    seen: set[str] = set()
    kept: set[str] = set()
    respelled: set[str] = set()
    lines: set[str] = set()
    for name, value in pairs[:200]:
        key = _INDEX.sub("", norm_text(str(name), limit=128))
        if not key:
            continue
        text = norm_text(str(value), limit=200)
        if isinstance(value, str) and value[:200] != text:
            respelled.add(key)
        if isinstance(value, str) and _several_lines(value):
            lines.add(key)
        said = f"{key}={text}"
        seen.add(said)
        kept.add(f"{key}=<redacted>" if _names_secret(key) or _credential(str(name)) else said)
    return sorted(seen), (sorted(kept) if kept != seen else sorted(seen)), sorted(respelled), sorted(lines)


def _several_lines(value: str) -> bool:
    """Whether a value goes on in another line. In ``args`` a line end is a blank, but a shell starts a new command there."""
    text = value[:MAX_FIELD]
    if "\n" not in text and "\r" not in text and "%" not in text and "&" not in text:
        return False
    text = decode_layers(text).strip(" \t\r\n")
    return "\n" in text or "\r" in text


def more_args(body: str) -> list[str]:
    """What a JSON body says beyond ``args``: values wrapped in a list or an object, and any value where something precedes the brace.

    ``args`` holds the plain values of an object that begins with the first character, here and in the edge. An application reads
    {"doc": ["x"]} or a body after an empty line just as well, so a rule about ``args`` has to see those too. They are kept beside
    the view and are never stored.
    """
    text = body[:INSPECTED_BYTES].lstrip("\ufeff \t\r\n")
    if text[:1] != "{":
        return []
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    out: set[str] = set()

    def leaves(node: Any, depth: int) -> Any:
        if isinstance(node, (list, dict)) and depth < 6:
            for one in list(node.values() if isinstance(node, dict) else node)[:50]:
                yield from leaves(one, depth + 1)
        elif isinstance(node, (str, int, float)):
            yield node
    for name, value in list(data.items())[:200]:
        key = _INDEX.sub("", norm_text(_whole(name), limit=128))
        if key and (isinstance(value, (list, dict)) or body[:1] != "{"):
            out.update(f"{key}={norm_text(_whole(str(one)), limit=200)}" for one, _ in zip(leaves(value, 0), range(100)))
    return sorted(out)[:200]


_ODD = re.compile(r"""^<|^url:|['"\\$]|//|/\./""")


_NUMERAL = re.compile(r"0x0*([0-9a-f]{0,8})|0+([0-7]{0,11})|([1-9][0-9]{0,9})")
_SCHEME = re.compile(r"(?:[a-z][a-z0-9+.-]*:)?")


def _address(host: str) -> str:
    """The address that a host written in numbers stands for, in the usual four decimals, or "". ``0177.1``, ``0x7f000001``,
    ``2130706433`` and ``[::ffff:7f00:1]`` all lead back to the machine itself."""
    host = host.removeprefix("[").removesuffix("]")
    if host in ("::", "::1"):
        return "0.0.0.0" if host == "::" else "127.0.0.1"
    if host.startswith("::ffff:"):
        host = host[7:]
        high, colon, low = host.partition(":")
        if colon:
            if not re.fullmatch("[0-9a-f]{1,4}", high) or not re.fullmatch("[0-9a-f]{1,4}", low):
                return ""
            host = "0x%04x%04x" % (int(high, 16), int(low, 16))
    parts, total = host.removesuffix(".").split("."), 0
    if len(parts) > 4:
        return ""
    for n, part in enumerate(parts, 1):
        found = _NUMERAL.fullmatch(part)
        if not found:
            return ""
        number = int(found[1] or "0", 16) if found[1] is not None else int(found[2] or "0", 8) if found[2] is not None else int(found[3])
        room = 8 * (5 - n) if n == len(parts) else 8       # the last one fills what is left
        if number >> room:
            return ""
        total = total << room | number
    return ".".join(str(total >> shift & 255) for shift in (24, 16, 8, 0))


def _numbered(text: str) -> str:
    """An address of the web with its host as ``_address`` reads it."""
    start = text.find("//")
    if start < 0 or not _SCHEME.fullmatch(text[:start]):
        return text
    rest = text[start + 2:]
    where = rest[:next((n for n, char in enumerate(rest) if char in "/?#"), len(rest))]
    at = where.rfind("@") + 1
    place = where[at:]
    if place[:1] == "[":
        cut = place.find("]") + 1
    elif place.count(":") > 1:              # an address of the new kind without its brackets, which some programs accept
        port = place.rfind(":")
        cut = port if re.fullmatch("[0-9]+", place[port + 1:]) else len(place)
    else:
        cut = place.find(":") if ":" in place else len(place)
    address = _address(place[:cut])
    return text[:start + 2] + where[:at] + address + place[cut:] + rest[len(where):] if address else text


def plainly(value: str) -> str:
    """What a value comes to for programs that take it apart: without the brackets and the ``URL:`` that some readers of addresses drop,
    without the quotes and backslashes that a shell removes, without the steps of a path that lead nowhere, and with a host that is
    written in numbers in the usual way. ``c''at /srv/./x`` is ``cat /srv/x``. The edge does the same, character by character."""
    if not _ODD.search(value):
        return value
    text = value
    if text[:1] == "<" and text[-1:] == ">" and len(text) > 1:
        text = text[1:-1].strip(" ")
    if text[:4] == "url:":
        text = text[4:].strip(" ")
    for empty, plain in (("${ifs}", " "), ("$ifs", " "), ("$@", ""), ("$*", ""), ("\'", ""), ('"', ""), ("\\", "")):
        text = text.replace(empty, plain)
    text = _numbered(text)
    while "/./" in text:
        text = text.replace("/./", "/")
    out = ""
    for char in text:
        if char != "/" or not out.endswith("/") or out.endswith((":/", "://")):     # file:///srv keeps its three
            out += char
    return " ".join(part for part in out.split(" ") if part)


def more(args: Iterable[str], body: str = "") -> list[str]:
    """What rules about ``args`` see besides: what a JSON body wraps (``more_args``), and values the way a program reads them (``plainly``)."""
    wrapped = more_args(body) if body else []
    out = set(wrapped)
    for arg in (*args, *wrapped):
        name, _, value = arg.partition("=")
        if (plain := plainly(value)) != value:
            out.add(f"{name}={plain}")
    return sorted(out)[:300]


def beside(event: Event) -> dict[str, Any]:
    """What rules see of a request that is not part of the view it is stored as."""
    args = event.view.get("args")
    return {"_respelled": event.respelled, "_more": more(args if isinstance(args, list) else (), event.sent[1] if event.sent else "")}


# Headers that browsers, clients and proxies send by themselves. Any other one was put there on purpose.
_USUAL_HEADERS = frozenset((
    "host", "user-agent", "accept", "accept-language", "accept-encoding", "accept-charset", "content-type", "content-length", "content-encoding",
    "content-language", "transfer-encoding", "connection", "keep-alive", "upgrade", "upgrade-insecure-requests", "referer", "origin", "cache-control",
    "pragma", "range", "if-range", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since", "expect", "te", "trailer", "dnt", "via",
    "forwarded", "priority", "save-data", "date", "from", "x-requested-with", "x-real-ip", "x-request-id", "x-correlation-id", "x-amzn-trace-id",
    "traceparent", "tracestate", "x-csrf-token", "x-xsrf-token", "x-user-agent", "x-grpc-web", "content-disposition", "idempotency-key", "proxy-connection"))


_SECRET_HEADER = re.compile(r"token|secret|passw|credential|session|signature|cookie|api-?key|(?:^|[_-])(?:key|auth|jwt|sig|otp|pin)(?:$|[_-])")


def unusual_headers(view: dict[str, Any]) -> dict[str, str]:
    """The headers of a request that somebody chose to send, without credentials and without what software adds by itself.

    These go to models and into cases, so the value of a header that may be a credential by its name is left out."""
    return {name: "<redacted>" if _SECRET_HEADER.search(name) else str(value)[:200] for name, value in (view.get("headers") or {}).items()
            if name not in _USUAL_HEADERS and name not in SECRET_HEADERS and not name.startswith(("sec-", "x-forwarded-", "cf-", "x-b3-", "access-control-"))}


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
                                    str(view.get("content_type", "")), kept=True)
    return view


_ABSOLUTE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://")


def split_target(target: str) -> tuple[str, str]:
    """Split a request target into path and query the way an origin server does.

    ``urlsplit`` would read ``//admin/x`` as host "admin" and path "/x"; a web server reads it as a path.
    """
    target = target.split("#", 1)[0]
    # Any scheme: a server that takes ``ws://host/admin`` takes ``/admin`` for the path.
    if _ABSOLUTE.match(target):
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
    query_string: str | None = None,
    dry_run: bool = False,
    ts: float | None = None,
) -> Event:
    """Build an event for an incoming HTTP request, before it reaches the application.

    Never raises. The adapters forward a request when the guard fails, so that an outage of the guard
    is not an outage of the service; a request that made the reader fail would be forwarded as well.
    A request that cannot be read comes back as an event that says so, and the engine refuses it.
    """
    try:
        return _http_event(method, target, headers, body, client_ip, query_string=query_string, dry_run=dry_run, ts=ts)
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
    query_string: str | None = None,
    dry_run: bool = False,
    ts: float | None = None,
) -> Event:
    lowered = {str(k).lower(): truncate(str(v), 2048) for k, v in headers.items()}
    # Gateways already split and decoded the path. A literal '?' or '#' there is path data.
    raw_path, raw_query = split_target(target) if query_string is None else (target, query_string)
    path, path_clean, path_has_null = path_details(raw_path)
    # For absolute targets, fragments and queries keep checking the entire original target.
    target_has_null = (path_has_null or has_null(raw_query)) if query_string is not None else (
        path_has_null if target == raw_path else has_null(target))
    # Rules see the query whole. What is kept of it is another matter, as with a body.
    query_sent, query_kept = _query(raw_query)
    query = norm_text(query_sent, plus=True)
    # A media type is not case-sensitive. Read as written, ``Application/JSON`` named no kind of body
    # the guard looks into, and the application read the JSON all the same.
    content_type = lowered.get("content-type", "").lower()
    raw = body if isinstance(body, bytes) else body.encode("utf-8", "replace")
    body_text = raw[:INSPECTED_BYTES].decode("utf-8", "replace") if isinstance(body, bytes) else body
    fields: list[tuple[str, str]] = []
    said = ""
    boundary = boundary_of(lowered.get("content-type", "")) if raw else b""
    if boundary:
        fields, said = multipart_form(raw[:INSPECTED_BYTES], boundary)
    # Whether a zero byte in the body means anything. It does in what a form says, and in a body
    # the client calls text or a form and sends as it is: an application reads such a body as that,
    # whatever else is in it, so what the body looks like must not decide (a few stray bytes in
    # front of a field would then switch the rule off). Under any other name, and under none, a
    # zero byte itself means nothing: an upload is made of them, and so are the messages of binary
    # protocols, also those that frame JSON, a compressed body, and text in two or four bytes a
    # character. There only a zero byte that was written out counts (``%00``).
    media = content_type.split(";", 1)[0].strip(" \t")
    called_text = (any(t in content_type for t in TEXT_TYPES)
                   and not media.startswith(("application/grpc", "application/connect+"))
                   and lowered.get("content-encoding", "").strip(" \t").lower() in ("", "identity")
                   and not any(wide in content_type for wide in ("utf-16", "utf-32", "ucs-"))
                   and raw[:2] not in (b"\xff\xfe", b"\xfe\xff") and raw[:4] != b"\x00\x00\xfe\xff")
    # Every body is read as text, whatever it is called and whatever it looks like. An application
    # that takes a body for JSON under any name, or that forgives a broken byte, would otherwise be
    # reached past every rule about bodies by a wrong content type or one stray byte.
    inspected = said or body_text
    body_norm = norm_text(inspected, plus="urlencoded" in content_type) if inspected else ""
    safe_headers = {k: (_digest(v) if k in SECRET_HEADERS else v) for k, v in lowered.items()}
    args, args_kept, respelled, lines = _request_args(raw_query, body_text, content_type, fields, any_json=bool(inspected))
    view: dict[str, Any] = {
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
        "args": args,
        "route": route_of(path_clean),
        "length": len(body) if body else 0,
        # A zero byte in what a request says is a way to cut a text short where one reader stops and
        # the next does not. In a file, or in a body that is not called text, it is what such data
        # is made of: every image has one in its first few bytes.
        "has_null": target_has_null or _says_null(
            inspected[:4096] if said or called_text else inspected[:4096].replace("\x00", "")),
        "ip": client_ip,
        # Raw secrets are matched against honeytokens, then dropped before storage.
        "_secrets": " ".join(lowered.get(h, "") for h in SECRET_HEADERS) + " " + raw_query,
    }
    if len(raw_query) > MAX_FIELD or len(query_sent) > MAX_FIELD:
        view["query_over_limit"] = True
    if lines:
        view["lines"] = lines[:20]
    if query_kept != query_sent or args_kept != args:
        # What ``stored_view`` puts in the place of these fields: the same without the values of
        # parameters whose names look like credentials.
        kept = norm_text(query_kept, plus=True)
        view["_kept"] = {"query": kept, "target": path + ("?" + kept if kept else ""), "args": args_kept}
    principals = [f"ip:{client_ip}", f"fp:{fingerprint(lowered)}"]
    return Event("server", "http.request", principals, view, ts=ts or time.time(), dry_run=dry_run,
                 sent=(raw_query, body_text, lowered.get("content-type", ""), lowered.get("content-encoding", "")), respelled=respelled[:20])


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
        guard_home=agent_config.get("_guard_home", ""),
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
_NAMES_TRIED = 64


def _not_a_credential(name: str) -> bool:
    """A token that guards a form against forgery is named like a credential and is none: it is of
    use only with the session it belongs to, and it stands first in the forms of whole frameworks."""
    return "csrf" in name or "xsrf" in name or "authenticity" in name or name == "_token"


def _element(text: str, start: int) -> int:
    """What the name that begins at ``start`` is in markup: 1 the name of an element that opens
    there, -1 of one that ends there, 0 neither. A prefix belongs to the name: ``<soap:password``."""
    if start > 0 and text[start - 1] == ":":
        low = max(0, start - 1 - _NAME_LENGTH)
        start -= 1
        while start > low and text[start - 1] in _NAME_START:
            start -= 1
    if start > 0 and text[start - 1] == "<":
        return 1
    if start > 1 and text[start - 2:start] == "</":
        return -1
    return 0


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
    value in the notation at hand: ``password=``, ``"password": ``, ``password: ``. In markup the
    cut is at the name itself (``<password``): where the element's value begins is for a reader of
    markup to say, and this is not one.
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
        element = _element(text, start)
        if element > 0:
            # The name of an element. Its value begins somewhere after the name: after attributes,
            # after the ``>``. Looking for that place means trusting that this is markup, and
            # ``"age<token", "token": "hunter2", "sort": "a>b"`` is not. Cut where the name ends.
            tried += 1
            if tried > _NAMES_TRIED or not _not_a_credential(text[start:end]):
                return text[:end] + "<redacted>"
            at = end
            continue
        if element < 0:
            at = end        # the end of an element: what it held came before
            continue
        # A name may be several words ("password confirmation", "secret answer"), may end in a
        # quotation mark, and blanks may stand before what gives it its value. This also cuts
        # "my secret recipe: salt", which names no credential: keeping a word too few is the
        # smaller fault.
        while end < limit and (text[end] in _NAME_START or text[end] in " ()"):
            end += 1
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
    kept.update(view.get("_kept") or {})
    for key in ("body", "input", "command"):
        if isinstance(kept.get(key), str):
            kept[key] = truncate(kept[key], 4096)
    if isinstance(kept.get("body"), str) and "method" in kept:     # a request's body, not a tool's
        kept["body"] = redact_body(kept["body"])
    return kept
