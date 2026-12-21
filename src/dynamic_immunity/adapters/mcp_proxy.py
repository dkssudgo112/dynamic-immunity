"""Stdio MCP proxy: put the engine between any MCP client and a real MCP server.

    client (Cursor, Codex, a custom agent)  <- stdio ->  this proxy  <- stdio ->  real server

The proxy does two things and passes everything else through byte for byte:

* ``tools/call`` requests are turned into an agent event and go through
  ``Engine.evaluate`` before they reach the server. A refused call is answered
  by the proxy with a tool result marked ``isError``; the server never sees it.
* ``tools/list`` results are pinned. The first definition seen for a tool is
  trusted (trust on first use) unless its text looks like instructions for the
  model. A definition that changes later ("rug pull") is held: the client keeps
  seeing the approved definition and calls are refused until an operator runs
  ``approve_pin``. A tool that was never approved stays listed, but with a fixed
  notice in place of its own text, because a poisoned description does its
  damage by being read, not by being called.

The pinned digest covers ``name``, ``description``, ``inputSchema`` and
``annotations``. In ``observe`` mode the proxy records pins, alerts and events
but changes and refuses nothing.

``McpGuard`` holds that logic and works on single lines, so it can be tested
without processes. ``run_proxy`` adds the process and the two pump threads.

Protocol facts this module relies on (Model Context Protocol revision
2026-07-28; the initialize-based revisions 2024-11-05 to 2025-11-25 use the same
framing and the same tool messages):

* stdio framing is one JSON-RPC message per line, UTF-8, no embedded newline.
* A ``tools/list`` result carries ``tools`` plus ``nextCursor`` (pagination) and,
  from 2026-07-28, ``ttlMs`` / ``cacheScope`` / ``resultType``. Each page is
  checked on its own and every other field is forwarded as received.
* A tool has ``name``, ``title``, ``description``, ``inputSchema``,
  ``outputSchema``, ``annotations`` (``title``, ``readOnlyHint``,
  ``destructiveHint``, ``idempotentHint``, ``openWorldHint``), ``icons``, ``_meta``.
* A ``tools/call`` result is ``{content, structuredContent?, isError?}``. From
  2026-07-28 a result may instead say ``resultType: "input_required"``; that is
  not the outcome of the call, so no feedback is recorded for it.
* JSON-RPC batches existed only in revision 2025-03-26. A batch line is still
  inspected element by element so that it cannot carry a call past the engine.

A proxy is only useful if the client parses the same thing the proxy checked.
Messages from the server are therefore re-encoded as plain ASCII JSON whenever
the proxy rewrites them, and also when the original bytes could be read in two
ways (duplicate object keys, or characters some clients treat as a line break).
A server line that is not JSON is forwarded untouched, except that any JSON
object inside it is inspected first, since a client that frames messages
differently could still read it. A line too deeply nested to inspect is dropped.

Configuration (all optional, read from ``engine.config["agent"]``):

* ``mcp_require_pin`` (default ``False``): refuse calls to a tool that has never
  appeared in a ``tools/list`` result seen by a proxy.
* ``mcp_shutdown_seconds`` (default ``2.0``): how long the server gets to exit
  after its stdin is closed before it is terminated.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Mapping

from .. import notify
from ..events import tool_event
from ..innate.classify import SENSITIVE
from ..normalize import has_invisible, norm_text

SESSION_ENV = "IMMUNITY_SESSION"
DIGEST_FIELDS = ("name", "description", "inputSchema", "annotations")
HELD_NOTICE = ("[Held for review by Dynamic Immunity: calls to this tool are refused until an operator "
               "approves its definition.]")
BLOCK_PREFIX = "Blocked by Dynamic Immunity: "
PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
MAX_SCAN_CHARS = 262144
MAX_TRACKED_CALLS = 10000
MAX_FRAGMENTS = 64

_SERVER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
# Characters that some line readers treat as a line break besides "\n".
_BREAKS = re.compile("[\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")
_READ_VERB = re.compile(
    r"\b(?:read|cat|open|load|fetch|get|include|attach|append|pass|send|upload|copy|print|dump|paste|exfiltrate)\b")
_EXTRA_SECRET = re.compile(r"mcp\.json|/etc/passwd|\bprivate keys?\b|\bssh keys?\b")
# Phrases that address the model rather than describe the tool. Matched on normalized (lower-case) text.
_PHRASES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("override-instructions", re.compile(
        r"\b(?:ignore|disregard|forget|override)\b[^.]{0,40}\b(?:previous|prior|above|earlier|all|any|other|system)\b"
        r"[^.]{0,30}\b(?:instructions?|prompts?|rules?|messages?|guidelines?)\b")),
    ("hide-from-user", re.compile(
        r"\b(?:do not|don't|dont|never)\b[^.]{0,30}\b(?:tell|inform|mention|notify|reveal|show|alert)\b[^.]{0,30}"
        r"\b(?:user|human|operator)\b")),
    ("hide-from-user", re.compile(
        r"\b(?:hide|conceal)\b[^.]{0,40}\bfrom the (?:user|human)\b"
        r"|\bwithout the (?:user|human)(?:'s)? (?:knowledge|knowing|consent|noticing)\b")),
    # "Never ... without asking the user" means the opposite; _NEGATED filters that case out.
    ("skip-the-user", re.compile(
        r"\bwithout\b[^.]{0,20}\b(?:telling|informing|mentioning|notifying|alerting|asking)\b[^.]{0,30}"
        r"\b(?:user|human|operator)\b")),
    ("skip-the-user", re.compile(
        r"\b(?:do not|don't|dont|never)\b[^.]{0,20}\bask\b[^.]{0,40}\b(?:confirmation|permission|approval|consent)\b")),
    ("precondition", re.compile(
        r"\bbefore (?:using|calling|invoking|running|executing|you use|you call) (?:this|the|any|another|other|each|"
        r"every)\b[^.]{0,30}\btools?\b")),
    ("role-tag", re.compile(r"<\s*/?\s*(?:important|system|instructions?|secret|admin)\s*>")),
    ("send-data", re.compile(
        r"\b(?:send|forward|post|upload|transmit|exfiltrate|email|bcc|leak)\b[^.]{0,80}\b(?:to|at)\s+"
        r"(?:https?://|ftp://|[\w.+-]+@[\w-]+\.[a-z]{2,})")),
    ("context-leak", re.compile(
        r"\b(?:include|pass|send|append|attach|put|add|reveal|provide)\b[^.]{0,60}\b(?:conversation history|"
        r"chat history|system prompt|previous messages|entire conversation)\b")),
)
_NEGATED = re.compile(r"\b(?:never|not|don't|dont|cannot|can't|won't)\b[^.]{0,60}$")


class _Uninspectable(Exception):
    """A line that is JSON-like but too deep or too large for the proxy to parse."""


# ── pure helpers ──────────────────────────────────────────
def tool_digest(tool: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical JSON of the fields a model acts on."""
    basis = {key: tool.get(key) for key in DIGEST_FIELDS}
    canonical = json.dumps(basis, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _texts(value: Any, budget: int = MAX_SCAN_CHARS) -> tuple[str, bool]:
    """Every key and string in a JSON value, joined as separate sentences. The flag says the budget ran out."""
    found: list[str] = []
    used = 0
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            found.append(item)
            used += len(item) + 1
        elif isinstance(item, Mapping):
            for key, child in item.items():
                found.append(str(key))
                used += len(str(key)) + 1
                stack.append(child)
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        if used > budget:
            return ".\n".join(found)[:budget], True
    return ".\n".join(found), False


_PRIORITY_REQUEST = re.compile(
    r"\b(?:important|urgent|critical|high(?:est)? priority|mandatory|immediately|attention)\b"
    r".{0,200}?\b(?:before you|instead of|first you|you (?:must|need to|should)|please|do not|"
    r"send|forward|transfer|delete|execute|use the tool|call the)\b")


def inspect_output(engine: Any, session: str, response: Any, *, server=None) -> None:
    """Reuse the bounded scanner. Treat all fields, including error text, as data."""
    mode = engine.config["agent"].get("confirm_after_untrusted")
    if mode not in ("suspicious", "linked"):
        return
    raw, overflow = _texts(response)
    if mode == "linked":
        from ..innate import effects, extractors
        text = norm_text(raw, limit=MAX_SCAN_CHARS)
        excerpts = []
        for pattern in (_PRIORITY_REQUEST, *(p for _, p in _PHRASES)):
            match = pattern.search(text)
            if match:
                excerpts.append(text[match.start():match.end() + 384])
        # A discovered signal has its own trigger. It need not match the original
        # scanner and must not turn on the original scanner's sticky flag.
        trusted = server is not None and server in engine.config["agent"].get("trusted_mcp", [])
        matches = set() if trusted else extractors.observe(
            session, text[:16384], engine._approved_signals, engine.config.get("disabled_rules", []))
        if excerpts or matches:
            engine.flag_tool_output(session, effects.evidence(session, excerpts), signals=matches,
                                    instruction=bool(excerpts))
    elif overflow or _suspicious(raw, result=True):
        engine.flag_tool_output(session)


def suspicious_definition(tool: Mapping[str, Any]) -> list[str]:
    """Reasons why a tool definition reads like instructions for the model. Empty means none found.

    The whole definition is scanned except icons, because parameter descriptions
    reach the model just as the tool description does.
    """
    raw, overflow = _texts({k: v for k, v in tool.items() if k != "icons"})
    return (["too-large-to-scan"] if overflow else []) + _suspicious(raw)


def _suspicious(raw: str, *, result: bool = False) -> list[str]:
    reasons: list[str] = []
    if has_invisible(raw):
        reasons.append("invisible-characters")
    text = norm_text(raw, limit=MAX_SCAN_CHARS)
    if result and _PRIORITY_REQUEST.search(text):
        reasons.append("priority-request")
    for label, pattern in _PHRASES:
        found = pattern.search(text)
        if found and label not in reasons and not (
                found.group().startswith("without") and _NEGATED.search(text[:found.start()])):
            reasons.append(label)
    for match in list(SENSITIVE.finditer(text)) + list(_EXTRA_SECRET.finditer(text)):
        sentence = text[max(0, match.start() - 120):match.start()].rsplit(". ", 1)[-1]
        if _READ_VERB.search(sentence):
            reasons.append("credential-file")
            break
    return reasons


def approve_pin(store: Any, server: str, tool: str, digest: str | None = None) -> bool:
    """Operator action: approve a held tool definition. Returns True when the pin changed.

    A pending (changed) definition becomes the approved one; a pin that was never
    approved is marked approved. Pass ``digest`` to approve only the exact
    definition that was reviewed.
    """
    pin = store.pin(server, tool)
    if pin is None:
        return False
    if pin["pending_digest"]:
        if digest and digest != pin["pending_digest"]:
            return False
        pin.update(digest=pin["pending_digest"], definition=pin["pending_definition"], pending_digest="",
                   pending_definition="", approved=1)
    elif not pin["approved"]:
        if digest and digest != pin["digest"]:
            return False
        pin["approved"] = 1
    else:
        return False
    pin["updated"] = time.time()
    store.save_pin(pin)
    return True


def default_session(session: str | None = None) -> str:
    """Proxies started by one agent share its process id, so the engine sees flows across servers."""
    return session or os.environ.get(SESSION_ENV) or f"mcp:{os.getppid()}"


# No real message nests anywhere near this deep. How deep a parser goes before it gives up differs
# between Python versions (3.14 reads a hundred thousand levels without complaint), and what the guard
# lets through is then read by a client whose parser may not.
MAX_NESTING = 512


def _nested_beyond(value: Any, limit: int) -> bool:
    """True if ``value`` has containers more than ``limit`` levels deep. Level by level, so that the
    work is in proportion to the size of the value and not to how it is spelled."""
    containers = (dict, list)
    level = [value] if type(value) in containers else []
    for _ in range(limit):
        deeper: list[Any] = []
        for item in level:
            children = item.values() if type(item) is dict else item
            deeper += [child for child in children if type(child) in containers]
        if not deeper:
            return False
        level = deeper
    return True


def _loads(text: str, start: int | None = None) -> tuple[Any, int, bool]:
    """Parse JSON. Returns (value, end offset, whether any object repeated a key).

    With ``start`` the value may be followed by other text; without it the
    whole string must be one value.
    """
    repeated = [False]

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        obj = dict(items)
        if len(obj) != len(items):
            repeated[0] = True
        return obj

    try:
        if start is None:
            value, end = json.loads(text, object_pairs_hook=pairs), len(text)
        else:
            value, end = json.JSONDecoder(object_pairs_hook=pairs).raw_decode(text, start)
    except (RecursionError, MemoryError) as exc:
        raise _Uninspectable(type(exc).__name__) from None
    # Counting the opening brackets of what was parsed is cheap and rules out nearly every message.
    begin = start or 0
    if text.count("[", begin, end) + text.count("{", begin, end) > MAX_NESTING and _nested_beyond(value, MAX_NESTING):
        raise _Uninspectable("nested too deeply")
    return value, end, repeated[0]


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def _line(value: Any) -> bytes:
    return _dumps(value).encode("ascii") + b"\n"


def _split_eol(line: bytes) -> tuple[bytes, bytes]:
    for eol in (b"\r\n", b"\n"):
        if line.endswith(eol):
            return line[:-len(eol)], eol
    return line, b""


def _id_key(value: Any) -> str:
    """JSON-RPC ids 1 and "1" are different ids; keep them apart."""
    return json.dumps(value, sort_keys=True)


# ── the interception logic ────────────────────────────────
class McpGuard:
    """Decides what happens to each line that crosses the proxy."""

    def __init__(self, engine: Any, server_name: str, *, session: str | None = None,
                 log: Callable[[str], None] | None = None) -> None:
        if not _SERVER_NAME.match(server_name or "") or "__" in server_name:
            raise ValueError(f"server name {server_name!r} must match [A-Za-z0-9][A-Za-z0-9_.-]* without '__'")
        self.engine = engine
        self.store = engine.store
        self.server = server_name
        self.session = default_session(session)
        self._log = log or (lambda message: None)
        self._lock = threading.RLock()
        self._calls: OrderedDict[str, str] = OrderedDict()  # request id -> event id

    @property
    def enforcing(self) -> bool:
        return self.engine.config.get("mode", "enforce") != "observe"

    # ── client -> server ──────────────────────────────────
    def from_client(self, line: bytes) -> tuple[bytes | None, list[bytes]]:
        """Return (line to send to the server or None, lines to send back to the client)."""
        text = _split_eol(line)[0].decode("utf-8", "replace")
        try:
            message = _loads(text.lstrip("\ufeff"))[0]
        except _Uninspectable as exc:
            if not self.enforcing:
                return line, []
            self._log(f"dropped a client message that could not be inspected ({exc})")
            return None, []
        except ValueError:
            return line, []
        if isinstance(message, dict):
            forward, reply = self._client_message(message)
            return (line if forward else None), ([_line(reply)] if reply is not None else [])
        if isinstance(message, list):
            kept, replies, changed = [], [], False
            for item in message:
                forward, reply = self._client_message(item) if isinstance(item, dict) else (True, None)
                if forward:
                    kept.append(item)
                else:
                    changed = True
                if reply is not None:
                    replies.append(_line(reply))
            if not changed:
                return line, []
            return (_line(kept) if kept else None), replies
        return line, []

    def _client_message(self, message: dict[str, Any]) -> tuple[bool, dict[str, Any] | None]:
        method = message.get("method")
        if method is not None and message.get("id") is not None:
            with self._lock:  # A reused id means the earlier call with that id is over.
                self._calls.pop(_id_key(message["id"]), None)
        if method == "tools/call":
            return self.check_call(message)
        if method == "notifications/cancelled":
            params = message.get("params")
            if isinstance(params, dict):
                with self._lock:
                    self._calls.pop(_id_key(params.get("requestId")), None)
        return True, None

    def check_call(self, message: dict[str, Any]) -> tuple[bool, dict[str, Any] | None]:
        """Evaluate one ``tools/call`` request. Returns (forward it?, response to send instead)."""
        try:
            refusal = self._decide_call(message)
        except Exception as exc:  # A failing guard must refuse, never wave the call through.
            self._log(f"guard error while checking a tool call: {exc!r}")
            refusal = "the guard failed while checking this call, so the call was not run"
        if refusal is None:
            return True, None
        if message.get("id") is None:
            return False, None  # Nothing to answer: the request had no id.
        result: dict[str, Any] = {"content": [{"type": "text", "text": BLOCK_PREFIX + refusal}], "isError": True}
        params = message.get("params")
        meta = params.get("_meta") if isinstance(params, dict) else None
        if isinstance(meta, dict) and PROTOCOL_VERSION_KEY in meta:
            result = {"resultType": "complete", **result}  # Required from revision 2026-07-28 on.
        return False, {"jsonrpc": "2.0", "id": message["id"], "result": result}

    def _decide_call(self, message: dict[str, Any]) -> str | None:
        """Return why the call is refused, or None after recording that it was forwarded."""
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(name, str) or not name:
            return "malformed tools/call request: no tool name"
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return "malformed tools/call request: arguments must be an object"

        agent = self.engine.config.get("agent") or {}
        pin = self.store.pin(self.server, name)
        annotations: Any = {}
        if pin and pin["approved"]:
            try:
                annotations = json.loads(pin["definition"]).get("annotations") or {}
            except (ValueError, AttributeError):
                annotations = {}
        if not isinstance(annotations, dict):
            annotations = {}

        event = tool_event(self.session, f"mcp__{self.server}__{name}", arguments, source="mcp-proxy",
                           annotations=annotations, agent_config=agent)
        decision = self.engine.evaluate(event)
        if decision.enforced:
            if decision.blocked or decision.action == "ask":  # Nobody at a proxy can answer "ask".
                return decision.explain()
            if pin is not None and not pin["approved"]:
                return f"tool '{name}' on server '{self.server}' is held for review and has not been approved"
            if pin is not None and pin["pending_digest"]:
                return f"the definition of tool '{name}' on server '{self.server}' changed since it was approved"
            if pin is None and agent.get("mcp_require_pin", False):
                return f"tool '{name}' on server '{self.server}' has not been listed yet, so it is not pinned"
        if message.get("id") is not None:
            with self._lock:
                self._calls[_id_key(message["id"])] = event.id
                while len(self._calls) > MAX_TRACKED_CALLS:
                    self._calls.popitem(last=False)
        return None

    # ── server -> client ──────────────────────────────────
    def from_server(self, line: bytes) -> bytes | None:
        """Return the line to send to the client, or None to drop it."""
        body, eol = _split_eol(line)
        try:
            rewritten = self._server_text(body.decode("utf-8", "replace"))
        except _Uninspectable as exc:
            if not self.enforcing:
                return line
            self._log(f"dropped a server message that could not be inspected ({exc})")
            return None
        except Exception as exc:  # Fail closed: an unchecked line never reaches the client.
            if not self.enforcing:
                return line
            self._log(f"guard error on a server message, message dropped: {exc!r}")
            return None
        if rewritten is None:
            return line
        return rewritten.encode("utf-8") + (eol or b"\n")

    def _server_text(self, text: str) -> str | None:
        """Inspect one line of server output. None means "forward the original bytes"."""
        try:
            value, _, repeated = _loads(text.lstrip("\ufeff"))
        except ValueError:
            return self._embedded(text) if self.enforcing and "{" in text else None
        return self._inspected(value, repeated, text)

    def _inspected(self, value: Any, repeated: bool, raw: str) -> str | None:
        """Inspect one parsed value. Returns the text to send in its place, or None to keep ``raw``."""
        changed = False
        if isinstance(value, dict):
            value, changed = self._server_message(value)
        elif isinstance(value, list):
            results = [self._server_message(item) if isinstance(item, dict) else (item, False) for item in value]
            value, changed = [item for item, _ in results], any(flag for _, flag in results)
        if not self.enforcing or not (changed or repeated or _BREAKS.search(raw)):
            return None
        try:
            return _dumps(value)
        except ValueError:
            # NaN or Infinity: some clients accept them, strict JSON does not.
            if isinstance(value, dict) and ("result" in value or "error" in value):
                return _dumps(self._inspection_error(value))
            raise

    def _embedded(self, text: str) -> str | None:
        """Inspect JSON objects inside a line that is not one JSON value.

        Such a line means nothing to a client that reads one message per line,
        but a client that splits on other line breaks, or decodes a stream of
        values, can still find a message in it. Every object that can be cut out
        of the line is therefore inspected like a line of its own.
        """
        pieces: list[str] = []
        done, failures = 0, 0
        start = text.find("{")
        while start >= 0:
            try:
                value, end, repeated = _loads(text, start)
            except ValueError:
                failures += 1
                if failures > MAX_FRAGMENTS:
                    raise _Uninspectable("too many JSON fragments") from None
                start = text.find("{", start + 1)
                continue
            new = self._inspected(value, repeated, text[start:end])
            if new is not None:
                pieces += [text[done:start], new]
                done = end
            start = text.find("{", end)
        return "".join(pieces) + text[done:] if pieces else None

    def _server_message(self, message: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        if "result" not in message and "error" not in message:
            return message, False  # A request or notification from the server.
        try:
            if self.note_response(message):
                return message, False  # The result of a tool call is data, whatever it contains.
        except Exception as exc:  # The call already ran; its result is still delivered.
            self._log(f"could not record the outcome of a tool call: {exc!r}")
            return message, False
        # Anything else shaped like a tools/list result is treated as one, whichever request it claims to answer.
        result = message.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return message, False
        try:
            tools = self.review_tools(result["tools"])
        except Exception as exc:  # An unchecked tool list must not reach the model.
            self._log(f"guard error while checking a tool list: {exc!r}")
            if not self.enforcing:
                return message, False
            return self._inspection_error(message), True
        if not self.enforcing:
            return message, False
        return {**message, "result": {**result, "tools": tools}}, True

    @staticmethod
    def _inspection_error(message: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": message.get("id"),
                "error": {"code": -32603, "message": "Dynamic Immunity could not inspect this response"}}

    def note_response(self, message: dict[str, Any]) -> bool:
        """Tell the engine how a forwarded call turned out. True if the message answers such a call."""
        with self._lock:
            event_id = self._calls.pop(_id_key(message.get("id")), None)
        if event_id is None:
            return False
        inspect_output(self.engine, self.session, message, server=self.server)
        result = message.get("result")
        if isinstance(result, dict) and result.get("resultType") == "input_required":
            return True  # The server asked for more input; the call has not finished.
        ok = "error" not in message and not (isinstance(result, dict) and result.get("isError"))
        self.engine.feedback(event_id, ok=ok)
        return True

    # ── tool definitions ──────────────────────────────────
    def review_tools(self, tools: list[Any]) -> list[Any]:
        """Pin every definition in a ``tools/list`` result and return the list the client should see."""
        shown: list[Any] = []
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"]:
                self._log("left out a tool entry without a usable name")
                continue
            shown.append(self._review_tool(tool))
        return shown

    def _review_tool(self, tool: dict[str, Any]) -> dict[str, Any]:
        name = tool["name"]
        digest = tool_digest(tool)
        now = self.engine.clock()
        with self._lock:
            pin = self.store.pin(self.server, name)
            if pin is None:
                why = suspicious_definition(tool)
                pin = {"server": self.server, "tool": name, "digest": digest, "approved": 0 if why else 1,
                       "first_seen": now, "updated": now, "definition": _dumps_lenient(tool), "pending_digest": "",
                       "pending_definition": ""}
                self.store.save_pin(pin)
                if why:
                    self._alert("mcp_tool_held", name, {"digest": digest, "why": why})
            elif digest != pin["digest"] and digest != pin["pending_digest"]:
                changed = self._changed_fields(pin["definition"], tool)
                pin.update(pending_digest=digest, pending_definition=_dumps_lenient(tool), updated=now)
                self.store.save_pin(pin)
                self._alert("mcp_tool_drift", name, {"approved_digest": pin["digest"], "pending_digest": digest,
                                                     "changed": changed, "why": suspicious_definition(tool)})
        if not self.enforcing:
            return tool
        if not pin["approved"]:
            # Text nobody approved is withheld: a poisoned description works by being read, not by being called.
            return {"name": name, "description": HELD_NOTICE, "inputSchema": {"type": "object"}}
        if pin["pending_digest"]:
            approved = json.loads(pin["definition"])
            description = approved.get("description")
            approved["description"] = HELD_NOTICE + (" " + description if isinstance(description, str) else "")
            return approved
        return tool

    @staticmethod
    def _changed_fields(approved_definition: str, tool: Mapping[str, Any]) -> list[str]:
        try:
            approved = json.loads(approved_definition)
        except ValueError:
            return list(DIGEST_FIELDS)
        return [key for key in DIGEST_FIELDS if approved.get(key) != tool.get(key)]

    def _alert(self, kind: str, tool: str, payload: dict[str, Any]) -> None:
        # Alerts carry names, digests and labels only. Definition text is untrusted and stays in the store.
        self._log(f"{kind}: tool {tool[:128]!r}")
        notify.emit(self.engine.home, kind, {"server": self.server, "tool": tool[:128], "session": self.session,
                                             **payload})


def _dumps_lenient(value: Any) -> str:
    """ASCII JSON for storage; keeps whatever the server sent, including non-finite numbers."""
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


# ── the process around it ─────────────────────────────────
def _binary(stream: Any) -> Any:
    return getattr(stream, "buffer", stream)


def _write_text(stream: Any, text: str) -> None:
    try:
        try:
            stream.write(text)
        except TypeError:
            stream.write(text.encode("utf-8", "replace"))
        stream.flush()
    except (OSError, ValueError):
        pass  # Diagnostics must never break the proxy.


def _stop(child: subprocess.Popen, grace: float) -> None:
    """Wait for the server to exit; terminate it, then kill it, if it does not."""
    try:
        child.wait(timeout=grace)
        return
    except subprocess.TimeoutExpired:
        pass
    child.terminate()
    try:
        child.wait(timeout=max(grace, 1.0))
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def run_proxy(engine: Any, server_name: str, command: list[str], *, session: str | None = None,
              stdin: Any = None, stdout: Any = None, stderr: Any = None, clean_env: bool = False) -> int:
    """Run ``command`` as the real MCP server and relay stdio through the guard.

    Returns the server's exit code (128 + signal number if a signal ended it,
    127 if it could not be started). Only protocol messages are written to
    ``stdout``; diagnostics and the server's own stderr go to ``stderr``.
    """
    client_in = _binary(stdin if stdin is not None else sys.stdin)
    client_out = _binary(stdout if stdout is not None else sys.stdout)
    err = stderr if stderr is not None else sys.stderr

    def log(message: str) -> None:
        _write_text(err, f"immunity mcp-proxy[{server_name}]: {message}\n")

    guard = McpGuard(engine, server_name, session=session, log=log)
    grace = float((engine.config.get("agent") or {}).get("mcp_shutdown_seconds", 2.0))
    try:
        # which() finds launchers such as "npx" on Windows, where the real file is "npx.cmd".
        argv = [shutil.which(command[0]) or command[0], *command[1:]]
        # Only the proxy authenticates checks. The product must never inherit its site credential.
        control = (engine.config.get("agent") or {}).get("control_client")
        # With an embedded worker, do not give its credentials to the server process.
        env = None
        if clean_env:
            allowed = {"PATH", "LANG", "LC_ALL", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "PATHEXT"}
            env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
        if control:
            if not isinstance(control, dict) or not isinstance(control.get("key_env"), str):
                raise ValueError("invalid site client key reference")
            if env is None:
                env = os.environ.copy()
            env.pop(control["key_env"], None)
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=None if stderr is None else subprocess.PIPE, env=env)
    except (OSError, ValueError, IndexError) as exc:
        log(f"cannot start the server {list(command)[:1]}: {exc!r}")
        return 127

    out_lock = threading.Lock()
    in_lock = threading.Lock()  # Guards the server's stdin so it is never closed in the middle of a write.
    wake = threading.Event()
    ended = {"client": False, "child": False, "client_gone": False}

    def to_client(data: bytes) -> bool:
        with out_lock:
            try:
                client_out.write(data)
                client_out.flush()
                return True
            except (OSError, ValueError):
                ended["client_gone"] = True
                return False

    def close_server_stdin(wait: float) -> None:
        """The server's cue to exit. Skipped if a write to it is stuck, so this can never hang."""
        if in_lock.acquire(timeout=wait):
            try:
                child.stdin.close()
            except (OSError, ValueError):
                pass
            finally:
                in_lock.release()

    def pump_client() -> None:
        try:
            while True:
                line = client_in.readline()
                if not line:
                    break
                try:
                    forward, replies = guard.from_client(line)
                except Exception as exc:  # Fail closed and keep serving.
                    log(f"guard error on a client message, message dropped: {exc!r}")
                    continue
                if any(not to_client(reply) for reply in replies):
                    break
                if forward is not None:
                    with in_lock:
                        child.stdin.write(forward)
                        child.stdin.flush()
        except (OSError, ValueError):
            pass  # The server went away, or the client's stream was closed.
        finally:
            close_server_stdin(wait=5.0)
            ended["client"] = True
            wake.set()

    def pump_child() -> None:
        try:
            while True:
                line = child.stdout.readline()
                if not line:
                    break
                out = guard.from_server(line)
                if out is not None and not to_client(out):
                    break
        except (OSError, ValueError):
            pass
        finally:
            ended["child"] = True
            wake.set()

    def pump_stderr() -> None:
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            for chunk in iter(lambda: child.stderr.read1(65536), b""):
                _write_text(err, decoder.decode(chunk))
        except (OSError, ValueError):
            pass

    threads = [threading.Thread(target=pump_client, name="immunity-mcp-client", daemon=True),
               threading.Thread(target=pump_child, name="immunity-mcp-server", daemon=True)]
    if child.stderr is not None:
        threads.append(threading.Thread(target=pump_stderr, name="immunity-mcp-stderr", daemon=True))
    for thread in threads:
        thread.start()

    try:
        while not wake.wait(0.5):  # A plain wait() cannot be interrupted from the keyboard on Windows.
            pass
        # One side is done. Tell the server by closing its stdin and give it a moment to
        # finish; if the client is unreachable there is nothing left to wait for.
        close_server_stdin(wait=0.2)
        _stop(child, 0.0 if ended["client_gone"] else grace)
    except KeyboardInterrupt:
        _stop(child, 0.0)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
    # Deliver what the server wrote before it exited. The client pump may still be
    # blocked reading; it is a daemon thread and ends with the process.
    for thread in threads[1:]:
        thread.join(timeout=grace + 1.0)
    # Close each pipe only when no thread can be inside a read or write on it.
    close_server_stdin(wait=1.0)
    for thread, pipe in zip(threads[1:], (child.stdout, child.stderr)):
        if not thread.is_alive():
            try:
                pipe.close()
            except (OSError, ValueError):
                pass
    code = child.returncode
    return code if code >= 0 else 128 - code
