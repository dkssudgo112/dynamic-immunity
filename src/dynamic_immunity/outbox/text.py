"""Text rules of the outbox: neutralizing untrusted text, reading decisions, pinning payloads."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import unicodedata
from typing import Any

SEVERITIES = ("info", "warning", "critical")
UNTRUSTED_LIMIT = 800
UNTRUSTED_MAX_LINES = 20
ID_PATTERN = r"apr_[0-9a-f]{10}"

_TRUNCATED = " [truncated]"
_CUT = " [...]"
_MAX_INPUT = 65536

# Characters that render as nothing but are not in a "C" category.
_INVISIBLE = frozenset({0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0})
_INVISIBLE_RANGES = ((0x180B, 0x180F), (0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
# Direction overrides and marks: they can make text read differently from how it is stored.
_BIDI = frozenset({0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)})


def severity_rank(name: Any) -> int:
    try:
        return SEVERITIES.index(str(name).strip().lower())
    except ValueError:
        return 0


def normalize_severity(name: Any) -> str:
    return SEVERITIES[severity_rank(name)]


def new_approval_id() -> str:
    """An opaque id. It comes from the OS random source and never from the request content."""
    return "apr_" + secrets.token_hex(5)


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def payload_sha256(payload: Any) -> str:
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def _is_invisible(ch: str) -> bool:
    code = ord(ch)
    if code in _INVISIBLE:
        return True
    for low, high in _INVISIBLE_RANGES:
        if low <= code <= high:
            return True
    # Cc control, Cf format (zero width, bidi, tags, soft hyphen), Cs surrogate, Co private use, Cn unassigned.
    return unicodedata.category(ch)[0] == "C"


def strip_invisible(text: str) -> str:
    """Drop control and invisible characters. Keeps newlines; other whitespace becomes a plain space."""
    out: list[str] = []
    for ch in text.replace("\r\n", "\n").replace("\r", "\n"):
        if ch == "\n":
            out.append(ch)
        elif ch == "\t":
            out.append(" ")
        else:
            category = unicodedata.category(ch)
            if category == "Zs":
                out.append(" ")
            elif category in ("Zl", "Zp"):
                out.append("\n")
            elif not _is_invisible(ch):
                out.append(ch)
    return "".join(out)


def neutralize(text: Any, limit: int = UNTRUSTED_LIMIT) -> str:
    """Make attacker-influenced text safe to show inside a quoted block on any channel.

    The result has no control or invisible characters, no backtick (it could
    close the block), no ``@`` (mentions), no ``<`` directly followed by a
    character (Slack and Discord control sequences such as ``<!channel>`` and
    ``<@U123>``), no ``://`` or ``www.`` (auto-linked URLs) and no ``](``
    (Markdown links). It is at most ``limit`` characters long. The function is
    idempotent.
    """
    raw = "" if text is None else str(text)
    overflow = len(raw) > _MAX_INPUT
    out = strip_invisible(raw[:_MAX_INPUT])
    out = re.sub(r"\n{3,}", "\n\n", out).strip("\n")
    out = out.replace("`", "'")
    out = out.replace("@", "(at)")
    out = re.sub(r"<(?=\S)", "< ", out)
    out = re.sub(r"(?i)\bwww\.", lambda match: match.group(0)[:-1] + "[.]", out)
    out = out.replace("://", "[:]//")
    out = out.replace("](", "] (")
    lines = out.split("\n")
    if len(lines) > UNTRUSTED_MAX_LINES:
        out = "\n".join(lines[:UNTRUSTED_MAX_LINES - 1]) + "\n" + " ".join(lines[UNTRUSTED_MAX_LINES - 1:])
    if len(out) > limit or overflow:
        out = out[:max(0, limit - len(_TRUNCATED))].rstrip() + _TRUNCATED
    return out[:limit]


def clean_trusted(text: Any, limit: int, *, single_line: bool = False) -> str:
    """Tidy text written by our own code: no control or direction-override characters, bounded length.

    ``single_line`` is for titles: a title often carries a principal name, and a
    line break in it could fake extra lines in the trusted part of a message.
    """
    raw = "" if text is None else str(text)
    out: list[str] = []
    for ch in raw.replace("\r\n", "\n").replace("\r", "\n")[:_MAX_INPUT]:
        if ch == "\n":
            out.append(ch)
        elif ch == "\t":
            out.append(" ")
        elif ord(ch) in _BIDI or unicodedata.category(ch) in ("Cc", "Cs"):
            continue
        else:
            out.append(ch)
    cleaned = "".join(out).strip()
    if single_line:
        cleaned = " ".join(cleaned.split())
    if len(cleaned) > limit:
        cleaned = cleaned[:max(0, limit - len(_CUT))].rstrip() + _CUT
    return cleaned


def clean_fields(fields: Any) -> dict[str, str]:
    """Field names are reduced to a safe alphabet; values are treated like untrusted text."""
    cleaned: dict[str, str] = {}
    if not isinstance(fields, dict):
        return cleaned
    for key, value in fields.items():
        name = re.sub(r"[^A-Za-z0-9_. -]", "", str(key))[:40].strip()
        if not name or value is None:
            continue
        cleaned[name] = neutralize(value, 200).replace("\n", " ")
        if len(cleaned) >= 12:
            break
    return cleaned


def fit(text: str, room: int, measure=len) -> str:
    """Shorten ``text`` until ``measure(text)`` fits in ``room``; mark the cut."""
    if room <= 0 or not text:
        return ""
    if measure(text) <= room:
        return text
    cut = text
    while cut and measure(cut + _CUT) > room:
        cut = cut[:int(len(cut) * 0.85)]
    return cut.rstrip() + _CUT if cut else ""


_LEADING_MENTION = re.compile(r"^(?:<@[!&]?[a-z0-9]+(?:\|[^>]*)?>|@[a-z0-9_]+)[\s,:]*")
_EMPHASIS = re.compile(r"\*{1,2}([^*]+)\*{1,2}")
_DECISION = re.compile(r"^(approve|deny|승인|거절|거부)(?: (" + ID_PATTERN + r"))?[.!]?$")
_WORDS = {"approve": "approved", "deny": "denied", "승인": "approved", "거절": "denied", "거부": "denied"}


def parse_decision(text: Any) -> tuple[str, str] | None:
    """Read a reply as a decision.

    Returns ``(decision, approval_id)`` where the id is ``""`` for a bare
    "approve" or "deny", or None when the text is anything else. The whole
    message must be the command: "do not approve apr_..." is not a decision,
    and a message naming two ids is not one either.
    """
    if not isinstance(text, str) or len(text) > 200:
        return None
    cleaned = " ".join(strip_invisible(text).replace("`", "").split()).lower()
    emphasis = _EMPHASIS.fullmatch(cleaned)  # "*approve apr_...*": bold or italic around the whole message
    if emphasis:
        cleaned = emphasis.group(1).strip()
    while True:
        mention = _LEADING_MENTION.match(cleaned)
        if not mention:
            break
        cleaned = cleaned[mention.end():]
    match = _DECISION.match(cleaned)
    if not match:
        return None
    return _WORDS[match.group(1)], match.group(2) or ""


QUESTIONS = ("info", "analyze", "research", "ask")
_INTENTS = {
    "정보": "info",
    "상세": "info",
    "근거": "info",
    "분석": "analyze",
    "연구": "research",
    "질문": "ask",
    "analysis": "analyze",
    "analyse": "analyze",
    "details": "info",
}
_QUESTION = re.compile(
    r"^/?(?:추가\s*)?(info|details|analy[sz]e|analysis|research|ask|정보|상세|근거|분석|연구|질문)"
    r"(?:해\s*줘|해\s*주세요|해\s*봐)?(?=\s|$|[?:：])[\s:：]*(?:("
    + ID_PATTERN
    + r")(?=\s|$|[?:：])[\s:：]*)?(.*)$",
    re.I,
)


def parse_response(text):
    """Only a complete decision command is a vote. All other supported intents are read-only."""
    if not isinstance(text, str) or len(text) > 600:
        return None
    vote = parse_decision(text)
    if vote:
        return (*vote, "")
    line = " ".join(strip_invisible(text).split())
    mention = _LEADING_MENTION.match(line.lower())
    if mention:
        line = line[mention.end():]
    match = _QUESTION.fullmatch(line)
    if match:
        verb, identifier, question = match.groups()
        if re.search(r"\bapr_", question, re.I):
            return None
        return _INTENTS.get(verb.lower(), verb.lower()), (identifier or "").lower(), question
    # Free-form questions require an actual reply/thread association in the adapter.
    if line.endswith(("?", "？")) and not re.search(r"\bapr_", line, re.I):
        return "ask", "", line
    return None


def utf16_len(text: str) -> int:
    """Length in UTF-16 code units, the unit Telegram uses for entity offsets."""
    return len(text.encode("utf-16-le")) // 2
