"""Text normalization shared by every surface.

Rules never see raw input. They see text that has been decoded, case-folded and
whitespace-collapsed, so one rule covers the common re-encodings of the same request.
"""

from __future__ import annotations

import html
import math
import posixpath
import re
import unicodedata
from urllib.parse import unquote

MAX_FIELD = 16 * 1024

_WS = re.compile(r"\s+")
_COMMENT_BOUNDARY = re.compile(r'([&;"\r\n])')
_EXECUTABLE = re.compile(r"(?:[Mm])?!([0-9]{5,6}(?![0-9]))?")
_TOKEN = re.compile(r"[a-z0-9_]{3,}")
_HEXISH = re.compile(r"^(?:[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")
# Zero-width and Unicode "tag" characters are used to hide instructions from a human reader.
_INVISIBLE = re.compile("[​-‏⁠-⁤﻿\U000e0000-\U000e007f]")


# Every character that is a combining mark or turns into one when it is normalized (Unicode 16.0.0), as
# ranges of code points in hexadecimal. The same list on every Python, whatever its own Unicode data.
_MARKS = (
    "300-34e,350-36f,483-487,591-5bd,5bf,5c1-5c2,5c4-5c5,5c7,610-61a,64b-65f,670,6d6-6dc,6df-6e4,"
    "6e7-6e8,6ea-6ed,711,730-74a,7eb-7f3,7fd,816-819,81b-823,825-827,829-82d,859-85b,897-89f,8ca-8e1,"
    "8e3-8ff,93c,94d,951-954,9bc,9cd,9fe,a3c,a4d,abc,acd,b3c,b4d,bcd,c3c,c4d,c55-c56,cbc,ccd,d3b-d3c,"
    "d4d,dca,e38-e3a,e48-e4b,eb8-eba,ec8-ecb,f18-f19,f35,f37,f39,f71-f75,f7a-f7d,f80-f84,f86-f87,fc6,"
    "1037,1039-103a,108d,135d-135f,1714-1715,1734,17d2,17dd,18a9,1939-193b,1a17-1a18,1a60,1a75-1a7c,"
    "1a7f,1ab0-1abd,1abf-1ace,1b34,1b44,1b6b-1b73,1baa-1bab,1be6,1bf2-1bf3,1c37,1cd0-1cd2,1cd4-1ce0,"
    "1ce2-1ce8,1ced,1cf4,1cf8-1cf9,1dc0-1dff,20d0-20dc,20e1,20e5-20f0,2cef-2cf1,2d7f,2de0-2dff,"
    "302a-302f,3099-309a,a66f,a674-a67d,a69e-a69f,a6f0-a6f1,a806,a82c,a8c4,a8e0-a8f1,a92b-a92d,a953,"
    "a9b3,a9c0,aab0,aab2-aab4,aab7-aab8,aabe-aabf,aac1,aaf6,abed,fb1e,fe20-fe2f,ff9e-ff9f,101fd,"
    "102e0,10376-1037a,10a0d,10a0f,10a38-10a3a,10a3f,10ae5-10ae6,10d24-10d27,10d69-10d6d,10eab-10eac,"
    "10efd-10eff,10f46-10f50,10f82-10f85,11046,11070,1107f,110b9-110ba,11100-11102,11133-11134,11173,"
    "111c0,111ca,11235-11236,112e9-112ea,1133b-1133c,1134d,11366-1136c,11370-11374,113ce-113d0,11442,"
    "11446,1145e,114c2-114c3,115bf-115c0,1163f,116b6-116b7,1172b,11839-1183a,1193d-1193e,11943,119e0,"
    "11a34,11a47,11a99,11c3f,11d42,11d44-11d45,11d97,11f41-11f42,1612f,16af0-16af4,16b30-16b36,"
    "16ff0-16ff1,1bc9e,1d165-1d169,1d16d-1d172,1d17b-1d182,1d185-1d18b,1d1aa-1d1ad,1d242-1d244,"
    "1e000-1e006,1e008-1e018,1e01b-1e021,1e023-1e024,1e026-1e02a,1e08f,1e130-1e136,1e2ae,1e2ec-1e2ef,"
    "1e4ec-1e4ef,1e5ee-1e5ef,1e8d0-1e8d6,1e944-1e94a"
)
MAX_MARKS = 30
_mark_runs: "re.Pattern[str] | None" = None


def cap_marks(text: str) -> str:
    """``text`` with no more than thirty combining marks in a row.

    Normalizing puts the marks on a letter in their canonical order, and CPython sorts them the slow
    way: a body of sixteen thousand alternating marks costs fifty milliseconds, some thousand times
    an ordinary request, and twenty such requests a second keep a Python process busy with nothing
    else. No writing system stacks thirty marks on one letter (Unicode's stream-safe format draws
    the line there too), so what comes after the thirtieth is dropped before normalizing.
    """
    global _mark_runs
    if text.isascii():
        return text
    if _mark_runs is None:
        members = "".join("-".join(f"\\U{int(end, 16):08x}" for end in item.split("-")) for item in _MARKS.split(","))
        _mark_runs = re.compile(f"[{members}]{{{MAX_MARKS + 1},}}")
    return _mark_runs.sub(lambda run: run.group(0)[:MAX_MARKS], text)


def truncate(text: str, limit: int = MAX_FIELD) -> str:
    return text if len(text) <= limit else text[:limit]


# ``html.unescape`` turns the digits of ``&#...;`` into a number first, and Python refuses to convert
# more than 4,300 digits: one long reference in a request and the reader raised, which the adapters
# take for a failure of the guard and let the request pass. A reference stands for the same character
# with or without leading zeros, and any number of eight digits or more is beyond the last code
# point, for which ``html.unescape`` gives U+FFFD. So both are settled before it sees them.
_ZEROS = re.compile(r"&#0+(?=[0-9])")
_BEYOND = re.compile(r"&#[1-9][0-9]{7,};?")


def unescape(text: str) -> str:
    """``html.unescape`` for text of any shape."""
    if "&#" in text:
        text = _BEYOND.sub("\ufffd", _ZEROS.sub("&#", text))
    return html.unescape(text)


def decode_layers(text: str, rounds: int = 3) -> str:
    """Undo percent-encoding and HTML entities until the text stops changing."""
    current = text
    for _ in range(rounds):
        decoded = unescape(unquote(current))
        if decoded == current:
            break
        current = decoded
    return current


def _fold_comments(text: str) -> str:
    """Fold within a value only. MySQL/MariaDB conditional comments contain executable text."""
    if "/*" not in text:
        return text
    out = []
    for part in _COMMENT_BOUNDARY.split(text):
        start = 0
        while (at := part.find("/*", start)) >= 0:
            end = part.find("*/", at + 2)
            if end < 0:
                break
            out.append(part[start:at])
            out.append(" ")
            marker = _EXECUTABLE.match(part, at + 2, end)
            if marker:
                out.extend((part[marker.end():end], " "))
            start = end + 2
        out.append(part[start:])
    return "".join(out)


def norm_text(text: str, limit: int = MAX_FIELD, plus: bool = False) -> str:
    """Decoded, NFKC-folded, lower-cased text with collapsed whitespace.

    ``plus=True`` treats ``+`` as a space, as form and query encoding do.
    """
    if not text:
        return ""
    text = truncate(text, limit)
    if plus:
        text = text.replace("+", " ")
    text = decode_layers(text)
    text = unicodedata.normalize("NFKC", cap_marks(text))
    text = _INVISIBLE.sub("", text)
    text = text.replace("\x00", " ")
    text = _fold_comments(text)
    return _WS.sub(" ", text).strip().lower()


def has_null(text: str) -> bool:
    return "\x00" in decode_layers(text or "")


# Variation selectors are ordinary after an emoji or an ideograph, one at a time. Two or more in a row
# carry nothing a reader can see; that is how bytes are hidden behind a single emoji.
_SELECTOR_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{2,}")


def has_invisible(text: str) -> bool:
    return bool(_INVISIBLE.search(text or "") or _SELECTOR_RUN.search(text or ""))


def norm_path(path: str) -> tuple[str, str]:
    """Return (decoded path with dot segments kept, cleaned path).

    The first form lets traversal rules see ``..``; the second is what the
    upstream server will most likely resolve.
    """
    raw, cleaned, _ = path_details(path)
    return raw, cleaned


def path_details(path: str) -> tuple[str, str, bool]:
    """Return both path forms and the null check from a single decoding pass."""
    decoded = decode_layers(path or "/")
    contains_null = "\x00" in decoded
    decoded = decoded.replace("\\", "/")
    decoded = unicodedata.normalize("NFKC", cap_marks(decoded))
    decoded = re.sub(r"/{2,}", "/", decoded)
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    cleaned = posixpath.normpath(decoded)
    if decoded.endswith("/") and cleaned != "/":
        cleaned += "/"
    return decoded.lower(), cleaned.lower(), contains_null


def tokens(text: str) -> list[str]:
    return _TOKEN.findall(text or "")


def path_template(path: str) -> str:
    """Replace identifiers in a path so ``/users/42`` and ``/users/43`` compare equal."""
    parts = []
    for segment in (path or "/").split("/"):
        if segment.isdigit():
            parts.append("{n}")
        elif _HEXISH.match(segment):
            parts.append("{id}")
        else:
            parts.append(segment)
    return "/".join(parts) or "/"


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(text)
    return -sum(c / total * math.log2(c / total) for c in counts.values())
