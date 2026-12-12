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
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_TOKEN = re.compile(r"[a-z0-9_]{3,}")
_HEXISH = re.compile(r"^(?:[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")
# Zero-width and Unicode "tag" characters are used to hide instructions from a human reader.
_INVISIBLE = re.compile("[​-‏⁠-⁤﻿\U000e0000-\U000e007f]")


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
    text = unicodedata.normalize("NFKC", text)
    text = _INVISIBLE.sub("", text)
    text = text.replace("\x00", " ")
    text = _SQL_COMMENT.sub(" ", text)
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
    decoded = decode_layers(path or "/").replace("\\", "/")
    decoded = unicodedata.normalize("NFKC", decoded)
    decoded = re.sub(r"/{2,}", "/", decoded)
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    cleaned = posixpath.normpath(decoded)
    if decoded.endswith("/") and cleaned != "/":
        cleaned += "/"
    return decoded.lower(), cleaned.lower()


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
