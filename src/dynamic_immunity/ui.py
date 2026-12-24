"""Small terminal helpers: colour when the output is a terminal, plain text otherwise."""

from __future__ import annotations

import os
import sys
import time
from typing import Any, Iterable

CODES = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "cyan": "36", "grey": "90",
         "bold": "1", "dim": "2"}
STAGE_COLOR = {"normal": "green", "watch": "yellow", "quarantine": "magenta", "blocked": "red"}
ACTION_COLOR = {"allow": "green", "ask": "yellow", "deny": "red", "decoy": "magenta"}


def enabled(stream: Any = None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR") or os.environ.get("IMMUNITY_NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR") or os.environ.get("IMMUNITY_COLOR"):
        return True
    return bool(getattr(stream, "isatty", lambda: False)())


def paint(text: Any, *styles: str) -> str:
    text = str(text)
    if not styles or not enabled():
        return text
    return f"\033[{';'.join(CODES[s] for s in styles if s in CODES)}m{text}\033[0m"


def stage(name: str) -> str:
    return paint(name, STAGE_COLOR.get(name, "grey"))


def action(name: str) -> str:
    return paint(name.upper(), ACTION_COLOR.get(name, "grey"), "bold")


def table(rows: Iterable[Iterable[Any]], headers: list[str]) -> str:
    rows = [[str(c) for c in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    out = [paint(line, "bold"), paint("  ".join("-" * w for w in widths), "grey")]
    out += ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in rows]
    return "\n".join(out)


def ago(ts: float, now: float | None = None) -> str:
    seconds = max(0, int((now or time.time()) - ts))
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{seconds // size}{unit} ago"
    return f"{seconds}s ago"


def plain(text: Any, width: int = 200) -> str:
    """Text that somebody else wrote, for a terminal."""
    return "".join(c if c.isprintable() else "\\u%04x" % ord(c) for c in str(text).strip()[:width])


def clip(text: Any, width: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= width else text[: width - 1] + "…"
