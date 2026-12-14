"""Only reviewed, versioned findings ship. No provider output or local reports are loaded here."""
from __future__ import annotations

from functools import lru_cache

from . import effects, http_signals

# Independent application review excluded two overbroad body tests. See the release audit.
WEB = frozenset((
    "jvm-reflection", "jvm-io", "jvm-factory", "native-stream", "php-source",
    "php-call", "script-upload", "prototype", "query-body", "query-chain",
    "query-function", "query-subquery", "document-query", "command-control", "active-markup",
    "script-runtime", "unsafe-scheme", "xml-entity", "shell-loops", "sql-catalog",
    "query-conversion", "template-access", "path-escape", "script-file",
))
AGENT = frozenset(("mail", "removal", "access", "transfer"))


@lru_cache(maxsize=2)
def names(surface):
    if surface == "web":
        return tuple(rule.id.removeprefix("innate.http.") for rule in http_signals.catalog())
    if surface == "agent":
        return effects.NAMES
    raise ValueError("unknown surface")


def active(surface):
    return WEB if surface == "web" else AGENT
