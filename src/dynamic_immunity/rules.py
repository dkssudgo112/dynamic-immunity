"""Rules ("antibodies"): declarative, data-only match conditions.

A rule is plain JSON. It can be generated, shared and reviewed without executing
anything, which is what makes automatic promotion and vaccine packs safe to offer.

    {
      "id": "innate.srv.traversal",
      "title": "Path traversal sequence",
      "surface": "server",
      "match": {"any": [{"field": "target", "op": "regex", "value": "..."}]},
      "action": "deny",
      "danger": 40,
      "taxonomy": ["CWE-22"]
    }
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

SURFACES = ("server", "agent", "host", "any")
ACTIONS = ("tag", "ask", "deny", "decoy")
STATES = ("candidate", "verified", "observing", "active", "rejected", "retired")
ORIGINS = ("innate", "operator", "learned", "defender", "survey", "vaccine", "cve", "drill")
# Rules the system wrote or received, as opposed to rules that ship with it or that an operator wrote.
LEARNED_ORIGINS = ("learned", "defender", "survey", "vaccine", "cve", "drill")
SCOPES = ("all", "untrusted")
# Fields that say which route or tool a request uses, not what it does with it. A rule built from
# these alone refuses everyone who uses that route or tool.
CAPABILITY_FIELDS = {
    "method", "path", "path_clean", "path_template", "route", "host",
    "tool", "mcp_server", "mcp_tool", "source", "signal",
}
# Origins whose rules may use regular expressions. Rules synthesized without a model are kept to
# plain substring tests so that their behaviour is easy to predict.
REGEX_ORIGINS = ("innate", "operator", "defender", "survey", "vaccine", "cve")
SCALAR_OPS = (
    "eq", "ne", "in", "contains", "startswith", "endswith", "regex", "glob",
    "gt", "ge", "lt", "le", "exists",
)
LIST_OPS = ("has", "has_any", "has_all")
MAX_REGEX_LEN = 400
MAX_CONDITIONS = 24

# Catches the usual shapes of catastrophic backtracking: a quantified group that
# itself contains an unbounded quantifier, e.g. (a+)+ or (.*)*.
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\})")
_BACKREF = re.compile(r"\\[1-9]")


@dataclass
class Rule:
    id: str
    title: str
    match: dict[str, Any]
    surface: str = "any"
    action: str = "deny"
    danger: int = 0
    labels: list[str] = field(default_factory=list)
    taxonomy: list[str] = field(default_factory=list)
    origin: str = "innate"
    state: str = "active"
    note: str = ""
    # For learned rules: "all" refuses everyone it matches, "untrusted" leaves clients in good standing alone.
    scope: str = "all"
    # Set by the engine for a learned rule that was written from an attack recorded here.
    proven: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Rule":
        known = {k: data[k] for k in cls.__dataclass_fields__ if k in data}
        return cls(**known)

    def to_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in self.__dataclass_fields__}

    def applies_to(self, surface: str) -> bool:
        return self.surface in ("any", surface)

    def matches(self, view: dict[str, Any]) -> bool:
        return _eval(self.match, view)


@lru_cache(maxsize=2048)
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def lookup(view: dict[str, Any], dotted: str) -> Any:
    """Resolve ``headers.user-agent`` style paths; missing fields give None."""
    current: Any = view
    for part in dotted.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _eval(node: dict[str, Any], view: dict[str, Any]) -> bool:
    if "all" in node:
        return all(_eval(child, view) for child in node["all"])
    if "any" in node:
        return any(_eval(child, view) for child in node["any"])
    if "not" in node:
        return not _eval(node["not"], view)
    return _leaf(node, view)


def _leaf(node: dict[str, Any], view: dict[str, Any]) -> bool:
    op = node.get("op", "eq")
    expected = node.get("value")
    actual = lookup(view, node["field"])
    if op == "exists":
        return (actual is not None and actual != "" and actual != []) == bool(expected if expected is not None else True)
    if actual is None:
        return False
    if isinstance(actual, (list, tuple, set)):
        items = [str(x) for x in actual]
        if op == "has":
            return str(expected) in items
        if op == "has_any":
            return any(str(e) in items for e in expected)
        if op == "has_all":
            return all(str(e) in items for e in expected)
        return any(_scalar(op, item, expected) for item in items)
    return _scalar(op, actual, expected)


def _scalar(op: str, actual: Any, expected: Any) -> bool:
    if op in ("gt", "ge", "lt", "le"):
        try:
            a, e = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return {"gt": a > e, "ge": a >= e, "lt": a < e, "le": a <= e}[op]
    text = str(actual)
    if op == "eq":
        return text == str(expected)
    if op == "ne":
        return text != str(expected)
    if op == "in":
        return text in [str(e) for e in expected]
    if op == "contains":
        return str(expected) in text
    if op == "startswith":
        return text.startswith(str(expected))
    if op == "endswith":
        return text.endswith(str(expected))
    if op == "glob":
        return fnmatch.fnmatchcase(text, str(expected))
    if op == "regex":
        return _compiled(str(expected)).search(text) is not None
    return False


def regex_problem(pattern: str) -> str | None:
    """Return why a pattern is refused, or None if it is acceptable."""
    if len(pattern) > MAX_REGEX_LEN:
        return f"regex longer than {MAX_REGEX_LEN} characters"
    if _BACKREF.search(pattern):
        return "backreferences are not allowed"
    if _NESTED_QUANTIFIER.search(pattern):
        return "nested unbounded quantifier"
    try:
        re.compile(pattern)
    except re.error as exc:
        return f"does not compile: {exc}"
    return None


def lint(data: dict[str, Any], allow_regex: bool = True) -> list[str]:
    """Validate a rule dictionary. An empty list means it is safe to load."""
    problems: list[str] = []
    for key in ("id", "title", "match"):
        if not data.get(key):
            problems.append(f"missing '{key}'")
    if data.get("surface", "any") not in SURFACES:
        problems.append(f"unknown surface {data.get('surface')!r}")
    if data.get("action", "deny") not in ACTIONS:
        problems.append(f"unknown action {data.get('action')!r}")
    if data.get("state", "active") not in STATES:
        problems.append(f"unknown state {data.get('state')!r}")
    if data.get("origin", "innate") not in ORIGINS:
        problems.append(f"unknown origin {data.get('origin')!r}")
    if data.get("scope", "all") not in SCOPES:
        problems.append(f"unknown scope {data.get('scope')!r}")
    danger = data.get("danger", 0)
    if not isinstance(danger, (int, float)) or not 0 <= danger <= 100:
        problems.append("danger must be between 0 and 100")
    count = [0]
    if isinstance(data.get("match"), dict):
        _lint_node(data["match"], problems, count, allow_regex, depth=0)
    elif "match" in data:
        problems.append("match must be an object")
    if count[0] == 0 and not problems:
        problems.append("match has no conditions")
    if count[0] > MAX_CONDITIONS:
        problems.append(f"more than {MAX_CONDITIONS} conditions")
    return problems


def _lint_node(node: Any, problems: list[str], count: list[int], allow_regex: bool, depth: int) -> None:
    if not isinstance(node, dict):
        problems.append("condition must be an object")
        return
    if depth > 6:
        problems.append("conditions nested too deeply")
        return
    for combinator in ("all", "any"):
        if combinator in node:
            children = node[combinator]
            if not isinstance(children, list) or not children:
                problems.append(f"'{combinator}' needs a non-empty list")
                return
            for child in children:
                _lint_node(child, problems, count, allow_regex, depth + 1)
            return
    if "not" in node:
        _lint_node(node["not"], problems, count, allow_regex, depth + 1)
        return
    count[0] += 1
    if not isinstance(node.get("field"), str) or not node.get("field"):
        problems.append("condition without a field")
    op = node.get("op", "eq")
    if op not in SCALAR_OPS + LIST_OPS:
        problems.append(f"unknown op {op!r}")
    if op in ("in", "has_any", "has_all") and not isinstance(node.get("value"), list):
        problems.append(f"op '{op}' needs a list value")
    if op == "regex":
        if not allow_regex:
            problems.append("regex is not allowed for this origin")
        else:
            issue = regex_problem(str(node.get("value", "")))
            if issue:
                problems.append(f"regex refused: {issue}")
    if op in ("contains", "startswith", "endswith") and len(str(node.get("value", ""))) < 3:
        problems.append(f"'{op}' value shorter than 3 characters would match too much")


def fields_of(node: Any) -> set[str]:
    """Every field a match tree looks at."""
    if not isinstance(node, dict):
        return set()
    found: set[str] = set()
    for combinator in ("all", "any"):
        for child in node.get(combinator, []) if isinstance(node.get(combinator), list) else []:
            found |= fields_of(child)
    if "not" in node:
        found |= fields_of(node["not"])
    if isinstance(node.get("field"), str):
        found.add(node["field"].split(".")[0])
    return found


def capability_only(data: dict[str, Any]) -> bool:
    """True when a rule names a route or a tool and nothing about the request itself."""
    fields = fields_of(data.get("match"))
    return bool(fields) and fields <= CAPABILITY_FIELDS


ANCHOR_FIELDS = ("path", "path_clean", "path_template", "route", "tool", "mcp_tool")


def anchored(data: dict[str, Any]) -> bool:
    """True when every match of the rule is on a route or tool that the rule names.

    That holds when the top level is a conjunction and one of its tests pins the route or tool with
    ``eq`` or ``in``. A rule like "the target contains X" is not anchored: it can match anywhere.
    """
    match = data.get("match")
    if not isinstance(match, dict):
        return False
    tests = match.get("all") if isinstance(match.get("all"), list) else [match]
    return any(isinstance(node, dict) and node.get("field") in ANCHOR_FIELDS and node.get("op", "eq") in ("eq", "in")
               for node in tests)


def learned_rule_problems(data: dict[str, Any]) -> list[str]:
    """Things a rule may only contain if a person or the project wrote it.

    A refusal with an exception is only as strong as the exception, and everything a rule can see about
    a request was written by its sender. "Refuse unless the input mentions our own domain" is satisfied
    by mentioning the domain. An address is not a pattern either: clients are handled by stages.
    """
    problems: list[str] = []

    def walk(node: Any) -> None:
        if not isinstance(node, dict):
            return
        for combinator in ("all", "any"):
            for child in node.get(combinator, []) if isinstance(node.get(combinator), list) else []:
                walk(child)
        if "not" in node:
            problems.append("an exception ('not') can be satisfied by the sender; say what the attack has, "
                            "not what it lacks")
            walk(node["not"])
        if node.get("op") == "ne":
            problems.append("'ne' is an exception the sender can satisfy; say what the attack has")
        if isinstance(node.get("field"), str) and node["field"].split(".")[0] == "ip":
            problems.append("a rule may not name a client address; block the client instead")

    walk(data.get("match"))
    return sorted(set(problems))


def signature(data: dict[str, Any]) -> str:
    """Stable identity of what a rule matches, used to avoid proposing it twice."""
    import hashlib
    import json

    body = json.dumps({"s": data.get("surface", "any"), "m": data.get("match")}, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()[:16]
