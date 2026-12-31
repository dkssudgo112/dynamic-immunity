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
import math
import operator
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Callable, Iterable

from . import backtrack

Matcher = Callable[[dict[str, Any]], bool]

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
MAX_NESTING = 50        # groups inside groups of a pattern
MAX_CONDITIONS = 24

# Catches the usual shapes of catastrophic backtracking: a quantified group that
# itself contains an unbounded quantifier, e.g. (a+)+ or (.*)*.
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\})")
_BACKREF = re.compile(r"\\[1-9]")
_NAMED_CHARACTER = re.compile(r"(?<!\\)(?:\\\\)*\\N\{")
try:                                    # Python 3.11 and later
    from re import _constants as _sre_constants, _parser as _sre_parser
except ImportError:                     # Python 3.10
    import sre_constants as _sre_constants
    import sre_parse as _sre_parser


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
        # The match tree is turned into a function the first time it is used, and the function is kept
        # with the tree it was made from. It is not a dataclass field: it is not part of the rule.
        made = self.__dict__.get("_matcher")
        if made is None or made[0] is not self.match:
            made = self.__dict__["_matcher"] = (self.match, compile_match(self.match))
        return made[1](view)


@lru_cache(maxsize=2048)
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _required_text(nodes):
    """Return alternatives, one of which every match must contain, or no shortcut.

    A sequence needs each mandatory part, so we may choose one cheap test.
    A branch needs only one arm, so every arm must supply a necessary test.
    Never infer literals from optional nodes, lookarounds or scoped flags.
    """
    criteria, run = [], []
    for op, value in nodes:
        if op == _sre_constants.LITERAL:
            run.append(chr(value))
            continue
        if run:
            criteria.append(("".join(run),))
            run.clear()
        parts = ()
        if op == _sre_constants.SUBPATTERN and not (value[1] or value[2]):
            parts = _required_text(value[-1])
        elif op == _sre_constants.BRANCH:
            choices = [_required_text(arm) for arm in value[1]]
            if all(choices):
                parts = tuple(dict.fromkeys(s for items in choices for s in items))
        elif op in (_sre_constants.MIN_REPEAT, _sre_constants.MAX_REPEAT) and value[0]:
            parts = _required_text(value[2])
        elif op == _sre_constants.IN and all(k == _sre_constants.LITERAL for k, _ in value):
            parts = tuple(chr(n) for _, n in value)
        if parts and len(parts) <= 24:
            criteria.append(parts)
    if run:
        criteria.append(("".join(run),))
    return min(criteria, key=lambda items: (len(items), -min(map(len, items))), default=())


@lru_cache(maxsize=2048)
def _needles(pattern):
    if len(pattern) > MAX_REGEX_LEN or _compiled(pattern).flags & (re.I | re.DEBUG):
        return ()
    try:
        return _required_text(_sre_parser.parse(pattern))
    except (IndexError, TypeError, ValueError, RecursionError, OverflowError):
        return ()


# What a rule may name although no view is stored with it: the engine keeps it beside the view.
ALIASES = {"respelled": "_respelled"}


def lookup(view: dict[str, Any], dotted: str) -> Any:
    """Resolve ``headers.user-agent`` style paths; missing fields give None."""
    if dotted == "args" and isinstance(view, dict) and view.get("_more"):
        return [*(view.get("args") or ()), *view["_more"]]
    current: Any = view
    for part in ALIASES.get(dotted, dotted).split("."):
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
        except (TypeError, ValueError, OverflowError):
            return False
        return math.isfinite(a) and math.isfinite(e) and {"gt": a > e, "ge": a >= e, "lt": a < e, "le": a <= e}[op]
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


# ── the same evaluation, prepared once per rule ───────────
#
# ``_eval`` above reads the match tree on every call. That is the definition of what a rule matches.
# ``compile_match`` builds a function that gives the same answer without reading the tree again: field
# paths are split once, expected values are converted once, and a regular expression is compiled the
# first time its test runs and then kept by the rule. (A shared cache of a fixed size is not enough:
# an engine with more patterns than the cache holds would compile every pattern again on every
# request.) Anything about a node that is out of the ordinary is left to ``_eval``, so that a rule
# that would raise there raises here as well.

_COMPARE = {"gt": operator.gt, "ge": operator.ge, "lt": operator.lt, "le": operator.le}


def compile_match(node: Any) -> Matcher:
    """A function of the view that returns what ``_eval(node, view)`` returns."""
    try:
        return _compile_node(node)
    except Exception:
        return lambda view: _eval(node, view)


def _compile_node(node: Any) -> Matcher:
    if not isinstance(node, dict):
        raise TypeError("condition must be an object")
    for combinator in ("all", "any"):
        if combinator in node:
            children = node[combinator]
            if not isinstance(children, list):
                raise TypeError(f"'{combinator}' needs a list")
            parts = tuple(compile_match(child) for child in children)
            if len(parts) == 1:
                return parts[0]
            return _conjunction(parts) if combinator == "all" else _disjunction(parts)
    if "not" in node:
        inner = compile_match(node["not"])
        return lambda view: not inner(view)
    return _compile_leaf(node)


def _conjunction(parts: tuple[Matcher, ...]) -> Matcher:
    def test(view: dict[str, Any]) -> bool:
        for part in parts:
            if not part(view):
                return False
        return True
    return test


def _disjunction(parts: tuple[Matcher, ...]) -> Matcher:
    def test(view: dict[str, Any]) -> bool:
        for part in parts:
            if part(view):
                return True
        return False
    return test


def _getter(dotted: str) -> Callable[[Any], Any]:
    dotted = ALIASES.get(dotted, dotted)
    parts = dotted.split(".")
    if dotted == "args":
        return lambda view: lookup(view, dotted)
    if len(parts) == 1:
        def one(view: Any) -> Any:
            return view.get(dotted) if type(view) is dict else lookup(view, dotted)
        return one

    def walk(view: Any) -> Any:
        current = view
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current
    return walk


def _compile_leaf(node: dict[str, Any]) -> Matcher:
    op = node.get("op", "eq")
    expected = node.get("value")
    get = _getter(node["field"])
    if op == "exists":
        wanted = bool(expected if expected is not None else True)

        def exists(view: dict[str, Any]) -> bool:
            actual = get(view)
            return (actual is not None and actual != "" and actual != []) == wanted
        return exists

    scalar = _compile_scalar(op, expected)
    if op == "has":
        one = str(expected)
        in_list: Callable[[list[str]], bool] = lambda items: one in items
    elif op == "has_any":
        some = [str(e) for e in expected]
        in_list = lambda items: any(e in items for e in some)
    elif op == "has_all":
        every = [str(e) for e in expected]
        in_list = lambda items: all(e in items for e in every)
    else:
        in_list = lambda items: any(scalar(item) for item in items)

    def leaf(view: dict[str, Any]) -> bool:
        actual = get(view)
        if actual is None:
            return False
        if isinstance(actual, (list, tuple, set)):
            return in_list([str(x) for x in actual])
        return scalar(actual)
    return leaf


def _compile_scalar(op: str, expected: Any) -> Callable[[Any], bool]:
    if op in _COMPARE:
        compare = _COMPARE[op]

        def number(actual: Any) -> bool:
            try:
                a, e = float(actual), float(expected)
            except (TypeError, ValueError, OverflowError):
                return False
            return math.isfinite(a) and math.isfinite(e) and compare(a, e)
        return number
    if op == "in":
        among = frozenset(str(e) for e in expected)
        return lambda actual: str(actual) in among
    want = str(expected)
    if op == "eq":
        return lambda actual: str(actual) == want
    if op == "ne":
        return lambda actual: str(actual) != want
    if op == "contains":
        return lambda actual: want in str(actual)
    if op == "startswith":
        return lambda actual: str(actual).startswith(want)
    if op == "endswith":
        return lambda actual: str(actual).endswith(want)
    if op == "glob":
        whole = re.compile(fnmatch.translate(want)).match
        return lambda actual: whole(str(actual)) is not None
    if op == "regex":
        search: list[Any] = []

        def regex(actual: Any) -> bool:
            if not search:
                search.append(_compiled(want).search)
            text = str(actual)
            if len(text) >= 256:
                choices = _needles(want)
                if choices and not any(part in text for part in choices):
                    return False
            return search[0](text) is not None
        return regex
    return lambda actual: False


# ── finding the rules that can match, without trying them all ─────
#
# Most learned rules name the route or the tool they are about, and a request is on one route. Such a
# rule is kept under the value it names and is only looked at when a request has that value. A rule
# that names nothing of the kind is tried on every request, as before.

INDEX_OPS = ("eq", "in", "has", "has_any", "has_all")
# The more specific fields first: a rule that pins both the route and the method is kept by its route.
INDEX_FIELDS = ("route", "path_template", "path_clean", "path", "mcp_tool", "tool", "signal", "mcp_server",
                "source", "host", "method")


def index_key(match: Any) -> tuple[str, tuple[str, ...]] | None:
    """A field and the values one of which a view must have there for ``match`` to be true, or None.

    Only a test at the top of a conjunction counts, and only a test for equality: ``eq`` and ``in``
    on a value, ``has``, ``has_any`` and ``has_all`` on a list. Whatever the rest of the rule says, it
    cannot match a view that has none of these values in that field.
    """
    if not isinstance(match, dict) or "any" in match or "not" in match:
        return None
    tests = match["all"] if "all" in match else [match]
    if not isinstance(tests, list):
        return None
    found: dict[str, tuple[str, ...]] = {}
    for node in tests:
        if not isinstance(node, dict) or "all" in node or "any" in node or "not" in node:
            continue
        name, op, value = node.get("field"), node.get("op", "eq"), node.get("value")
        if not isinstance(name, str) or op not in INDEX_OPS or name in found:
            continue
        if op in ("eq", "has"):
            found[name] = (str(value),)
        elif isinstance(value, list) and value:
            # Every value of ``has_all`` must be there, so the first of them is enough to look under.
            found[name] = (str(value[0]),) if op == "has_all" else tuple(str(v) for v in value)
    for name in (*INDEX_FIELDS, *sorted(found)):
        if name in found:
            return name, found[name]
    return None


class RuleIndex:
    """The rules of one surface, arranged so that ``candidates`` returns few of them.

    ``candidates(view)`` returns every rule that can match the view, in the order the rules were given.
    It may return a rule that does not match; it never leaves out one that does.
    """

    def __init__(self, rules: Iterable[Rule]) -> None:
        self.rules = list(rules)
        self._always: list[int] = []
        self._keyed: dict[str, dict[str, list[int]]] = {}
        self._getters: list[tuple[Callable[[Any], Any], dict[str, list[int]]]] = []
        for position, rule in enumerate(self.rules):
            key = index_key(rule.match)
            if key is None:
                self._always.append(position)
                continue
            name, values = key
            table = self._keyed.get(name)
            if table is None:
                table = self._keyed[name] = {}
                self._getters.append((_getter(name), table))
            for value in dict.fromkeys(values):
                table.setdefault(value, []).append(position)
        self._base = [self.rules[position] for position in self._always]

    def __len__(self) -> int:
        return len(self.rules)

    def candidates(self, view: dict[str, Any]) -> list[Rule]:
        hits: list[int] = []
        for get, table in self._getters:
            actual = get(view)
            if actual is None:
                continue
            if isinstance(actual, (list, tuple, set)):
                for item in actual:
                    found = table.get(str(item))
                    if found:
                        hits += found
            else:
                found = table.get(actual if type(actual) is str else str(actual))
                if found:
                    hits += found
        if not hits:
            return self._base       # shared: callers read it and do not change it
        rules = self.rules
        # Two ascending runs, which the sort merges in one pass.
        return [rules[position] for position in sorted(self._always + sorted(set(hits)))]


def regex_problem(pattern: str) -> str | None:
    """Return why a pattern is refused, or None if it is acceptable."""
    if len(pattern) > MAX_REGEX_LEN:
        return f"regex longer than {MAX_REGEX_LEN} characters"
    if _BACKREF.search(pattern):
        return "backreferences are not allowed"
    if _NESTED_QUANTIFIER.search(pattern):
        return "nested unbounded quantifier"
    if _NAMED_CHARACTER.search(pattern):
        return "named characters (\\N{...}) are not allowed; write the character or \\uXXXX"
    try:
        re.compile(pattern)
        parsed = _sre_parser.parse(pattern)
        found = _only_python_decides(parsed) or backtrack.problem(parsed)
    except (re.error, OverflowError, ValueError, RecursionError) as exc:
        return f"does not compile: {exc}"
    return found


# A pattern is evaluated here and by the edge, which is not Python. What a pattern matches must not
# depend on the order in which Python's matcher tries things, so these are refused: a group that is
# referred to again (by number or by name), a group that is tested for, and the atomic groups and
# possessive quantifiers that exist only from Python 3.11.
_ONLY_PYTHON = {
    getattr(_sre_constants, "GROUPREF", None): "backreferences are not allowed",
    getattr(_sre_constants, "GROUPREF_EXISTS", None): "conditional groups are not allowed",
    getattr(_sre_constants, "ATOMIC_GROUP", None): "atomic groups are not allowed",
    getattr(_sre_constants, "POSSESSIVE_REPEAT", None): "possessive quantifiers are not allowed",
}
_ONLY_PYTHON.pop(None, None)


def _only_python_decides(parsed: Any) -> str | None:
    """Why a parsed pattern is refused, or None. Walks everything the parser nested."""
    stack = [(parsed, 0)]
    while stack:
        item, depth = stack.pop()
        nested = type(item).__name__ == "SubPattern"
        if depth > MAX_NESTING:
            return f"groups nested more than {MAX_NESTING} deep"
        if isinstance(item, (list, tuple)) or nested:
            # An operation is a number with a name. The first number of a plain pair may be a count: a{12,} is no backreference.
            if isinstance(item, tuple) and item and type(item[0]) is type(_sre_constants.GROUPREF) and item[0] in _ONLY_PYTHON:
                return _ONLY_PYTHON[item[0]]
            stack.extend((one, depth + nested) for one in item)
    return None


def lint(data: dict[str, Any], allow_regex: bool = True) -> list[str]:
    """Validate a rule dictionary. An empty list means it is safe to load."""
    problems: list[str] = []
    if not isinstance(data, dict):
        return ["rule must be an object"]
    for key in ("title", "id"):
        if key in data and not isinstance(data[key], str):
            problems.append(f"'{key}' must be text")
    for key in ("labels", "taxonomy"):
        values = data.get(key, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            problems.append(f"'{key}' must be a list of strings")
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
    if type(danger) not in (int, float) or not 0 <= danger <= 100:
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
    if isinstance(op, str) and op in _COMPARE:
        value = node.get("value")
        try:
            finite = type(value) in (int, float, str) and math.isfinite(float(value))
        except (ValueError, OverflowError):
            finite = False
        if not finite:
            problems.append(f"'{op}' needs a finite numeric value")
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
