"""Compile authored lexical features into the existing portable rule representation.

The parser only recognizes the syntax below. No model code runs in Python,
including while grading. Literal text is always escaped. Each rule sees a
single normalized field and has a small, fixed maximum amount of work.
"""
from __future__ import annotations

import ast
import hashlib
import itertools
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from ..rules import Rule, lint

VERSION = 1
WEB_FIELDS = ("target", "body")
MAX_SOURCE = 1800
MAX_TERMS = 10
MAX_LEAVES = 10
MAX_GAP = 48
TTL = 1800
PREFIX = "_extract:"
RELEASE = Path(__file__).with_name("extractors.json")


class Invalid(ValueError):
    pass


def require(condition):
    if not condition:
        raise Invalid("invalid or over-budget extractor")


def _literal(node):
    require(isinstance(node, ast.Constant) and type(node.value) is str)
    value = node.value
    require(1 <= len(value) <= 48 and value.isascii() and value.isprintable()
            and value.strip() and value == value.lower())
    return value


def _terms(node, values):
    if isinstance(node, ast.Name):
        require(node.id in values)
        return values[node.id]
    nodes = node.elts if isinstance(node, (ast.List, ast.Tuple)) else [node]
    require(1 <= len(nodes) <= MAX_TERMS)
    return tuple(sorted({_literal(item) for item in nodes}))


def _choice(terms):
    options = [re.escape(t) for t in terms]
    return options[0] if len(options) == 1 else "(?:" + "|".join(options) + ")"


def _number(node, low, high):
    require(isinstance(node, ast.Constant) and type(node.value) is int and low <= node.value <= high)
    return node.value


def _compound(op, nodes):
    parts = []
    for node in nodes:
        parts.extend(node[op] if op in node else [node])
    # Count expanded leaves as we build, before a reused subtree can grow exponentially.
    def leaves(node):
        return sum(leaves(x) for x in node.get("any", node.get("all", []))) if "field" not in node else 1
    require(parts and sum(leaves(x) for x in parts) <= MAX_LEAVES)
    return parts[0] if len(parts) == 1 else {op: parts}


def _expression(node, values, predicates, field):
    def translate(n):
        return _expression(n, values, predicates, field)

    if isinstance(node, ast.Name):
        require(node.id in predicates)
        return predicates[node.id]
    if isinstance(node, ast.BoolOp):
        return _compound("all" if isinstance(node.op, ast.And) else "any", [translate(n) for n in node.values])
    require(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and not node.keywords)
    op, args = node.func.id, node.args
    if op == "at_least":
        require(3 <= len(args) <= 5)
        count = _number(args[0], 1, len(args) - 1)
        groups = itertools.combinations([translate(n) for n in args[1:]], count)
        return _compound("any", [_compound("all", group) for group in groups])
    require(args and isinstance(args[0], ast.Name) and args[0].id == "text")
    if op in ("has", "word"):
        require(len(args) == 2)
        terms = _terms(args[1], values)
        require(all(len(t) >= (3 if op == "has" else 2) for t in terms))
        if op == "has" and len(terms) == 1:
            return {"field": field, "op": "contains", "value": terms[0]}
        pattern = _choice(terms)
        if op == "word":
            pattern = r"\b" + pattern + r"\b"
    else:
        require(op == "near" and len(args) in (4, 5))
        gap = _number(args[1], 0, MAX_GAP // (len(args) - 3))
        groups = [_terms(n, values) for n in args[2:]]
        require(sum(min(map(len, g)) for g in groups) >= 4)
        # Two gaps are costlier. No ambiguous alternatives or repeated one-character prefixes there.
        if len(groups) == 3:
            require(all(len(g) == 1 for g in groups) and len(groups[0][0]) >= 2)
        pattern = (".{0," + str(gap) + "}" if gap else "").join(_choice(g) for g in groups)
    return {"field": field, "op": "regex", "value": pattern}


def _function(function, name, field):
    require(isinstance(function, ast.FunctionDef) and function.name == name)
    a = function.args
    require([arg.arg for arg in a.args] == ["text"] and not (a.posonlyargs or a.kwonlyargs or a.kw_defaults
            or a.vararg or a.kwarg or a.defaults or a.args[0].annotation or function.decorator_list
            or function.returns or getattr(function, "type_params", [])))
    require(1 <= len(function.body) <= 12 and isinstance(function.body[-1], ast.Return))
    terms, expressions = {}, {}
    for line in function.body[:-1]:
        require(isinstance(line, ast.Assign) and len(line.targets) == 1 and isinstance(line.targets[0], ast.Name))
        key = line.targets[0].id
        require(key not in terms and key not in expressions and key not in ("text", "has", "word", "near", "at_least")
                and not key.startswith("_"))
        if isinstance(line.value, (ast.List, ast.Tuple, ast.Constant)):
            terms[key] = _terms(line.value, terms)
        else:
            expressions[key] = _expression(line.value, terms, expressions, field)
    return _expression(function.body[-1].value, terms, expressions, field)


def _rule(tree, surface, name, action):
    data = dict(id=name, title="Reviewed structural evidence " + name[-12:], match=tree,
                surface=surface, action=action, danger=30 if surface == "server" else 0)
    require(not lint(data))
    return Rule.from_dict(data)


@dataclass(frozen=True)
class Detector:
    key: str
    surface: str
    trigger: Rule
    effect: Rule | None
    capture: tuple = ()


def _capture(function):
    require(isinstance(function, ast.FunctionDef) and function.name == "link")
    args = function.args
    require([v.arg for v in args.args] == ["text"] and not (
        args.posonlyargs or args.kwonlyargs or args.kw_defaults or args.vararg or args.kwarg or args.defaults
        or args.args[0].annotation or function.decorator_list or function.returns or getattr(function, "type_params", [])))
    require(len(function.body) == 1 and isinstance(function.body[0], ast.Return))
    value = function.body[0].value
    require(isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "after"
            and not value.keywords and len(value.args) == 3)
    text, terms, size = value.args
    require(isinstance(text, ast.Name) and text.id == "text")
    terms = _terms(terms, {})
    require(all(len(s) >= 3 for s in terms))
    return terms, _number(size, 16, 384)


_IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9@./_+#-]{3,127}")


def tokens(signal, session, text, *, output):
    """Join opaque identifiers across events. Keep no fragments or argument values."""
    if not signal.capture:
        return {PREFIX + signal.key}
    terms, size = signal.capture
    fragments = [text]
    if output:
        fragments = []
        for term in terms:
            index = text.rfind(term)
            if index != -1:
                start = index + len(term)
                fragments.append(text[start:start + size])
    keys = set()
    for fragment in fragments:
        for match in _IDENTIFIER.finditer(fragment):
            value = match[0].rstrip(".,/")
            if len(value) < 4 or value.isalpha():
                continue
            digest = hashlib.sha256((session + "\0" + signal.key + "\0" + value).encode("utf-8", "replace"))
            keys.add(PREFIX + signal.key + ":" + digest.hexdigest()[:32])
            if len(keys) >= 16:
                return keys
    return keys


def observe(session, text, additions=(), disabled=()):
    return {key for signal in published("agent") + additions
            if signal.trigger.id not in disabled and signal.trigger.matches({"response": text})
            for key in tokens(signal, session, text, output=True)}


def remember(labels, markers, now):
    for key in sorted(markers):
        if re.fullmatch(r"_extract:[0-9a-f]{64}(?::[0-9a-f]{32})?", key):
            labels[key] = now
    saved = sorted((k for k in labels if k.startswith(PREFIX)), key=labels.get)
    for k in saved[:-64]:
        del labels[k]


def confirm(session, labels, view, now, additions=(), disabled=()):
    from ..normalize import norm_text
    operation = view["mcp_tool"].lower().replace("_", " ").replace("-", " ")
    for signal in published("agent") + additions:
        if signal.effect.id in disabled or not signal.effect.matches({"operation": operation}):
            continue
        for key in tokens(signal, session, norm_text(view.get("_raw", ""), limit=16384), output=False):
            if key in labels and 0 <= now - labels[key] <= TTL:
                return signal.effect.id
    return None


def compile_source(surface, source):
    """Identity depends on the compiled semantics, not variable names or free text."""
    require(surface in ("web", "agent") and type(source) is str and source.isascii() and len(source) <= MAX_SOURCE)
    try:
        module = ast.parse(source)
        require(len(module.body) in ((1,) if surface == "web" else (2, 3)))
        require(sum(1 for _ in ast.walk(module)) <= 300)
        if surface == "web":
            tree = {"any": [_function(module.body[0], "extract", field) for field in WEB_FIELDS]}
            effect = None
        else:
            tree = _function(module.body[0], "extract", "response")
            effect = _function(module.body[1], "effect", "operation")
        capture = _capture(module.body[2]) if len(module.body) == 3 else ()
        payload = json.dumps([VERSION, surface, tree, effect, *capture], separators=(",", ":"), sort_keys=True)
        key = hashlib.sha256(payload.encode()).hexdigest()
        name = "innate.extract." + key[:20]
        trigger = _rule(tree, "server" if surface == "web" else "agent", name, "deny" if surface == "web" else "tag")
        return Detector(key, surface, trigger, _rule(effect, "agent", name, "ask") if effect else None, capture)
    except (SyntaxError, TypeError, RecursionError, OverflowError, ValueError, KeyError, IndexError) as exc:
        raise Invalid("unsupported signal definition") from exc


@lru_cache(maxsize=2)
def published(surface):
    """Only a reviewed package artifact can provide live programs. No files from the installation."""
    raw = json.loads(RELEASE.read_bytes())
    require(raw["version"] == VERSION and len(raw[surface]) <= 8)
    result = []
    for item in raw[surface]:
        signal = compile_source(surface, item["source"])
        require(signal.key == item["fingerprint"] and all(s.key != signal.key for s in result))
        result.append(signal)
    return tuple(result)
