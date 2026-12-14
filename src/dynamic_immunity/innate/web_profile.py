"""Local web grammar and history. No raw paths, field names or values in fitted profiles."""
from __future__ import annotations

import ast
from bisect import bisect_left
from collections import Counter, OrderedDict, deque
from itertools import groupby
import hashlib
import re
import string

VERSION = 1
MAX_ARGS = 32
MAX_TEXT = 256
MAX_PATH = 512
ASCII = string.ascii_lowercase + string.ascii_uppercase
_TABLE = str.maketrans(ASCII + string.digits, "a" * len(ASCII) + "0" * 10)
_OTHER = re.compile(r"[^\x20-\x7e]")


def require(condition):
    if not condition:
        raise ValueError("invalid web profile or evidence")


def digest(salt, value):
    return hashlib.sha256(salt + b"\0" + value.encode("utf-8", "replace")).hexdigest()[:32]


def skeleton(value):
    return _OTHER.sub("u", value.translate(_TABLE))


def sample(view, salt):
    """Summarize a normalized HTTP view without request IDs, headers or addresses."""
    path = view.get("path", "")[:MAX_PATH]
    method = view["method"][:32]
    route = digest(salt, method + "\0" + view.get("route", "")[:MAX_PATH])
    args = []
    for field in view.get("args", ())[:MAX_ARGS]:
        name, _, value = field.partition("=")
        args.append((digest(salt, name), skeleton(value[:MAX_TEXT])))
    if not args:
        for name in ("query", "body"):
            if view.get(name):
                args.append((name, skeleton(view[name][:MAX_TEXT])))
    return route, skeleton(path), args

# An alphabet is a partition of a nonverbatim character stream. Letters, numbers and
# non-ASCII/control characters have already lost their literal value here.
SYMBOLS = "a0u " + string.punctuation
LOCAL = ("new_route", "new_path", "schema", "new_field", "odd", "foreign", "broken", "wider",
         "uncommon", "rarity")
SYNTAX = ("marks", "depth", "imbalance", "switches")
TEMPORAL = ("recent", "spread", "unusual", "variants", "repeats")
METRICS = LOCAL + SYNTAX + TEMPORAL
MAX_HISTORY = 64
MAX_CLIENTS = 4096
SUPPORT = 20
MAX_ROUTES = 65536
MAX_FIELDS = 4096
SHAPES = 64
GRAMS = 256
GLOBAL_GRAMS = 8192
LIMIT = 1_000_000
OPS = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.FloorDiv: "//"}


def _code(node, depth=0):
    """Compile a numeric expression to postfix. Only non-negative, saturating integers."""
    require(depth < 16)
    if isinstance(node, ast.Name):
        require(node.id in METRICS)
        return [node.id]
    if isinstance(node, ast.Constant):
        require(type(node.value) is int and 0 <= node.value <= 1000)
        return [node.value]
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        return _code(node.left, depth+1) + _code(node.right, depth+1) + [OPS[type(node.op)]]
    require(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and
            node.func.id in ("min", "max") and not node.keywords and 2 <= len(node.args) <= 8)
    code = _code(node.args[0], depth+1)
    for item in node.args[1:]:
        code.extend(_code(item, depth+1))
        code.append(node.func.id)
    return code


def score(code, values):
    stack = []
    for part in code:
        if type(part) is int:
            stack.append(part)
        elif part in values:
            stack.append(values[part])
        else:
            b = stack.pop()
            a = stack.pop()
            if part == "+":
                v = a + b
            elif part == "-":
                v = a - b
            elif part == "*":
                v = a * b
            elif part == "//":
                v = a // max(1, b)
            elif part == "max":
                v = max(a, b)
            else:
                v = min(a, b)
            stack.append(max(0, min(v, LIMIT)))
    return stack[0]


def _numbers(items, low, high, limit):
    require(type(items) is list and 1 <= len(items) <= limit and
            all(type(i) is int and low <= i <= high for i in items) and items == sorted(set(items)))
    return tuple(items)


class Program:
    """Author-defined equivalence classes, run encoding, local grammar and decision statistic."""

    def __init__(self, spec):
        require(type(spec) is dict and set(spec) == {"groups", "bands", "orders", "window", "score"})
        groups = spec["groups"]
        require(type(groups) is list and len(groups) <= 16)
        mapping = {ch: i for i, ch in enumerate(SYMBOLS)}
        seen = set()
        for group in groups:
            require(isinstance(group, str) and 1 <= len(group) <= len(SYMBOLS))
            for ch in group:
                require(ch in SYMBOLS and ch not in seen)
                mapping[ch] = mapping[group[0]]
                seen.add(ch)
        self.mapping = mapping
        self.table = str.maketrans(mapping)
        self.bands = _numbers(spec["bands"], 1, 128, 5)
        self.orders = _numbers(spec["orders"], 1, 5, 3)
        self.window = spec["window"]
        require(type(self.window) is int and 1 <= self.window <= 600)
        expression = spec["score"]
        require(type(expression) is str and 1 <= len(expression) <= 640 and expression.isascii()
                and expression.isprintable() and "#" not in expression)
        try:
            self.code = _code(ast.parse(expression.strip(), mode="eval").body)
        except (ValueError, TypeError, RecursionError, OverflowError, SyntaxError) as e:
            raise ValueError("unsupported scoring expression") from e
        require(len(self.code) <= 96 and set(self.code).intersection(LOCAL))
        self.timed = bool(set(self.code).intersection(TEMPORAL))
        self.spec = spec

    def project(self, text):
        # A token is the chosen class plus the length band of the entire run.
        groups = text.translate(self.table)
        return bytes(ord(k) * 6 + bisect_left(self.bands, len(list(g))) for k, g in groupby(groups))

    def fragments(self, tokens):
        bounded = b"\xfe" + tokens + b"\xff"
        return {bounded[i:i+n].hex() for n in self.orders for i in range(len(bounded)-n+1)}


def _shape(tokens):
    return hashlib.sha256(tokens).hexdigest()[:32]


def _schema(args):
    return _shape("\0".join(sorted(k for k, _ in args)).encode())


def _slot():
    return {"n": 0, "width": 0, "alphabet": set(), "forms": set(), "grammar": set()}


def _extend(container, key, items, capacity):
    # Once a field has too many different forms it is an open vocabulary.
    current = container[key]
    if current is not None:
        current.update(items)
        if len(current) > capacity:
            container[key] = None


def _fit(slot, program, text):
    tokens = program.project(text)
    slot["n"] += 1
    slot["width"] = max(slot["width"], len(text))
    slot["alphabet"].update(t // 6 for t in tokens)
    _extend(slot, "forms", [_shape(tokens)], SHAPES)
    if slot["grammar"] is not None:
        _extend(slot, "grammar", program.fragments(tokens), GRAMS)


def fit(program, rows):
    """Fit on trusted data only. Two passes prevent early unique names crowding out stable fields."""
    routes, fields, path = {}, {}, _slot()
    counts = Counter()
    for route, _, args in rows:
        if route not in routes and len(routes) < MAX_ROUTES:
            routes[route] = {"n": 0, "schemas": set()}
        if route in routes:
            routes[route]["n"] += 1
            counts.update({route + "/" + k for k, _ in args})
    common = sorted((k for k, count in counts.items() if count >= SUPPORT), key=lambda k: (-counts[k], k))
    fields = {k: _slot() for k in common[:MAX_FIELDS]}
    del counts
    grammar = Counter()
    for route, text, args in rows:
        _fit(path, program, text)
        entry = routes.get(route)
        if entry and entry["n"] >= SUPPORT:
            _extend(entry, "schemas", [_schema(args)], SHAPES)
        all_grams = set()
        for name, value in args:
            key = route + "/" + name
            if key in fields:
                _fit(fields[key], program, value)
            if len(grammar) <= 65536:
                all_grams.update(program.fragments(program.project(value)))
        if len(grammar) <= 65536:
            grammar.update(all_grams)
    for slot in [path, *routes.values(), *fields.values()]:
        for key, values in slot.items():
            if isinstance(values, set):
                slot[key] = sorted(values)
    # A saturated dictionary is unknown. Never treat all further observations as anomalies.
    vocab = {k: count for k, count in grammar.items() if count >= 2}
    if len(grammar) > 65536 or len(vocab) > GLOBAL_GRAMS:
        vocab = {}
    return {"routes": routes, "fields": fields, "path": path, "vocab": vocab}


def _structure(stats, value, tokens):
    stats["switches"] = max(stats["switches"], min(64, len(tokens)))
    marks = set(value).difference("a0u ")
    stats["marks"] = max(stats["marks"], len(marks))
    if not marks.intersection("([{}])"):
        return
    stack, bad = [], 0
    for char in value:
        if char in "([{":
            stack.append(char)
            stats["depth"] = max(stats["depth"], min(16, len(stack)))
        elif char in ")]}":
            if not stack or "([{".index(stack.pop()) != ")]}".index(char):
                bad += 1
    stats["imbalance"] = max(stats["imbalance"], min(16, len(stack)+bad))


def _assess(stats, slot, program, text, tokens):
    if slot["n"] < SUPPORT:
        return
    if slot["forms"] is not None and _shape(tokens) not in slot["forms"]:
        stats["odd"] = 1
    stats["foreign"] = max(stats["foreign"], len({t // 6 for t in tokens}.difference(slot["alphabet"])))
    if slot["grammar"] is not None:
        count = len(program.fragments(tokens).difference(slot["grammar"]))
        stats["broken"] = max(stats["broken"], min(32, count))
    if len(text) > slot["width"]:
        stats["wider"] = max(stats["wider"], min(16, len(text) - slot["width"]))


def measure(program, profile, row):
    route, path, args = row
    stats = dict.fromkeys(METRICS, 0)
    entry = profile["routes"].get(route)
    tokens = program.project(path)
    _structure(stats, path, tokens)
    stats["new_route"] = int(entry is None and len(profile["routes"]) < MAX_ROUTES)
    known = entry and entry["n"] >= SUPPORT
    path_slot = profile["path"]
    if path_slot["forms"] is not None:
        stats["new_path"] = int(_shape(tokens) not in path_slot["forms"])
    _assess(stats, path_slot, program, path, tokens)
    if known and entry["schemas"] is not None and _schema(args) not in entry["schemas"]:
        stats["schema"] = 1
    shapes = [tokens]
    vocab = profile["vocab"]
    for key, text in args:
        tokens = program.project(text)
        shapes.append(tokens)
        if vocab:
            fragments = program.fragments(tokens)
            unseen = sum(f not in vocab for f in fragments)
            stats["uncommon"] = max(stats["uncommon"], min(32, unseen))
            stats["rarity"] = max(stats["rarity"], 100*unseen//max(1, len(fragments)))
        _structure(stats, text, tokens)
        slot = profile["fields"].get(route + "/" + key)
        if slot:
            _assess(stats, slot, program, text, tokens)
        elif known and entry["schemas"] is not None:
            stats["new_field"] = 1
    return stats, _shape(b"\xff".join(shapes)) if program.timed else ""


class History:
    """Per-client context. Equal timestamps never contribute to one another."""

    def __init__(self, window):
        self.window = window
        self.clients = OrderedDict()

    def augment(self, stats, client, route, shape, now):
        rows = self.clients.pop(client, None)
        if not rows or rows[-1][0] > now:
            rows = deque(maxlen=MAX_HISTORY)
        while rows and rows[0][0] < now-self.window:
            rows.popleft()
        past = [row for row in rows if row[0] < now]
        stats["recent"] = len(past)
        stats["spread"] = len({r for _, r, _, _ in past})
        stats["unusual"] = sum(n for _, _, _, n in past)
        similar = [s for _, r, s, _ in past if r == route]
        stats["variants"] = len(set(similar))
        stats["repeats"] = len(similar)
        rows.append((now, route, shape, int(any(stats[k] for k in LOCAL))))
        self.clients[client] = rows
        if len(self.clients) > MAX_CLIENTS:
            self.clients.popitem(last=False)

def risk(program, stats):
    if any(stats[k] for k in LOCAL):
        return score(program.code, stats)
    return 0

def schema_catalog(rows):
    """Closed workflows only. Reject this option when any route/schema lacks repeated support."""
    counts = Counter(route + "/" + _schema(args) for route, _, args in rows)
    if not counts or len(counts) > 1024 or sum(counts.values()) < 1024 or min(counts.values()) < SUPPORT:
        return []
    return sorted(counts)


def outside(catalog, row):
    return bool(catalog) and row[0] + "/" + _schema(row[2]) not in catalog

class Motifs:
    """Subset of the induced grammar that operates on values, never path fragments."""
    def __init__(self, spec, fragments):
        self.program = Program(spec)
        self.lengths = tuple(max(self.program.orders) + n for n in (3, 6, 9))
        require(isinstance(fragments, list) and 1 <= len(fragments) <= 48)
        self.fragments = frozenset(bytes.fromhex(f) for f in fragments)
        require(len(self.fragments) == len(fragments))
        require(all(f[:1] == b"v" and len(f)-1 in self.lengths for f in self.fragments))
        self.trie = {}
        for item in self.fragments:
            node = self.trie
            for byte in item[1:]:
                node = node.setdefault(byte, {})
            node[-1] = True

    def matches(self, text):
        stream = b"\xfe" + self.program.project(text) + b"\xff"
        for i, byte in enumerate(stream):
            node = self.trie.get(byte)
            if node is None:
                continue
            for j in range(i+1, min(len(stream), i+self.lengths[-1])):
                node = node.get(stream[j])
                if node is None:
                    break
                if -1 in node:
                    return True
        return False

    def hit(self, row):
        return any(self.matches(value) for _, value in row[2])

RULE_ID = "web.profile"
TITLE = "Request departs from the approved application profile"


class Runtime:
    """One explicitly approved model for a protected service. Keep short history in process memory."""
    def __init__(self, model):
        require(model["version"] == VERSION)
        self.model = model
        self.kind = model["kind"]
        self.salt = bytes.fromhex(model["salt"])
        require(len(self.salt) == 32)
        if self.kind == "transfer":
            from .web_transfer import Matcher
            self.matcher = Matcher(model["patterns"])
        elif self.kind == "contract":
            require(1 <= len(model["schemas"]) <= 1024)
            self.catalog = frozenset(model["schemas"])
        elif self.kind == "patterns":
            self.detector = Motifs(model["program"], model["fragments"])
        else:
            require(self.kind == "context")
            self.program = Program(model["program"])
            self.use_history = self.program.timed and model.get("use_history", True)
            self.history = History(self.program.window)
            self.threshold = model["threshold"]
            require(type(self.threshold) is int and 1 <= self.threshold <= LIMIT + 1)
            self.profile = model["profile"]

    def export(self):
        # Ship validated, typed instructions to the native engine. Never parse author text there.
        fields = {k: v for k, v in self.model.items() if k != "program"}
        if self.kind not in ("contract", "transfer"):
            program = self.program if self.kind == "context" else self.detector.program
            fields.update(mapping=program.mapping, bands=program.bands, orders=program.orders,
                          window=program.window, code=program.code)
        return fields

    def evaluate(self, row, client, now, *, view=None):
        if self.kind == "transfer":
            from .web_transfer import fields
            require(view is not None)
            return self.matcher.hit(fields(view))
        if self.kind == "contract":
            return outside(self.catalog, row)
        if self.kind == "patterns":
            return self.detector.hit(row)
        stats, shape = measure(self.program, self.profile, row)
        if client and self.use_history:
            self.history.augment(stats, client, row[0], shape, now)
        return risk(self.program, stats) >= self.threshold

    def matches(self, view, principal, now, *, dry=False):
        client = None if dry or principal in ("ip:0.0.0.0", "ip:::", "ip:", "") else digest(self.salt, principal)
        return self.evaluate(sample(view, self.salt), client, now, view=view)
