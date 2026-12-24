"""A small value interpreter for learned classifiers and their research policies.

Never hand generated text to Python for execution. AST is just the parser.
There are no object lookups, files, modules, calls into a provider, reflection
or references to host objects. Inputs are copied primitive values. A program
has a fresh namespace per invocation and a hard instruction/allocation budget.
"""
from __future__ import annotations

import ast
import operator
from dataclasses import dataclass

FUEL = 200_000
LIMIT = 192
NAMES = {"learn": ["denied", "normal"], "revise": ["history"], "adapt": ["fields"], "project": ["fields"],
         "encode": ["steps", "gaps"], "observe": ["counts"], "sample": ["row"], "allocate": ["state"],
         "rank": ["counts"], "study": ["denied", "normal", "missed", "stopped"],
         "reflect": ["denied", "normal", "missed", "stopped"], "recall": ["denied", "normal", "lessons"]}
WIDE = ("reflect", "recall")    # work on real cases, in the worker: more steps, and count() for the one test they repeat
WIDE_FUEL = 1_000_000
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.FloorDiv: operator.floordiv,
       ast.Mod: operator.mod, ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor,
       ast.LShift: operator.lshift, ast.RShift: operator.rshift, ast.Pow: operator.pow}
COMPARE = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Gt: operator.gt, ast.Lt: operator.lt,
           ast.GtE: operator.ge, ast.LtE: operator.le}
ALLOWED = (ast.Assign, ast.AugAssign, ast.For, ast.While, ast.If, ast.Return, ast.Break, ast.Continue, ast.Expr, ast.Pass,
           ast.BoolOp, ast.Compare, ast.Call, ast.Name, ast.List, ast.Constant, ast.UnaryOp, ast.BinOp,
           ast.Subscript, ast.And, ast.Or, ast.USub, ast.Invert, ast.Not, ast.In, ast.NotIn, ast.Load, ast.Store,
           ast.Attribute, ast.Slice, *OPS, *COMPARE)
BUILTINS = ("len", "range", "max", "min", "abs", "bits", "sorted")


class Invalid(ValueError):
    pass


def check(ok):
    if not ok:
        raise Invalid("unsupported or over-budget program")


def integer(v):
    check(type(v) in (int, bool) and v.bit_length() <= 120)
    return int(v)


def _sequence(v):
    check(type(v) in (list, tuple) and len(v) <= LIMIT)
    return v


def _text(v):
    check(type(v) is str and 0 < len(v) <= 700 and v.isascii() and v.isprintable())
    return v


@dataclass
class Result:
    value: list
    steps: int


class Program:
    def __init__(self, code, name):
        check(name in NAMES and type(code) is str and len(code) <= 5000 and code.isascii())
        try:
            body = ast.parse(code).body
        except (SyntaxError, ValueError, OverflowError, RecursionError) as exc:
            raise Invalid("invalid syntax") from exc
        check(len(body) == 1 and isinstance(body[0], ast.FunctionDef))
        function = body[0]
        args = function.args
        known = (*BUILTINS, "count") if name in WIDE else BUILTINS
        check(function.name == name and [a.arg for a in args.args] == NAMES[name]
              and not (args.posonlyargs or args.defaults or args.kwonlyargs or args.vararg or args.kwarg
                       or function.decorator_list or function.returns or getattr(function, "type_params", []))
              and not any(a.annotation for a in args.args))
        self.body = function.body
        self.name = name
        count = 0
        pending = [(s, 1) for s in self.body]
        while pending:
            node, depth = pending.pop()
            count += 1
            check(count <= 1100 and depth <= 40 and isinstance(node, ALLOWED))
            if isinstance(node, ast.Name):
                check(not node.id.startswith("__") and len(node.id) <= 64)
            if isinstance(node, ast.Constant):
                if name == "revise" and type(node.value) is str:
                    _text(node.value)
                else:
                    integer(node.value)
            if isinstance(node, ast.Attribute):
                check(node.attr == "append" and isinstance(node.value, ast.Name))
            if isinstance(node, ast.Call):
                check(not node.keywords and (isinstance(node.func, ast.Attribute) or
                      isinstance(node.func, ast.Name) and node.func.id in known))
            if isinstance(node, (ast.Assign, ast.AugAssign, ast.For)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                check(len(targets) == 1)
                target = targets[0]
                if isinstance(node, (ast.Assign, ast.AugAssign)) and isinstance(target, ast.Subscript):
                    check(isinstance(target.value, ast.Name) and not isinstance(target.slice, ast.Slice))
                else:
                    check(isinstance(target, ast.Name) and target.id not in known)
            pending.extend((child, depth + 1) for child in ast.iter_child_nodes(node))

    def run(self, *values, fuel=None):
        most = WIDE_FUEL if self.name in WIDE else FUEL
        fuel = most if fuel is None else fuel
        check(len(values) == len(NAMES[self.name]) and 0 < fuel <= most)
        def vector(row):
            return tuple(integer(x) for x in _sequence(row))
        inputs = ([tuple(vector(row) for row in _sequence(values[0]))] if self.name == "revise"
                  else [vector(v) for v in values])
        vm = _Machine(dict(zip(NAMES[self.name], inputs)), fuel)
        try:
            action, value = vm.block(self.body)
            check(action == "return" and type(value) is list)
            if self.name in ("encode", "observe"):
                check(1 <= len(value) <= 12)
                value = [integer(v) for v in value]
                maximum = 255 if self.name == "observe" else 1_000_000
                check(all(0 <= v <= maximum for v in value))
            elif self.name == "rank":
                check(len(value) == 1 and type(value[0]) is int and 0 <= value[0] <= 1_000_000)
            elif self.name == "adapt":
                check(len(value) == 1 and type(value[0]) is int and 0 <= value[0] <= 64)
            elif self.name == "sample":
                check(len(value)==1 and type(value[0]) is int and 0<=value[0]<=3)
            elif self.name == "allocate":
                check(len(value)==2 and all(type(n) is int for n in value))
                check(0<=value[0]<=1000000 and 1<=value[1]<=4)
            elif self.name == "project":
                check(1 <= len(value) <= 12 and all(type(v) is int and 0 <= v < 24 for v in value))
            elif self.name in ("study", "reflect"):
                check(1 <= len(value) <= (LIMIT if self.name == "reflect" else 96))
                value = [integer(v) for v in value]
                check(all(abs(v) <= 1_000_000 for v in value))
            elif self.name in ("learn", "recall"):
                check(len(value) <= 6)
                value = [integer(v) for v in value]
            else:
                check(len(value) == 2 and 0 <= integer(value[0]) < len(inputs[0]))
                _text(value[1])
        except Invalid:
            raise
        except (IndexError, ValueError, ArithmeticError, TypeError, KeyError, RecursionError) as exc:
            raise Invalid("invalid calculation") from exc
        return Result(value, fuel - vm.remaining)


class _Machine:
    def __init__(self, env, fuel):
        self.env = env
        self.remaining = fuel

    def spend(self, cost=1):
        self.remaining -= cost
        check(self.remaining >= 0)

    def block(self, statements):
        for stmt in statements:
            self.spend()
            if isinstance(stmt, ast.Return):
                return "return", self.expr(stmt.value)
            if isinstance(stmt, ast.Break):
                return "break", None
            if isinstance(stmt, ast.Continue):
                return "continue", None
            if isinstance(stmt, ast.Assign):
                value = self.expr(stmt.value)
                target = stmt.targets[0]
                if isinstance(target, ast.Subscript):
                    dest = self.env[target.value.id]
                    check(type(dest) is list)
                    dest[integer(self.expr(target.slice))] = integer(value)
                else:
                    self.env[target.id] = value
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Subscript):
                dest = self.env[stmt.target.value.id]
                check(type(dest) is list)
                index = integer(self.expr(stmt.target.slice))
                dest[index] = self.binary(stmt.op, integer(dest[index]), self.expr(stmt.value))
            elif isinstance(stmt, ast.AugAssign):
                key = stmt.target.id
                self.env[key] = self.binary(stmt.op, self.env[key], self.expr(stmt.value))
            elif isinstance(stmt, ast.Expr):
                self.expr(stmt.value)
            elif isinstance(stmt, ast.If):
                signal = self.block(stmt.body if self.expr(stmt.test) else stmt.orelse)
                if signal[0]:
                    return signal
            elif isinstance(stmt, ast.While):
                while self.expr(stmt.test):
                    self.spend()
                    signal = self.block(stmt.body)
                    if signal[0] == "return":
                        return signal
                    if signal[0] == "break":
                        break
                else:
                    signal = self.block(stmt.orelse)
                    if signal[0]:
                        return signal
            elif isinstance(stmt, ast.For):
                for x in tuple(_sequence(self.expr(stmt.iter))):
                    self.spend()
                    self.env[stmt.target.id] = x
                    signal = self.block(stmt.body)
                    if signal[0] == "return":
                        return signal
                    if signal[0] == "break":
                        break
                else:
                    signal = self.block(stmt.orelse)
                    if signal[0]:
                        return signal
            else:
                check(isinstance(stmt, ast.Pass))
        return None, None

    def binary(self, op, a, b):
        if type(a) is str and type(b) is str and isinstance(op, ast.Add):
            return _text(a + b)
        a, b = integer(a), integer(b)
        if isinstance(op, (ast.LShift, ast.RShift)):
            check(0 <= b < 120)
        if isinstance(op, ast.Pow):
            check(0 <= b < 120 and max(a.bit_length() - 1, 0) * b < 120)
        return integer(OPS[type(op)](a, b))

    def expr(self, node):
        self.spend()
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return self.env[node.id]
        if isinstance(node, ast.Subscript):
            if isinstance(node.slice, ast.Slice):
                values = _sequence(self.expr(node.value))
                self.spend(len(values))
                indices = [integer(self.expr(v)) if v is not None else None for v in
                           (node.slice.lower, node.slice.upper, node.slice.step)]
                return values[slice(*indices)]
            return _sequence(self.expr(node.value))[integer(self.expr(node.slice))]
        if isinstance(node, ast.List):
            values = [self.expr(v) for v in node.elts]
            check(all(type(x) in (int, bool, str) for x in values))
            return _sequence(values)
        if isinstance(node, ast.BinOp):
            return self.binary(node.op, self.expr(node.left), self.expr(node.right))
        if isinstance(node, ast.UnaryOp):
            v = self.expr(node.operand)
            if isinstance(node.op, ast.Not):
                return not v
            return integer(-integer(v) if isinstance(node.op, ast.USub) else ~integer(v))
        if isinstance(node, ast.BoolOp):
            for child in node.values:
                result = self.expr(child)
                if bool(result) == isinstance(node.op, ast.Or):
                    break
            return result
        if isinstance(node, ast.Compare):
            a = self.expr(node.left)
            for op, term in zip(node.ops, node.comparators):
                b = self.expr(term)
                if isinstance(op, (ast.In, ast.NotIn)):
                    self.spend(len(_sequence(b)))
                    ok = (integer(a) in b) == isinstance(op, ast.In)
                else:
                    ok = COMPARE[type(op)](integer(a), integer(b))
                if not ok:
                    return False
                a = b
            return True
        if isinstance(node, ast.Call):
            args = [self.expr(child) for child in node.args]
            if isinstance(node.func, ast.Attribute):
                dest = self.env[node.func.value.id]
                check(type(dest) is list and len(dest) < LIMIT and len(args) == 1)
                dest.append(integer(args[0]))
                return None
            name = node.func.id
            if name == "range":
                check(len(args) in (1, 2))
                seq = range(*map(integer, args))
                check(len(seq) <= LIMIT)
                self.spend(len(seq))
                return tuple(seq)
            if name == "count":
                check(len(args) == 2)
                rows, mask = _sequence(args[0]), integer(args[1])
                self.spend(len(rows) // 4)
                return sum(1 for row in rows if integer(row) & mask == mask)
            if name in ("min", "max"):
                check(len(args) == 2)
                return (min if name == "min" else max)(*map(integer, args))
            check(len(args) == 1)
            if name == "len":
                return len(_sequence(args[0]))
            if name == "sorted":
                self.spend(len(_sequence(args[0])) * 4)
                return sorted(map(integer, args[0]))
            if name == "bits":
                return integer(args[0]).bit_count()
            if name == "abs":
                return abs(integer(args[0]))
        raise Invalid("unsupported expression")
