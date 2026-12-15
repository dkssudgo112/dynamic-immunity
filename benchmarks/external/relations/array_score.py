"""Restricted batched integer arithmetic. Never eval or compile model text as Python."""

from __future__ import annotations

import ast
import operator

import numpy as np
from flow_independent import arithmetic, check

from dynamic_immunity.control.relations import compile_pair, split

OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
}
MAX = (1 << 62) - 1


def bound(x):
    return max(abs(int(np.min(x))), abs(int(np.max(x))))


def expression(text):
    # Only called on a pair that has already passed the product language checks.
    body = ast.parse(text).body[0].body
    check(
        all(isinstance(s, ast.Assign) for s in body[:-1])
        and isinstance(body[-1], ast.Return)
    )

    def run(columns):
        names = {}

        def value(node):
            if isinstance(node, ast.Constant):
                check(type(node.value) is int and abs(node.value) <= MAX)
                return np.int64(node.value)
            if isinstance(node, ast.Name):
                return names[node.id]
            if isinstance(node, ast.Subscript):
                return columns[node.slice.value]
            if isinstance(node, ast.UnaryOp):
                check(isinstance(node.op, ast.USub))
                return -value(node.operand)
            if isinstance(node, ast.BinOp):
                a, b = value(node.left), value(node.right)
                if isinstance(node.op, ast.Mult):
                    check(bound(a) * bound(b) <= MAX)
                if isinstance(node.op, ast.FloorDiv):
                    check(int(np.min(b)) > 0)
                result = OPS[type(node.op)](a, b)
                if isinstance(node.op, (ast.Add, ast.Sub)):
                    check(bound(result) <= MAX)
                return result
            if isinstance(node, ast.Compare):
                return OPS[type(node.ops[0])](
                    value(node.left), value(node.comparators[0])
                ).astype(np.int64)
            if isinstance(node, ast.Call):
                check(len(node.args) == (1 if node.func.id == "abs" else 2))
                return {"min": np.minimum, "max": np.maximum, "abs": np.abs}[
                    node.func.id
                ](*(value(a) for a in node.args))
            raise ValueError("unsupported array expression")

        for line in body[:-1]:
            names[line.targets[0].id] = value(line.value)
        answer = np.broadcast_to(value(body[-1].value.elts[0]), columns[0].shape)
        check(
            answer.dtype == np.int64
            and int(answer.min()) >= 0
            and int(answer.max()) <= 1000000
        )
        return answer

    return run


def compile_arrays(source):
    product = compile_pair(source)
    code = split(source)
    return tuple(
        (expression(s), f, arithmetic(s)) for s, f in zip(code, product, strict=True)
    )


def group_index(keys):
    unique, inverse, count = np.unique(keys, return_inverse=True, return_counts=True)
    return unique, inverse, count


class Context:
    def __init__(self, source):
        self.measure, self.rank = compile_arrays(source)
        self.last = -1
        self.cache = [None] * 3

    def score(self, window, columns, groups, crosscheck=True):
        def run(code, values):
            result = code[0](values)
            if crosscheck:
                for i in {0, len(result) - 1, (window * 10007 + 17) % len(result)}:
                    v = tuple(int(a[i]) for a in values)
                    check(int(result[i]) == code[1](v) == code[2](v))
            return result

        measured = run(self.measure, columns)
        ext = [measured]
        prior = []
        for i, (unique, inverse, count) in enumerate(groups):
            mx = np.zeros(len(unique), dtype=np.int64)
            np.maximum.at(mx, inverse, measured)
            avg = np.bincount(inverse, measured).astype(np.int64) // count
            nz = np.minimum(
                np.bincount(inverse[measured > 0], minlength=len(count)), 1_000_000
            )
            ext.extend((mx[inverse], avg[inverse], nz[inverse]))
            prev = np.zeros_like(mx)
            if self.last == window - 1 and self.cache[i] is not None:
                older, peaks = self.cache[i]
                where, old_idx, new_idx = np.intersect1d(
                    older, unique, assume_unique=True, return_indices=True
                )
                check(len(where) == len(new_idx))
                prev[new_idx] = peaks[old_idx]
            prior.append(prev[inverse])
            self.cache[i] = (unique, mx)
        self.last = window
        return run(self.rank, [*columns, *ext, *prior])


def mix(n, window):
    # Ordinal is used for deterministic ties only. No floating point sort keys.
    a = np.arange(n, dtype=np.uint64) + np.uint64((window + 1) << 32)
    a = (a ^ (a >> 30)) * np.uint64(0xBF58476D1CE4E5B9)
    a = (a ^ (a >> 27)) * np.uint64(0x94D049BB133111EB)
    return a ^ (a >> 31)


def pick(score, order, actors, limit=10):
    # Once an account is selected, later rows for it cannot consume a slot.
    n = len(score)
    size = min(n, limit * 3)
    while True:
        if size == n:
            candidates = np.arange(n)
        else:
            lower = np.partition(score, n - size)[n - size]
            candidates = np.flatnonzero(score >= lower)
        selected = []
        seen = set()
        idx = candidates[np.lexsort((order[candidates], -score[candidates]))]
        for j in idx:
            user = int(actors[j])
            if user not in seen:
                selected.append(int(j))
                seen.add(user)
                if len(selected) == limit:
                    break
        if len(selected) >= limit or size == n:
            return selected
        size = min(n, size * 3)
