"""A generated adapter is a data-only program, followed by independently checked identity binding."""
from __future__ import annotations

import ast
from functools import lru_cache
from itertools import combinations

from ..control import adapters
from ..control.model import HEX, canonical, exact, parse, require
from ..defender import authors
from ..immune.program import Invalid, Program
from . import discovery as d

INSTRUCTIONS = """Write a small operation adapter in a data-only subset of Python.
Input is an anonymous table of integer fields and the correct operation number per row.
Each record looks like {"fields":{"0":2,"1":1},"answer":3}. String keys mean ZERO-BASED indices,
so this exact row has fields[0] == 2 and fields[1] == 1. Never index any other variable.
Look at answers_by_field to find the columns which discriminate the answers. For a combined key
match all components of the key on each branch. Check every example, including rare outputs.
Return only JSON with one string key "code" containing the source for def adapt(fields):
Use positive integer values for observed categories. A zero means unknown.
Infer the simplest combination of columns that determines the operation.
Ignore unrelated columns. Use only if, and, or, ==, integer constants, fields[i], return [integer].
Return [0] for an unrecognized operation pattern. No comments, type annotations or imports.
Never infer a permission or an incident. Only decode the operation number. No other output."""


@lru_cache(maxsize=64)
def compile_adapter(code):
    require(type(code) is str and len(code) <= 3000, "invalid adapter program")
    return Program(code, "adapt")


def _invoke(program, vector, size):
    value = program.run(vector, fuel=2048).value[0]
    require(1 <= value <= size, "operation unknown or outside the registration")
    return value


def _factored(keys, values):
    """Share common prefix tests across decoder branches, preserving unknown cases."""
    lines = ["def adapt(fields):"]

    def branch(partial):
        offset = len(partial)
        indent = "    " * (offset + 1)
        if offset == len(keys):
            lines.append(f"{indent}return [{values[partial]}]")
            return
        for v in sorted({vs[offset] for vs in values if vs[:offset] == partial}):
            lines.append(f"{indent}if fields[{keys[offset]}] == {v}:")
            branch((*partial, v))
        lines.append(f"{indent}return [0]")

    branch(())
    return "\n".join(lines)


def _local(table, *, factor=False):
    """Minimal functional key. Generate executable branches for combinations missing from the catalog."""
    width = len(table[0][0])
    for n in range(1, min(4, width) + 1):
        for keys in combinations(range(width), n):
            values = {}
            for row, answer in table:
                chosen = tuple(row[i] for i in keys)
                if values.setdefault(chosen, answer) != answer:
                    break
            else:
                if len(values) > 32:
                    continue
                if factor and len(keys) > 1:
                    return _factored(keys, values)
                lines = ["def adapt(fields):"]
                for valueset, answer in sorted(values.items()):
                    test = " and ".join(f"fields[{k}] == {v}" for k, v in zip(keys, valueset))
                    lines.extend([f"    if {test}:", f"        return [{answer}]"])
                return "\n".join(lines + ["    return [0]"])
    raise Invalid("no unambiguous local decoder")


def fit(spec, rows, provider=None, *, attempts=2, previous=None, factor=False):
    shape = d.schema(spec, rows)
    targets = d.contract(spec)["targets"]
    require({r["target"] for r in rows} == set(targets), "incomplete training scope")
    if shape["format"] != "generated":
        lookup = {}
        for r in rows:
            marker = d.built_in(r["event"], shape["format"])[2]
            lookup[marker] = targets.index(r["target"]) + 1
        require(len(lookup) <= 64)
        return dict(shape, lookup=lookup, code="", author="builtin"), 0

    table = sorted({(tuple(d.vector(shape, r["event"])), targets.index(r["target"]) + 1) for r in rows})
    require(len({v for v, _ in table}) == len(table) <= 128, "ambiguous or oversized operation table")
    if previous and previous["format"] == "generated" and previous["columns"] == shape["columns"]:
        old = compile_adapter(previous["code"])
        try:
            if all(_invoke(old, v, len(targets)) == answer for v, answer in table):
                return dict(shape, lookup={}, code=previous["code"], author=previous["author"]), 0
        except ValueError:
            pass

    require(1 <= attempts <= 3, "invalid attempt count")
    width = len(shape["columns"])
    # Supply evidence of invariance without exposing a single product field or literal.
    stable = [i for i in range(width)
              if all(len({v[i] for v, a in table if a == tag}) == 1 for tag in {a for _, a in table})]
    summary = {i: {x: sorted({a for v, a in table if v[i] == x}) for x in sorted({v[i] for v, _ in table})}
               for i in range(width)}
    payload = {"rows": [{"fields": dict(enumerate(v)), "answer": answer} for v, answer in table],
               "answers_by_field": summary, "columns": width, "operations": len(targets),
               "prefer_fields_constant_within_each_answer": stable}
    for number in range(attempts if provider else 1):
        if provider:
            if number and isinstance(provider, authors.Route):
                provider.retry()
            text = provider.complete(INSTRUCTIONS, canonical(payload).decode(), role="adapter", timeout=60)
        try:
            if provider:
                packet = parse(text.encode(), 8192)
                exact(packet, ("code",))
                code = packet["code"]
            else:
                code = _local(table, factor=factor)
            compile_adapter(code)
            # Strip comments, including any untrusted text accompanying an otherwise valid program.
            code = ast.unparse(ast.parse(code))
            program = compile_adapter(code)
            errors = [index for index, (v, answer) in enumerate(table)
                      if program.run(v, fuel=2048).value != [answer]]
            if errors:
                payload["wrong_training_rows"] = errors
                payload["failed_decoder"] = code
                continue
            # An empty record must not map to a valid operation.
            require(program.run([0] * len(shape["columns"]), fuel=2048).value == [0])
            author = provider.name if provider else "local"
            require(author in ("local", *authors.NAMES), "unknown adapter writer")
            count = len(provider.attempts) if isinstance(provider, authors.Route) else number + 1 if provider else 0
            return dict(shape, lookup={}, code=code, author=author), count
        except (ValueError, TypeError, OverflowError, SyntaxError, RecursionError, AttributeError):
            payload["retry"] = "Invalid program or unsupported operation. Follow the grammar, unknown returns [0]."
    raise Invalid("adapter writer failed training checks")


def validate(mapping, profile):
    kind = mapping["format"]
    review = kind == "generated" and "reviewer" in profile
    fields = ("format", "actor", "time", "columns", "lookup", "code", "author")
    exact(mapping, (*fields, "review") if review else fields)
    require(type(mapping["columns"]) is list and len(mapping["columns"]) <= d.MAX_COLUMNS)
    columns = set()
    for col in mapping["columns"]:
        exact(col, ("path", "values"))
        d.pointer(col["path"])
        require(not d.PRIVATE.search(col["path"]) and col["path"] not in columns)
        columns.add(col["path"])
        values = col["values"]
        require(type(values) is list and 1 <= len(values) <= d.MAX_VALUES and values == sorted(set(values))
                and all(HEX.fullmatch(v) for v in values))
    if kind == "generated":
        d.pointer(mapping["actor"])
        path, milliseconds = mapping["time"]
        d.pointer(path)
        require(type(milliseconds) is bool and mapping["actor"] != path and columns
                and not columns.intersection((mapping["actor"], path)))
        require(mapping["author"] in ("local", *authors.NAMES) and mapping["lookup"] == {})
        program = compile_adapter(mapping["code"])
        require(program.run([0] * len(columns), fuel=2048).value == [0], "decoder accepts an empty operation")
        if review:
            peer = mapping["review"]
            exact(peer, ("author", "code"))
            require(mapping["author"] != peer["author"] == profile["reviewer"], "second author required")
            require(compile_adapter(peer["code"]).run([0] * len(columns), fuel=2048).value == [0])
    else:
        require(kind in adapters.FORMATS and adapters.FORMATS[kind][0] in ("", profile["domain"]))
        require(mapping["author"] == "builtin" and mapping["code"] == "" and mapping["actor"] == ""
                and mapping["time"] == ["", False])
        lut = mapping["lookup"]
        require(isinstance(lut, dict) and 1 <= len(lut) <= 64 and all(
            HEX.fullmatch(k) and type(v) is int and 1 <= v <= len(profile["targets"]) for k, v in lut.items()))


def compare(mapping, targets, rows):
    """Replay the second author's frozen solution offline. No reference code or holdout in its prompt."""
    if "review" in mapping:
        program = compile_adapter(mapping["review"]["code"])
        for row in rows:
            op = _invoke(program, d.vector(mapping, row["event"]), len(targets))
            require(targets[op - 1] == row["target"], "second author failed independent replay")


def decode(mapping, targets, record):
    fields = d.vector(mapping, record)
    if mapping["format"] == "generated":
        who = d.get(record, mapping["actor"])
        require(type(who) in (str, int))
        path, ms = mapping["time"]
        at = adapters._time(d.get(record, path), ms)
        op = _invoke(compile_adapter(mapping["code"]), fields, len(targets))
        if "review" in mapping:
            other = _invoke(compile_adapter(mapping["review"]["code"]), fields, len(targets))
            require(other == op, "independent decoders disagree")
        actor = str(who)
    else:
        actor, at, key = d.built_in(record, mapping["format"])
        op = mapping["lookup"].get(key)
        require(op is not None, "unknown operation")
    require(actor and actor.isprintable() and actor.strip() == actor and len(actor) <= 128)
    return {"target": targets[op - 1], "actor": actor, "time": at, "fields": fields}
