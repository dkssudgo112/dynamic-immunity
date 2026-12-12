#!/usr/bin/env python3
"""Put rules to ``dynamic_immunity.rules`` and to ``immunity-edge match``, and compare.

    PYTHONPATH=src python3.14 edge/tools/fuzz_rules.py --part trees --comparisons 2000000

Parts:

* ``trees``: random match trees (every operator, nesting, ``not``, malformed nodes, values of every
  JSON type on both sides, the server view's field names and dotted paths) on random views.
  ``rules._eval`` answers or raises; the evaluator must give the same answer or say "unportable",
  must not answer where Python raises, and must not say Python raises where it does not. One case in
  eight is also put to ``Rule.matches``, which must do what ``_eval`` does.
* ``index``: random rule sets and views. The evaluator's candidates must be ascending and contain
  every rule that matches; how often they are exactly ``RuleIndex.candidates`` is reported.
* ``dicts``: tests on the text of a dict of several keys. A JSON value of the evaluator does not keep
  the order of the keys (unless serde_json is built with ``preserve_order``), so it answers only what
  is the same in every order, and that must be what Python answers for the order it has.
* ``str``, ``float``, ``glob``: the parts on their own: ``str(value)``, ``float(text)`` and
  ``fnmatch.fnmatchcase``.

One Python process and one evaluator process a batch. Exit status 1 if anything is wrong.
"""

import argparse
import collections
import fnmatch
import json
import math
import multiprocessing
import os
import random
import struct
import subprocess
import sys
import time
import warnings
from pathlib import Path

from dynamic_immunity import rules

BINARY = Path(__file__).resolve().parents[1] / "target" / "release" / "immunity-edge"
ORDERED = None      # whether the evaluator's JSON keeps the order of keys; asked of it once

FIELDS = ["method", "path", "path_clean", "path_template", "route", "query", "target", "body", "ua", "host", "content_type",
          "param_names", "args", "length", "has_null", "ip", "headers", "headers.user-agent", "headers.accept", "headers.host",
          "headers.x-missing", "headers.cookie.x", "missing", "", "a..b", "length.x", "nested", "nested.a", "nested.a.b", "odd",
          "labels", "signal", "tool", "mcp_tool", "_rate", "_rate.minute"]
TEXTS = ["GET", "POST", "get", "TRACE", "/", "/api/search", "/shop/42", "/shop/{n}", "/api/export", "q=red+shoes&page=2",
         "page", "q", "sort", "sort=price", "q=red shoes", "tab=a b c", "shop.example", "Shop.Example:8443", "mozilla/5.0 (x11)",
         "sqlmap/1.8", "curl/8.9.1", "text/html", "application/json", "", " ", "0", "1", "7", "42", "False", "True", "None",
         "203.0.113.7", "=", "red", "price", "union select", "한글 검색", "café", "it's", 'say "hi"', "a\nb", "a\\b", "\t",
         "1.5", " 2 ", "1_0", "1e3", "inf", "nan", "-0", "٣", "0x10", "{}", "[]", "{'a': 1}", "['x']", "*/*", "a,b", ", ", "': '"]
NUMBERS = [0, 1, -1, 7, 42, 10, 100, 2**31, 2**53, 2**63 - 1, 2**63, 2**64 - 1, 2**64, -2**63, -2**63 - 1, 10**22, 10**30,
           0.0, -0.0, 0.5, 1.5, -2.5, 1e15, 1e16, 1e22, 1e-5, 1e-7, 0.1, 1e300, 5e-324, 123456789012345678.0, 2.0**63, 2.0**64,
           -2.0**63, 1e19, 3.0, 100.0]
PATTERNS = [r"^/api/", r"/shop/\d+$", r"(?i)MOZILLA", r"q=\w+ \w+", r"page=[1-3]\b", r"sort=(?:price|name)", r"^$", r"\.js$",
            r"[a-f0-9]{8}", r"(?:red|sale)\s+shoes", r"^[^?]+$", r"(?s)^.{0,3}$", r"\bred\b", r"[]x-]", r"a{2,}|e{2}",
            r"\x2fapi\/", r"(?P<n>\d+)/settings", r"\bunion\s+(?:all\s+)?select\b", r"한글", r"\w+", r"\d", r"\s", r"sqlmap",
            r"^\{", r"'user-agent': '\w+", r"page=(?!1\b)\d+", r"(?<=q=)\w+", r"\B", r"$", r"(?m)^b", r"café", r"a++b",
            r"(?>a|ab)c", r"(", r"a**", r"[z-a]", r"(a)\1", r"(?P<n>a)(?(n)b)", r"\N{DASH}", r"(?i)ΣΊΣΥΦΟΣ", r"(?a)\w+\b",
            "", "None", "7", "\\", "*", "True|False", r"\d+\.\d+", r"e\+"]
GLOBS = ["*", "?", "", "/api/*", "*.js", "*page=1*", "[a-z]*", "[!a-z]*", "GET", "*[", "[]", "[!]", "[b-a]", "/shop/[0-9][0-9]",
         "*sqlmap*", "[a-", "*{*", "*'*", "??T", "[--z]*", "*한*", "[]-a]*", "[a\\]*", "*\n*", "[!\n]*"]
OPS = ["eq", "eq", "eq", "ne", "in", "contains", "contains", "startswith", "endswith", "regex", "regex", "glob", "gt", "ge", "lt",
       "le", "exists", "has", "has_any", "has_all"]


def scalar(rng):
    roll = rng.random()
    if roll < 0.55:
        return rng.choice(TEXTS)
    if roll < 0.8:
        return rng.choice(NUMBERS)
    if roll < 0.9:
        return rng.choice((True, False))
    if roll < 0.95:
        return None
    return "".join(rng.choice("ab01 ./=_-'\"\\\n\t\x00\x7f\x85\xa0é한́‍ \U0001f600{}[],:") for _ in range(rng.randrange(0, 6)))


def value(rng, depth=0):
    roll = rng.random()
    if depth >= 3 or roll < 0.72:
        return scalar(rng)
    if roll < 0.87:
        return [value(rng, depth + 1) for _ in range(rng.choice((0, 1, 1, 2, 3)))]
    return {(rng.choice(TEXTS) if rng.random() < 0.7 else str(scalar(rng))): value(rng, depth + 1)
            for _ in range(rng.choice((0, 1, 1, 1, 2, 3)))}


def make_view(rng):
    path = rng.choice(("/", "/api/search", "/shop/42", "/api/export", "/한글/검색"))
    query = rng.choice(("", "q=red shoes&page=2", "sort=price", "tab=a b c&n=7", "q=union select"))
    args = [part for part in query.split("&") if part]
    headers = {"host": rng.choice(("shop.example", "Shop.Example:8443")), "user-agent": rng.choice(("mozilla/5.0 (x11)", "sqlmap/1.8", "curl/8.9.1")),
               "accept": "*/*", "x-odd": "café"}
    for name in rng.sample(sorted(headers), rng.choice((0, 0, 1, 2, 3, 3))):
        del headers[name]
    if rng.random() < 0.3:
        headers = dict(sorted(headers.items(), key=lambda _: rng.random()))
    view = {
        "method": rng.choice(("GET", "GET", "POST", "get", "TRACE")), "path": path, "path_clean": path,
        "path_template": path.replace("42", "{n}"), "route": path.replace("42", "{n}"), "query": query,
        "target": path + ("?" + query if query else ""), "body": rng.choice(("", "", "a=1&b=2", "union select", "한글 본문\n", "1.5")),
        "ua": headers.get("user-agent", ""), "host": headers.get("host", "").lower(), "content_type": rng.choice(("", "text/html")),
        "param_names": [part.split("=")[0] for part in args], "args": args, "length": rng.choice((0, 0, 7, 42)),
        "has_null": rng.random() < 0.2, "ip": "203.0.113.7", "headers": headers, "labels": [],
    }
    # Whatever else a view may hold.
    for _ in range(rng.choice((0, 0, 1, 2, 3))):
        view[rng.choice(FIELDS).split(".")[0]] = value(rng)
    if rng.random() < 0.3:
        view["nested"] = {"a": rng.choice(({"b": value(rng)}, value(rng), None))}
    if rng.random() < 0.3:
        view["odd"] = [value(rng) for _ in range(rng.randrange(0, 4))]
    for name in rng.sample(sorted(view), rng.choice((0, 0, 0, 1, 2))):
        del view[name]
    roll = rng.random()
    if roll < 0.01:
        return rng.choice((None, [], "text", 5))
    return view


def leaf(rng):
    op = rng.choice(OPS)
    name = rng.choice(FIELDS)
    if op in ("in", "has_any", "has_all"):
        expected = [value(rng, 2) for _ in range(rng.choice((0, 1, 2, 2, 3)))] if rng.random() < 0.85 else value(rng)
    elif op == "regex":
        expected = rng.choice(PATTERNS) if rng.random() < 0.93 else value(rng)
    elif op == "glob":
        expected = rng.choice(GLOBS) if rng.random() < 0.9 else value(rng)
    elif op == "exists":
        expected = rng.choice((True, False, None, 0, 1, "", "x", [], [0], {}, 0.0, -0.0))
    elif op in ("gt", "ge", "lt", "le"):
        expected = rng.choice(NUMBERS + [" 7 ", "1_0", "x", None, True, [], "inf", "nan", "٣"])
    else:
        expected = value(rng)
    node = {"field": name, "op": op, "value": expected}
    roll = rng.random()
    if op == "eq" and roll < 0.3:
        del node["op"]
    elif roll < 0.02:
        del node["value"]
    elif roll < 0.03:
        del node["field"]
    elif roll < 0.04:
        node["field"] = rng.choice((5, None, ["method"], {}))
    elif roll < 0.05:
        node["op"] = rng.choice((None, 5, "like", ["eq"], {"eq": 1}, "", "EQ"))
    return node


def tree(rng, depth=0):
    roll = rng.random()
    if depth < 4 and roll < 0.18:
        return {"all": [tree(rng, depth + 1) for _ in range(rng.choice((0, 1, 2, 2, 3)))]}
    if depth < 4 and roll < 0.36:
        return {"any": [tree(rng, depth + 1) for _ in range(rng.choice((0, 1, 2, 2, 3)))]}
    if depth < 4 and roll < 0.46:
        return {"not": tree(rng, depth + 1)}
    if roll < 0.475:
        # Not what a tree should be.
        return rng.choice((5, None, "all", ["all"], [], {}, {"all": 5}, {"any": None}, {"all": ""}, {"any": ""}, {"all": {}},
                           {"any": {"field": "method"}}, {"all": "x"}, {"not": 3}, {"all": [], "any": [3]}, True, "xallx",
                           {"all": [{"field": "method", "value": "GET"}], "field": 7}, {"any": [], "not": 3}, 1.5))
    return leaf(rng)


def ask(lines):
    done = subprocess.run([str(BINARY), "match"], input=("\n".join(lines) + "\n").encode("utf-8"), capture_output=True)
    if done.returncode != 0:
        raise RuntimeError(f"the evaluator ended with {done.returncode}: {done.stderr.decode('utf-8', 'replace')[-500:]}")
    answers = done.stdout.decode("utf-8").split("\n")[:-1]
    if len(answers) != len(lines):
        raise RuntimeError(f"{len(lines)} lines asked, {len(answers)} answered")
    return [json.loads(line) for line in answers]


def reference(match, view):
    """What ``_eval`` does: the answer, or the name of what it raises."""
    try:
        return bool(rules._eval(match, view))
    except RecursionError:
        raise
    except Exception as error:
        return type(error).__name__


def part_trees(rng, count, views_each):
    tally, reasons, wrong = collections.Counter(), collections.Counter(), []
    cases, lines = [], []
    for _ in range(count):
        # Both sides see what JSON carries: lists for tuples, text for keys.
        match = json.loads(json.dumps(tree(rng)))
        views = [json.loads(json.dumps(make_view(rng))) for _ in range(views_each)]
        cases.append((match, views))
        lines.append(json.dumps({"match": match, "views": views}))
    for (match, views), answer in zip(cases, ask(lines)):
        compiled = rules.Rule(id="r", title="t", match=match) if isinstance(match, dict) else None
        for at, (view, got) in enumerate(zip(views, answer["results"])):
            want = reference(match, view)
            tally["comparisons"] += 1
            if compiled is not None and at % 8 == 0:
                try:
                    again = bool(compiled.matches(view))
                except Exception as error:
                    again = type(error).__name__
                tally["also Rule.matches"] += 1
                if again != want:
                    wrong.append(f"Rule.matches gives {again} and _eval {want} for {json.dumps(match)} on {json.dumps(view)}")
            if isinstance(got, dict):
                why = got["unportable"]
                if why == "internal error":
                    wrong.append(f"the evaluator failed on {json.dumps(match)} with {json.dumps(view)}")
                says_raises = why.startswith("python raises")
                if isinstance(want, str):
                    tally["python raises"] += 1
                    tally["python raises, said so" if says_raises else "python raises, said unportable"] += 1
                    if not says_raises:
                        reasons["python raises; evaluator: " + why[:70]] += 1
                elif says_raises:
                    wrong.append(f"the evaluator says {why!r}; Python answers {want} for {json.dumps(match)} on {json.dumps(view)}")
                else:
                    tally["unportable"] += 1
                    reasons[("the pattern " + why.split(" uses ", 1)[1] if why.startswith("the pattern ") and " uses " in why else why)[:110]] += 1
                continue
            if isinstance(want, str):
                wrong.append(f"Python raises {want}; the evaluator answers {got} for {json.dumps(match)} on {json.dumps(view)}")
                continue
            tally["answered"] += 1
            tally["true" if want else "false"] += 1
            if got != want:
                wrong.append(f"Python {want}, the evaluator {got} for {json.dumps(match)} on {json.dumps(view)}")
    return tally, wrong, reasons


def index_tree(rng):
    """A tree of the kind the index keeps by a value, most of the time."""
    def pinned():
        name = rng.choice(("route", "path_template", "path_clean", "path", "method", "host", "tool", "signal", "args", "param_names",
                           "length", "headers.host", "odd", "nested.a", "zz"))
        op = rng.choice(("eq", "eq", "eq", "in", "has", "has_any", "has_all", "ne", "contains"))
        pool = ["/", "/api/search", "/shop/42", "/shop/{n}", "/api/export", "GET", "POST", "shop.example", "q=red shoes", "page",
                "q", "sort=price", "0", 0, 7, "7", True, None, 1.5, ["x"], {"a": 1}]
        if rng.random() < 0.02:
            pool = [1e22, -0.0, {"b": 1, "a": 2}, 2**70, [1, -0.0]]     # values whose text the evaluator does not know
        expected = rng.sample(pool, rng.choice((0, 1, 2, 3))) if op in ("in", "has_any", "has_all") and rng.random() < 0.9 else rng.choice(pool)
        node = {"field": name, "op": op, "value": expected}
        if op == "eq" and rng.random() < 0.4:
            del node["op"]
        return node
    roll = rng.random()
    if roll < 0.35:
        return pinned()
    if roll < 0.8:
        return {"all": [pinned() if rng.random() < 0.6 else tree(rng, 3) for _ in range(rng.choice((1, 2, 2, 3)))]}
    return tree(rng, 2)


def unknown_text(item):
    """Whether the evaluator cannot know ``str(item)``: see edge/src/pyrepr.rs."""
    if isinstance(item, bool) or item is None or isinstance(item, str):
        return False
    if isinstance(item, int):
        return not -2**63 <= item < 2**64
    if isinstance(item, float):
        return (item == 0 and math.copysign(1, item) < 0) or item >= 2.0**64 or item <= -2.0**63
    if isinstance(item, list):
        return any(unknown_text(inner) for inner in item)
    return (len(item) > 1 and not ORDERED) or any(unknown_text(inner) for inner in item.values())


def part_index(rng, count, views_each):
    tally, reasons, wrong = collections.Counter(), collections.Counter(), []
    cases, lines = [], []
    for _ in range(count):
        trees = [json.loads(json.dumps(index_tree(rng))) for _ in range(rng.randrange(0, 40))]
        views = [json.loads(json.dumps(make_view(rng))) for _ in range(views_each)]
        cases.append((trees, views))
        lines.append(json.dumps({"candidates": trees, "views": views}))
    for (trees, views), answer in zip(cases, ask(lines)):
        index = rules.RuleIndex([rules.Rule(id=str(at), title="t", match=match) for at, match in enumerate(trees)])
        for view, got in zip(views, answer["results"]):
            tally["comparisons"] += 1
            tally["rules"] += len(trees)
            if got != sorted(set(got)):
                wrong.append(f"candidates not ascending: {got}")
            matching = [at for at, match in enumerate(trees) if reference(match, view) is True]
            tally["rules that match"] += len(matching)
            tally["candidates"] += len(got)
            if not set(matching) <= set(got):
                wrong.append(f"candidates {got} leave out a rule of {matching} for {json.dumps(trees)} on {json.dumps(view)}")
            python = [int(rule.id) for rule in index.candidates(view if isinstance(view, dict) else {})] if isinstance(view, dict) else None
            if python is None:
                continue
            if got == python:
                tally["same as RuleIndex.candidates"] += 1
            elif set(python) <= set(got):
                tally["more than RuleIndex.candidates"] += 1
                # Only where a text is not known: in the value the rule is kept under, or in the
                # view's field of that name.
                for extra in sorted(set(got) - set(python)):
                    match = trees[extra]
                    name = rules.index_key(match)[0]
                    tests = match["all"] if "all" in match else [match]
                    mine = [node.get("value") for node in tests if isinstance(node, dict) and node.get("field") == name]
                    actual = rules.lookup(view, name)
                    seen = actual if isinstance(actual, list) else [actual]
                    if not any(unknown_text(item) for item in mine) and not any(unknown_text(item) for item in seen):
                        wrong.append(f"rule {extra} is a candidate and not one of RuleIndex.candidates {python}, without a reason: "
                                     f"{json.dumps(match)} on {json.dumps(view)}")
                        break
            else:
                tally["other than RuleIndex.candidates"] += 1
                if not set(matching) <= set(python):
                    wrong.append(f"RuleIndex.candidates {python} itself leaves out a rule of {matching}: {json.dumps(trees)} on {json.dumps(view)}")
    return tally, wrong, reasons


def part_dicts(rng, count, views_each):
    """Tests on the text of a dict, with what is looked for cut from the text itself.

    Where the evaluator does not know the order of the keys it may only answer what holds in every
    order; here it is held to the order Python has.
    """
    tally, reasons, wrong = collections.Counter(), collections.Counter(), []
    words = ["a", "b", "host", "x-id", "it's", "", "k", "user-agent", "*/*", "sqlmap", "a, b", "': '", "{", "}", "'", ", "]

    def item(depth=0):
        roll = rng.random()
        if roll < 0.6 or depth > 1:
            return rng.choice(words + [0, 7, None, True, 1.5, "x" * rng.randrange(0, 4)])
        if roll < 0.8:
            return [item(depth + 1) for _ in range(rng.randrange(0, 3))]
        return {rng.choice(words): item(depth + 1) for _ in range(rng.randrange(0, 4))}

    cases, lines = [], []
    for _ in range(count):
        views = []
        for _ in range(views_each):
            content = {rng.choice(words) + str(rng.randrange(3)): item() for _ in range(rng.randrange(0, 6))}
            views.append({"d": content, "l": [content, "x"]} if rng.random() < 0.8 else {"d": [1, content, {"z": content}]})
        text = str(rng.choice(views)["d"])
        op = rng.choice(("contains", "contains", "contains", "startswith", "endswith", "eq", "ne", "in", "regex", "has", "glob", "gt", "exists"))
        cut = sorted((rng.randrange(len(text) + 1), rng.randrange(len(text) + 1)))
        needle = {"startswith": text[:cut[1]], "endswith": text[cut[0]:], "eq": text, "ne": text}.get(op, text[cut[0]:cut[1]][:rng.choice((1, 2, 3, 5, 8, 40))])
        if rng.random() < 0.25:
            at = rng.randrange(len(needle) + 1)
            needle = needle[:at] + rng.choice(("x", "'", ", ", "{", "}", " ")) + needle[at:]
        if op == "regex":
            needle = "".join(c for c in needle if c.isalnum() or c in "' ,:") if rng.random() < 0.8 else "^." + needle.replace("{", "\\{")
        expected = [needle, "zz"] if op == "in" else needle
        match = {"field": rng.choice(("d", "d", "l")), "op": op, "value": expected}
        cases.append((match, views))
        lines.append(json.dumps({"match": match, "views": views}))
    for (match, views), answer in zip(cases, ask(lines)):
        for view, got in zip(views, answer["results"]):
            want = reference(match, view)
            tally["comparisons"] += 1
            if isinstance(got, dict):
                tally["unportable"] += 1
                reasons[got["unportable"][:100]] += 1
                if got["unportable"].startswith("python raises") != isinstance(want, str):
                    wrong.append(f"{got} where Python gives {want}: {json.dumps(match)} on {json.dumps(view)}")
                continue
            tally["answered"] += 1
            tally["true" if want is True else "false"] += 1
            if got != want:
                wrong.append(f"Python {want}, the evaluator {got} for {json.dumps(match)} on {json.dumps(view)}")
    return tally, wrong, reasons


def part_str(rng, count, _):
    tally, reasons, wrong = collections.Counter(), collections.Counter(), []
    values = []
    for _ in range(count):
        roll = rng.random()
        if roll < 0.5:
            item = value(rng)
        elif roll < 0.8:
            # Any float at all, and the ones around the changes of notation.
            item = struct.unpack("<d", struct.pack("<Q", rng.getrandbits(64)))[0]
            kind = rng.random()
            if kind < 0.4:
                item = rng.choice((1, -1)) * rng.random() * 10.0 ** rng.randrange(-8, 24)
            elif kind < 0.7:
                # Few binary digits behind the point: the floats that lie half-way between two
                # shortest decimal candidates, where the last digit is rounded to even.
                item = rng.choice((1, -1)) * rng.getrandbits(rng.choice((40, 47, 49, 50, 51, 52, 53))) / 2.0 ** rng.randrange(0, 12)
            elif kind < 0.75:
                item = 2.0 ** rng.randrange(-80, 80) * rng.choice((1, 3, 5, 7, 9, 15))
            if math.isnan(item) or math.isinf(item):
                item = 1.5
        elif roll < 0.9:
            item = rng.choice((1, -1)) * rng.getrandbits(rng.choice((8, 31, 53, 62, 63, 64, 65, 70)))
        else:
            item = "".join(chr(rng.choice((rng.randrange(0x20, 0x7f), rng.randrange(0, 0x300), rng.randrange(0x300, 0x3100),
                                           rng.randrange(0xe000, 0x30000), rng.randrange(0xd7a0, 0xd800), rng.randrange(0xe0000, 0x110000))))
                           for _ in range(rng.randrange(0, 5)))
            item = [item] if rng.random() < 0.8 else {item: item}
        values.append(json.loads(json.dumps(item)))
    for item, answer in zip(values, ask([json.dumps({"str": item}) for item in values])):
        tally["comparisons"] += 1
        want = str(item)
        if "result" in answer:
            tally["answered"] += 1
            if answer["result"] != want:
                wrong.append(f"str({item!r}) is {want!r}; the evaluator says {answer['result']!r}")
            continue
        tally["unportable"] += 1
        reasons[answer["unportable"][:90]] += 1
        if "one_order" in answer:
            # Some order of the keys gives the text, and every run of it is there.
            if ORDERED or len(answer["one_order"]) != len(want) or not all(run in want for run in answer["runs"]):
                wrong.append(f"str({item!r}) is {want!r}; the evaluator's runs are {answer['runs']!r}")
    return tally, wrong, reasons


def part_float(rng, count, _):
    tally, reasons, wrong = collections.Counter(), collections.Counter(), []
    alphabet = "0123456789" * 3 + "..eE+-__  \t\n" + "infatyINFATY" + "\x0b\x0c\r\x1c\x1f\x00\x7f\x85\xa0 　٣٥１\U0001d7d8x²½"
    texts = []
    for _ in range(count):
        roll = rng.random()
        if roll < 0.35:
            text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 9)))
        elif roll < 0.9:
            # Something close to a number.
            number = struct.unpack("<d", struct.pack("<Q", rng.getrandbits(64)))[0]
            if rng.random() < 0.3:
                number = rng.getrandbits(rng.choice((49, 50, 51, 52, 53))) / 2.0 ** rng.randrange(0, 12)
            text = rng.choice((repr(number), f"{rng.getrandbits(70)}", f"{rng.random():.{rng.randrange(1, 30)}f}", f"{rng.randrange(10**6)}e{rng.randrange(-400, 400)}",
                               f"{rng.getrandbits(64)}.{rng.getrandbits(64)}e-{rng.randrange(30)}", "9" * rng.randrange(1, 400), "0." + "0" * rng.randrange(330) + "1",
                               f"{rng.randrange(10)}e{rng.choice((99999999999999999999, -99999999999999999999, 309, -324, -325, 308))}"))
            if rng.random() < 0.3:
                at = rng.randrange(len(text) + 1)
                text = text[:at] + rng.choice(alphabet) + text[at:]
            if rng.random() < 0.2:
                text = rng.choice((" ", "\n", "\xa0", "　", "+", "-", "")) + text + rng.choice((" ", "\t", "\x85", "", "_"))
        else:
            text = rng.choice(("inf", "-inf", "+inf", "infinity", "INFINITY", "nan", "-nan", "NaN", "iNf", "infinit", "infinityy", " nan ", "n_an", "1_0", "1__0",
                               "_1", "1_", "1_.5", "1._5", "1e_5", "1_e5", "1.5e1_0", ".", "1.", ".5", "+.5e-3", "e5", "1e", "1e+", "--1", "+-1", "0x1p3", "1,5",
                               "١٢٣", "٣.٥", "１．５", "1 2", ""))
        texts.append(text)
    for text, answer in zip(texts, ask([json.dumps({"float": text}) for text in texts])):
        tally["comparisons"] += 1
        try:
            want = repr(float(text))
        except ValueError:
            want = None
        tally["a number" if want is not None else "no number"] += 1
        if answer.get("result", "missing") != want:
            wrong.append(f"float({text!r}) is {want}; the evaluator says {answer}")
    return tally, wrong, reasons


def part_glob(rng, count, texts_each):
    tally, reasons, wrong = collections.Counter(), collections.Counter(), []
    letters = "aabbc-]![^\\*?&~|.x\n한é/"
    cases = []
    for _ in range(count):
        pattern = "".join(rng.choice(("*", "?", "[", "]", "!", "-", "-", "a", "b", "c", "^", "\\", "[!", "[]", "a-c", "c-a", "&&", "~~", "||", "--", ".", "x", "\n", "한",
                                      "é", "/", "[a-c]", "[!a]", "**", "z-a-c")) for _ in range(rng.randrange(0, 9)))
        cases.append((pattern, ["".join(rng.choice(letters) for _ in range(rng.randrange(0, 6))) for _ in range(texts_each)]))
    for (pattern, texts), answer in zip(cases, ask([json.dumps({"glob": pattern, "texts": texts}) for pattern, texts in cases])):
        for text, got in zip(texts, answer["results"]):
            tally["comparisons"] += 1
            try:
                want = fnmatch.fnmatchcase(text, pattern)
            except Exception as error:
                want = type(error).__name__
            if got != want:
                wrong.append(f"fnmatchcase({text!r}, {pattern!r}) is {want}; the evaluator says {got}")
            else:
                tally["true" if want else "false"] += 1
    return tally, wrong, reasons


PARTS = {"trees": (part_trees, 400, 12), "index": (part_index, 150, 8), "dicts": (part_dicts, 800, 6), "str": (part_str, 20000, 1), "float": (part_float, 20000, 1),
         "glob": (part_glob, 1500, 12)}


def batch(job):
    global ORDERED, BINARY
    seed, part, ORDERED, BINARY = job
    warnings.simplefilter("ignore")
    function, count, each = PARTS[part]
    try:
        return function(random.Random(seed), count, each)
    except RuntimeError as error:
        return collections.Counter(), [f"seed {seed}: {error}"], collections.Counter()


def main():
    global ORDERED, BINARY
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--part", choices=sorted(PARTS), default="trees")
    parser.add_argument("--comparisons", type=int, default=100_000)
    parser.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    parser.add_argument("--seed", type=int, default=20261212)
    parser.add_argument("--binary", type=Path, default=BINARY, help="the evaluator to ask (default: the release build)")
    args = parser.parse_args()
    BINARY = args.binary
    if not BINARY.is_file():
        sys.exit(f"{BINARY} is not built: cd edge && cargo build --release")
    about = ask([json.dumps({"about": 1})])[0]
    ORDERED = about["keeps_order"]
    started = time.time()
    total, reasons, wrong = collections.Counter(), collections.Counter(), []
    seeds = iter(range(args.seed, args.seed + 10**9))
    with multiprocessing.Pool(args.jobs) as pool:
        while total["comparisons"] < args.comparisons and len(wrong) < 20:
            for tally, bad, why in pool.imap_unordered(batch, [(next(seeds), args.part, ORDERED, BINARY) for _ in range(args.jobs)]):
                total.update(tally)
                reasons.update(why)
                wrong.extend(bad)
            print(f"  {total['comparisons']:>9} comparisons, {len(wrong)} wrong, {time.time() - started:.0f} s", file=sys.stderr)
    print(f"{args.part}: Python {sys.version.split()[0]}, tables of Python {about['python']}, keys kept in order: {ORDERED}, "
          f"seed {args.seed}, {time.time() - started:.0f} s")
    for name in sorted(total):
        print(f"  {name:<34} {total[name]}")
    if reasons:
        print("unportable, by reason:")
        for why, count in reasons.most_common(30):
            print(f"  {count:>8}  {why}")
    for line in wrong[:30]:
        print("WRONG:", line[:1500])
    print("wrong answers:", len(wrong))
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
