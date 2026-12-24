"""Requests that no rule objected to and that differ from every ordinary request on record.

A built-in rule knows how an injection looks. It does not know that this export was never meant to be combined with that
stage, so such an attack succeeds quietly and even counts as a sample of normal traffic. Here the recorded requests of
clients without good standing are compared with known use of the same page. That is no verdict: a new colleague also tries
a choice nobody used before. It only selects what a model should read (``Defender.patrol``).
"""
from __future__ import annotations

import json
from collections import Counter
from functools import cached_property
from itertools import chain, combinations, islice
from typing import Any, Iterable

from .verify import capability, example_view

KNOWN = 3       # ordinary requests to a page before anything can be called unusual there
CHOICES = 8     # a parameter with more different values than this is free text or a number
COMBINED = 16   # a request with more choices than this is a long form: which of them go together says little
LEAST = 3       # different unusual requests from one client
LARGER = 1.5    # times the largest answer that a known request to the page got


def answer_size(row: dict[str, Any]) -> int | None:
    """How long the answer to a recorded request was, if that is known. What it said is never kept."""
    status, _, size = str(row.get("outcome") or "").partition(" ")
    if size.isdigit():
        return int(size)
    size = json.loads(row["payload"]).get("answer")
    return size if type(size) is int else None


def arrived(row: dict[str, Any]) -> bool:
    """Whether a recorded request reached the application and was not turned down there."""
    return row["action"] == "allow" and row.get("outcome") != "refused" and not str(row.get("outcome") or "").startswith("4")


def respelled(row: dict[str, Any]) -> list[str]:
    """Parameters of a recorded request that were sent in another spelling than the one on record."""
    return [str(name) for name in json.loads(row["payload"]).get("respelled") or []]


def _args(view: dict[str, Any]) -> list[tuple[str, str]]:
    return [(name, value) for name, _, value in (str(a).partition("=") for a in view.get("args") or [])]


class Page:
    """How clients in good standing use one page."""

    def __init__(self) -> None:
        self.requests, self.examples, self.answers = 0, [], []
        self.values: dict[str, Counter[str]] = {}
        self.written: set[str] = set()      # parameters that people write: their values are not kept
        self.respelled: set[str] = set()    # parameters that ordinary requests also send in another spelling
        self.picked: set[tuple[tuple[str, str], ...]] = set()

    def learn(self, view: dict[str, Any], answer: int | None = None, respelled: Iterable[str] = ()) -> None:
        args = _args(view)
        self.answers += [answer] if answer is not None else []
        self.requests += 1
        self.respelled.update(respelled)
        for name, value in args:
            seen = self.values.setdefault(name, Counter())
            if name not in self.written:
                seen[value] += 1
                if len(seen) > CHOICES:
                    self.written.add(name)
                    seen.clear()
        self.picked.add(tuple(sorted({pair for pair in args if pair[0] not in self.written})))
        text = f"{view.get('method', '')} {view.get('target', '')} {view.get('body') or ''}".strip()[:200]
        if len(self.examples) < 8 and text not in self.examples:
            self.examples.append(text)

    def choice(self, name: str) -> bool:
        """Whether people pick this value from a few, as opposed to writing it."""
        seen = self.values.get(name)
        return bool(seen) and len(seen) < sum(seen.values())

    @cached_property
    def pairs(self) -> set[frozenset[tuple[str, str]]] | None:
        """Choices that were made together, or None if one request makes too many of them."""
        choices = {name for name in self.values if self.choice(name)}
        made = {tuple(pair for pair in one if pair[0] in choices) for one in self.picked}
        if max(map(len, made), default=0) > COMBINED:
            return None
        return {frozenset(two) for one in made for two in combinations(one, 2)}

    @property
    def largest(self) -> int | None:
        return max(self.answers) if len(self.answers) >= KNOWN else None

    def differs(self, view: dict[str, Any], answer: int | None = None, respelled: Iterable[str] = ()) -> list[str]:
        args = _args(view)
        out = [f"the answer had {answer} bytes, the largest answer to a known request had {self.largest}"] \
            if answer and self.largest and answer > self.largest * LARGER else []
        out += [f"{name} is sent more than once" for name, n in Counter(name for name, _ in args).items() if n > 1]
        picked = []
        # Only requests that are on record with the length of their answer also say how they were spelled.
        unlike = {name for name in respelled if name not in self.respelled} if len(self.answers) >= KNOWN else set()
        for name, value in dict.fromkeys(args):
            if name not in self.values:
                out.append(f"{name} is a parameter nobody sends")
            elif self.choice(name):
                if name in unlike:
                    out.append(f"{name} was sent in another spelling and only reads like {value[:60]}")
                elif value in self.values[name]:
                    picked.append((name, value))
                else:
                    out.append(f"{name}={value[:60]} is a value nobody uses")
        if self.pairs is not None:
            out += islice((f"{a[0]}={a[1][:60]} is never used together with {b[0]}={b[1][:60]}"
                           for a, b in combinations(sorted(picked), 2) if a[0] != b[0] and frozenset((a, b)) not in self.pairs), 6)
        return out[:6]


def known(engine: Any) -> dict[str, Page]:
    pages: dict[str, Page] = {}
    kept = (example_view("server", k["example"], engine.config["agent"]) for k in engine.store.keeps("server"))
    sent = (json.loads(payload) for payload, _, vouched in engine.store.corpus_rows("server") if vouched)
    for one in chain(({"view": built[1]} for built in kept if built), sent):
        page = capability(one.get("view", {}))
        if page:
            pages.setdefault(page, Page()).learn(one["view"], one.get("answer"), one.get("respelled") or ())
    return pages


def find(engine: Any, since: float, *, clients: int = 5, each: int = 8) -> list[dict[str, Any]]:
    """Clients whose requests passed and are unusual, the most active first, with those requests as event rows."""
    rows = engine.store.passed_requests(since)
    pages = known(engine) if rows else {}
    found: dict[str, dict[str, Any]] = {}
    for row in rows:
        view = json.loads(row["payload"]).get("view", {})
        page = pages.get(capability(view))
        if page is None or page.requests < KNOWN:
            continue
        why = page.differs(view, answer_size(row), respelled(row))
        if why:
            one = found.setdefault(row["principal"], {"principal": row["principal"], "rows": [], "why": [], "shapes": set(), "use": []})
            # Several spellings of one value look the same on record.
            shape = json.dumps([view.get("method"), view.get("target"), view.get("body"), row["id"] if respelled(row) else ""])
            if shape not in one["shapes"] and len(one["rows"]) < 40:
                one["shapes"].add(shape)
                one["rows"].append(row)
                one["why"].append(why)
                one["use"] += [text for text in page.examples if text not in one["use"]]
    busy = sorted((one for one in found.values() if len(one["rows"]) >= LEAST
                   and not engine.store.principal(one["principal"])["incident"]), key=lambda one: -len(one["rows"]))
    return [{"principal": one["principal"], "rows": one["rows"], "why": one["why"][:each], "use": one["use"][:12]} for one in busy[:clients]]


def largest(engine: Any, rows: list[dict[str, Any]]) -> dict[str, int]:
    """For the pages of some recorded requests: the length of the largest answer to a known ordinary request."""
    asked = {capability(json.loads(row["payload"]).get("view", {})) for row in rows if answer_size(row) is not None}
    return {name: page.largest for name, page in known(engine).items() if name in asked and page.largest} if asked else {}
