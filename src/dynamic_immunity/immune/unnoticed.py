"""Requests that no rule objected to and that differ from every ordinary request on record.

A built-in rule knows how an injection looks. It does not know that this export was never meant to be combined with that
stage, so such an attack succeeds quietly and even counts as a sample of normal traffic. Here the recorded requests of
clients without good standing are compared with known use of the same page. That is no verdict: a new colleague also tries
a choice nobody used before. It only selects what a model should read (``Defender.patrol``).
"""
from __future__ import annotations

import json
from collections import Counter
from itertools import combinations
from typing import Any

from .verify import capability, example_view

KNOWN = 3       # ordinary requests to a page before anything can be called unusual there
CHOICES = 8     # a parameter with more different values than this is free text or a number
LEAST = 3       # different unusual requests from one client


def _args(view: dict[str, Any]) -> list[tuple[str, str]]:
    return [(name, value) for name, _, value in (str(a).partition("=") for a in view.get("args") or [])]


class Page:
    """How clients in good standing use one page."""

    def __init__(self) -> None:
        self.requests, self.examples = 0, []
        self.values: dict[str, Counter[str]] = {}
        self.pairs: set[frozenset[tuple[str, str]]] = set()

    def learn(self, view: dict[str, Any]) -> None:
        args = _args(view)
        self.requests += 1
        for name, value in args:
            self.values.setdefault(name, Counter())[value] += 1
        self.pairs.update(frozenset(pair) for pair in combinations(sorted(set(args)), 2))
        text = f"{view.get('method', '')} {view.get('target', '')} {view.get('body') or ''}".strip()[:200]
        if len(self.examples) < 8 and text not in self.examples:
            self.examples.append(text)

    def choice(self, name: str) -> bool:
        """Whether people pick this value from a few, as opposed to writing it."""
        seen = self.values.get(name)
        return bool(seen) and len(seen) <= CHOICES and len(seen) < sum(seen.values())

    def differs(self, view: dict[str, Any]) -> list[str]:
        args = _args(view)
        out = [f"{name} is sent more than once" for name, n in Counter(name for name, _ in args).items() if n > 1]
        picked = []
        for name, value in dict.fromkeys(args):
            if name not in self.values:
                out.append(f"{name} is a parameter nobody sends")
            elif self.choice(name):
                if value in self.values[name]:
                    picked.append((name, value))
                else:
                    out.append(f"{name}={value[:60]} is a value nobody uses")
        out += [f"{a[0]}={a[1][:60]} is never used together with {b[0]}={b[1][:60]}"
                for a, b in combinations(sorted(picked), 2) if a[0] != b[0] and frozenset((a, b)) not in self.pairs]
        return out[:6]


def known(engine: Any) -> dict[str, Page]:
    pages: dict[str, Page] = {}
    kept = (example_view("server", k["example"], engine.config["agent"]) for k in engine.store.keeps("server"))
    sent = (json.loads(payload).get("view", {}) for payload, _, vouched in engine.store.corpus_rows("server") if vouched)
    for view in (*(built[1] for built in kept if built), *sent):
        if capability(view):
            pages.setdefault(capability(view), Page()).learn(view)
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
        why = page.differs(view)
        if why:
            one = found.setdefault(row["principal"], {"principal": row["principal"], "rows": [], "why": [], "shapes": set(), "use": []})
            shape = json.dumps([view.get("method"), view.get("target"), view.get("body")])
            if shape not in one["shapes"] and len(one["rows"]) < 40:
                one["shapes"].add(shape)
                one["rows"].append(row)
                one["why"].append(why)
                one["use"] += [text for text in page.examples if text not in one["use"]]
    busy = sorted((one for one in found.values() if len(one["rows"]) >= LEAST
                   and not engine.store.principal(one["principal"])["incident"]), key=lambda one: -len(one["rows"]))
    return [{"principal": one["principal"], "rows": one["rows"], "why": one["why"][:each], "use": one["use"][:12]} for one in busy[:clients]]
