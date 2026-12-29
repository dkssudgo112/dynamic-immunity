"""Whose records an application hands out, learned from its answers.

``GET /orders/show?id=4`` looks the same whether the order is the client's own or somebody else's, so no rule about requests can
tell. The answers can. In ordinary work everybody gets records of one office, one customer or one account, their own, and others
get those of another. A field that behaves like this names the owner. An answer that carries the value of *other* people to somebody
who never gets it is withheld, however the request was spelled.

    learning    for each page and each field of its JSON answers: which signed-in client got which value, and how often. Values and
                clients are kept as keyed digests, answers are not kept
    owner       a field in which at least three clients got one value each in nearly all answers, and not all of them the same. Some
                question, asked in the same words, must have got them different values: then the value goes by who asks and not by
                what was asked, as the state in a list of open orders does
    home        the value that a client gets. A client without a history is introduced: the guard asks the application, with the
                client's own credentials, one question that several others asked in the same words and that got each of them their own
    crossing    an answer with the home of others, for a client whose home is another

People who ordinarily get records of several owners, such as administrators, are left alone. ``server.owners.mode`` is "off" (the
default), "observe" (a crossing is reported and passed on) or "enforce". Only the Python proxy reads answers, and only JSON up to
``MOST`` bytes. A page that does not name the owner in its answers cannot be judged this way.
"""
from __future__ import annotations

import json
import threading
import time
from collections import Counter, defaultdict
from typing import Any, Callable

from .immune.web_users import _key, _mac

MOST = 262144           # bytes of an answer that is read
FIELDS, LONG, DEEP = 60, 64, 4      # fields of one answer, characters of a value, levels below the top
SEVERAL = 8             # a client that got more values than this in a field does not have one there
PEOPLE, ANSWERS, AGREE = 3, 8, .8   # what it takes to call a field an owner
OFTEN, CROSSES = 3, .3  # answers that make a home, and the share of others' records from which a client is one who gets them
FRESH, AGAIN = 60.0, 600.0          # seconds until the record is read again, and until a client is introduced again
KEPT = 30 * 86400.0     # an answer counts this long
ROWS, PLENTY = 100_000, 10_000      # the newest that is read of each table, and clients whose introduction is remembered
MIXED, MANY = "*", "!"


def fields(text: str | bytes) -> dict[str, set[str]]:
    """The short values in a JSON answer by where they stand. Places in a list do not count."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    out: dict[str, set[str]] = {}

    def walk(node: Any, path: str, depth: int) -> None:
        if isinstance(node, list):
            for one in node[:500]:
                walk(one, path + "[]", depth)
        elif isinstance(node, dict):
            if depth <= DEEP:
                for key, value in list(node.items())[:FIELDS]:
                    walk(value, "%s.%s" % (path, str(key)[:LONG]), depth + 1)
        elif isinstance(node, (str, int)) and not isinstance(node, bool) and 0 < len(str(node)) <= LONG and (path in out or len(out) < FIELDS):
            out.setdefault(path, set()).add(str(node))
    walk(data, "", 0)
    return out


def name(field: str) -> str:
    return field.rpartition(".")[2].removesuffix("[]").lower()


def identity(view: dict[str, Any]) -> str:
    """Whom the application takes the client for: a digest of the credentials, never the address."""
    headers = view.get("headers") or {}
    return str(headers.get("authorization") or headers.get("cookie") or headers.get("x-api-key") or "")


class Owners:
    def __init__(self, engine: Any) -> None:
        self.engine, self.lock = engine, threading.RLock()
        self.mode = str(((engine.config.get("server") or {}).get("owners") or {}).get("mode", "off"))
        self.key = _key(engine.home) if self.mode != "off" else b""
        self.homes: dict[str, dict[str, str]] = {}          # by client, then by name
        self.owned: dict[str, dict[str, set[str]]] = {}     # by page, then by field: clients who get several owners' records there
        self.belong: dict[str, set[str]] = {}               # every home that somebody has, by name
        self.introduced: dict[tuple[str, str], float] = {}
        self.told: dict[str, dict[str, str]] = {}           # what the application said about a new client
        self.fair: dict[str, list[tuple[str, str]]] = {}
        self.read_at = -FRESH

    def digest(self, *values: str) -> str:
        return _mac(self.key, list(values))[:16]

    # ── learning ──────────────────────────────────────────
    def learn(self, event: Any, found: dict[str, set[str]]) -> None:
        """One answer to an ordinary request."""
        view = event.view
        who, page = self.digest(identity(view)), str(view.get("route", ""))
        now, store = self.engine.clock(), self.engine.store
        query = str(event.sent[0]) if getattr(event, "sent", None) else ""
        ask = view["path"] + ("?" + query if query else "") if view.get("method") == "GET" and "_kept" not in view else ""
        with store.atomic():
            for field, values in found.items():
                value = self.digest(name(field), next(iter(values))) if len(values) == 1 else MIXED
                have = {r["value"] for r in store._all("SELECT value FROM owner_answers WHERE page=? AND field=? AND who=?", (page, field, who))}
                if MANY in have:
                    continue
                if value not in have and len(have) >= SEVERAL:
                    store._run("DELETE FROM owner_answers WHERE page=? AND field=? AND who=?", (page, field, who))
                    value = MANY
                store._run("INSERT INTO owner_answers (page, field, who, value, n, seen) VALUES (?, ?, ?, ?, 1, ?) "
                           "ON CONFLICT(page, field, who, value) DO UPDATE SET n = n + 1, seen = excluded.seen", (page, field, who, value, now))
                if ask and len(ask) <= 300 and value not in (MIXED, MANY):
                    store._run("INSERT INTO owner_asked (target, field, who, value, seen) VALUES (?, ?, ?, ?, ?) "
                               "ON CONFLICT(target, field, who) DO UPDATE SET value = excluded.value, seen = excluded.seen", (ask, field, who, value, now))

    def read(self) -> None:
        """Work out homes and owners from the record, once a minute."""
        now = time.monotonic()
        if now - self.read_at < FRESH:
            return
        by_name: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
        by_page: dict[tuple[str, str], dict[str, Counter[str]]] = defaultdict(lambda: defaultdict(Counter))
        for r in self.engine.store._all("SELECT page, field, who, value, n FROM owner_answers ORDER BY seen DESC LIMIT ?", (ROWS,)):
            by_name[r["who"], name(r["field"])][r["value"]] += r["n"]
            by_page[r["page"], r["field"]][r["who"]][r["value"]] += r["n"]
        homes: dict[str, dict[str, str]] = defaultdict(dict)
        for (who, called), seen in by_name.items():
            # A page that shows everybody's records to everybody says nothing about where anybody belongs.
            single = Counter({value: n for value, n in seen.items() if value not in (MIXED, MANY)})
            value, times = single.most_common(1)[0] if single and MANY not in seen else ("", 0)
            if times >= OFTEN and times >= AGREE * sum(single.values()):
                homes[who][called] = value
        # What the same question got different people says most about where each belongs. A page where people look at anybody's
        # records, one at a time, would hide it otherwise.
        votes: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
        asked = self._asked()
        for (_, field), values in asked.items():
            if len(set(values.values())) > 1:
                for who, value in values.items():
                    votes[who, name(field)][value] += 1
        for (who, called), seen in votes.items():
            value, times = seen.most_common(1)[0]
            if times >= AGREE * sum(seen.values()) and by_name[who, called][value] >= OFTEN:
                homes[who][called] = value
        self.fair = self._fair(homes, asked)
        personal = {name(field) for questions in self.fair.values() for _, field in questions}
        owned: dict[str, dict[str, set[str]]] = defaultdict(dict)
        for (page, field), people in by_page.items():
            called = name(field)
            if called not in personal:
                continue
            at_home = {who: seen[homes[who][called]] for who, seen in people.items() if called in homes.get(who, {})}
            total = sum(sum(people[who].values()) for who in at_home)
            if len(at_home) >= PEOPLE and len({homes[who][called] for who in at_home}) > 1 and total >= ANSWERS and sum(at_home.values()) >= AGREE * total:
                owned[page][field] = {who for who, seen in people.items() if sum(seen.values()) >= OFTEN
                                      and (who not in at_home or at_home[who] < (1 - CROSSES) * sum(seen.values()))}
        for who, known in self.told.items():        # an introduction says more than what a client has asked for since
            homes[who] = {**homes.get(who, {}), **known}
        belong: dict[str, set[str]] = defaultdict(set)
        for known in homes.values():
            for called, value in known.items():
                belong[called].add(value)
        self.homes, self.owned, self.belong, self.read_at = dict(homes), dict(owned), dict(belong), now

    def _asked(self) -> dict[tuple[str, str], dict[str, str]]:
        """What each question got whom, by the words of the question and the field of the answer."""
        asked: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)
        for r in self.engine.store._all("SELECT target, field, who, value FROM owner_asked ORDER BY seen DESC LIMIT ?", (ROWS,)):
            asked[r["target"], r["field"]][r["who"]] = r["value"]
        return asked

    @staticmethod
    def _fair(homes: dict[str, dict[str, str]], asked: dict[tuple[str, str], dict[str, str]]) -> dict[str, list[tuple[str, str]]]:
        """For each name the questions that several clients asked in the same words and that got each of them their own value,
        the best known first. One that got people of different homes the same value speaks against that page, where the value
        goes by the question."""
        good: dict[tuple[str, str], list[tuple[int, int, str, str]]] = defaultdict(list)
        against: Counter[tuple[str, str]] = Counter()
        for (target, field), found in asked.items():
            called = name(field)
            values = {who: value for who, value in found.items() if called in homes.get(who, {})}
            if len({homes[who][called] for who in values}) > 1:
                if all(value == homes[who][called] for who, value in values.items()):
                    good[target.partition("?")[0], field].append((-len(values), len(target), target, field))
                elif len(set(values.values())) == 1:
                    against[target.partition("?")[0], field] += 1
        out: dict[str, list[tuple[int, int, str, str]]] = defaultdict(list)
        for (page, field), rows in good.items():
            if len(rows) >= against[page, field]:
                out[name(field)] += rows
        return {called: [(target, field) for _, _, target, field in sorted(rows)] for called, rows in out.items()}

    # ── judging ───────────────────────────────────────────
    def introduce(self, who: str, called: str, ask: Callable[[str], str | None]) -> None:
        """Let the application say who a new client is: a question that others asked in the same words and got their own from."""
        now = self.engine.clock()
        with self.lock:
            if now - self.introduced.get((who, called), -AGAIN) < AGAIN:
                return
            if len(self.introduced) >= PLENTY:
                self.introduced.clear()
                self.told.clear()
            self.introduced[who, called] = now
            questions = self.fair.get(called, [])[:3]
        for target, field in questions:
            values = fields(ask(target) or "").get(field, set())
            if len(values) == 1:
                with self.lock:
                    self.homes.setdefault(who, {})[called] = self.told.setdefault(who, {})[called] = self.digest(called, next(iter(values)))
                return

    def crossing(self, view: dict[str, Any], found: dict[str, set[str]], ask: Callable[[str], str | None]) -> str:
        """The field that gives somebody else's records away, or an empty string."""
        who = self.digest(identity(view))
        with self.lock:
            self.read()
            here = {field: name(field) for field, several in self.owned.get(str(view.get("route", "")), {}).items() if field in found and who not in several}
        for field, called in here.items():
            values = {self.digest(called, value) for value in found[field]}
            with self.lock:
                others = values & self.belong.get(called, set())
                home = self.homes.get(who, {}).get(called)
            if others and home is None:
                # The application may take its time to answer, and other clients do not wait for that.
                self.introduce(who, called, ask)
                with self.lock:
                    home = self.homes.get(who, {}).get(called)
            if home and others - {home}:
                return field
        return ""

    def judge(self, event: Any, ordinary: bool, text: bytes, ask: Callable[[str], str | None]) -> str:
        """What to do with an answer: "" to pass it on, else why it is withheld. In observe mode a crossing is only reported."""
        if self.mode == "off" or not identity(event.view):
            return ""
        found = fields(text)
        if not found:
            return ""
        field = self.crossing(event.view, found, ask)
        if not field:
            if ordinary:
                self.learn(event, found)
            return ""
        from . import notify, weak_spots
        why = "the answer holds records of another %s than the client's own" % name(field)
        weak_spots.crossed(self.engine, event, why, len(text))
        notify.emit(self.engine.home, "owner-crossing", {"page": event.view.get("route", ""), "why": why, "withheld": self.mode == "enforce",
                                                         "principal": event.principals[0]})
        return why if self.mode == "enforce" else ""


def prune(engine: Any) -> None:
    """Forget what nobody was answered for a month."""
    for table in ("owner_answers", "owner_asked"):
        engine.store._run("DELETE FROM %s WHERE seen < ?" % table, (engine.clock() - KEPT,))


def summary(engine: Any) -> list[dict[str, Any]]:
    """The pages that hand out owned records, for the operator."""
    owners = Owners(engine)
    owners.read()
    return [{"page": page, "field": field.lstrip("."), "clients who get several": len(several)} for page, found in sorted(owners.owned.items())
            for field, several in found.items()]
