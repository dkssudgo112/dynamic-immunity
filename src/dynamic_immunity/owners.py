"""Whose records an application hands out and what is only for administrators, learned from its answers.

``GET /orders/show?id=4`` looks the same whether the order is the client's own or somebody else's, so no rule about requests can
tell. The answers can. In ordinary work everybody gets records of one office, one customer or one account, their own, and others
get those of another. A field that behaves like this names the owner. An answer that carries the value of *other* people to somebody
who never gets it is withheld, however the request was spelled.

    learning    for each page and each field of its JSON answers: which signed-in client got which value, and how often. Values and
                clients are kept as keyed digests, answers are not kept
    owner       a field in which at least three clients got one value each in nearly all answers, and not all of them the same. Some
                question, asked in the same words, must have got them different values: then the value goes by who asks and not by
                what was asked, as the state in a list of open orders does
                Where an application has no such question, habit says it as well: people open one record after another by number,
                and each of them only ever gets records of one office, their own
    home        the value that a client gets. A client without a history is introduced: the guard asks the application, with the
                client's own credentials, one question that several others asked in the same words and that got each of them their own.
                Where people always name their office (/list?office=north), the guard tries the question without it, with the
                credentials of a few regulars first
    crossing    an answer with the home of others, for a client whose home is another
    records     an answer may name a record and not its owner. If the same question, such as /cases/list, got colleagues of one home
                the same numbers and colleagues of another home other ones, the numbers go by who asks. Somebody of another home who
                gets such a number gets their record. Nothing is made of it where a page about the same kind of record, such as
                /cases/search, ordinarily shows people the numbers of others

The same answers tell who is an administrator: most applications say so in the answer to a question such as /whoami. With that,
three more things show, none of which a rule about one request could know:

    claims      a header that says who the client is, such as x-role: admin, although nobody here ordinarily sends it
    entry       a page that is for administrators by its name and that the application ordinarily gives to nobody else, asked for by
                a client who is known to be none
    rank        an answer to such a client where the application turned everybody else like it away, with a value that the same
                question ordinarily gets administrators only, or that says itself whom it is for ("audience": "admin", "admin_note")

A client that was not here on an earlier day and that belongs to no office of those who were is a stranger. A stranger is kept out of a
page that is for administrators by its name even where everybody else is let in, and where the application never says who is an
administrator, also from an answer that is for them by its own words.

People who ordinarily get records of several owners, such as administrators, are left alone. ``server.owners.mode`` is "off" (the
default), "observe" (a crossing is reported and passed on) or "enforce". Both proxies read answers, and only JSON up to ``MOST``
bytes. A page that names neither the owner nor the record in its answers cannot be judged this way.
"""
from __future__ import annotations

import json
import re
import threading
import time
from collections import Counter, defaultdict
from typing import Any, Callable
from urllib.parse import parse_qsl, unquote_plus

from .events import route_of, unusual_headers
from .immune.web_users import _key, _mac

MOST = 262144           # bytes of an answer that is read
FIELDS, LONG, DEEP, LISTS = 60, 64, 4, 8      # fields of one answer, characters of a value, objects below the top, lists around a value
SEVERAL = 8             # a client that got more values than this in a field does not have one there
PEOPLE, ANSWERS, AGREE = 3, 8, .8   # what it takes to call a field an owner
PAIRS, ALIKE = 10, .95  # different questions by different clients from which habit shows an owner, and the share that has to fit
OFTEN, CROSSES = 3, .3  # answers that make a home, and the share of others' records from which a client is one who gets them
FRESH, AGAIN = 60.0, 600.0          # seconds until the record is read again, and until a client is introduced again
KEPT = 30 * 86400.0     # an answer counts this long
ROWS, PLENTY = 100_000, 10_000      # the newest that is read of each table, and clients whose introduction is remembered
MIXED, MANY, NOBODY = "*", "!", "-"
USE, SENT, TOGETHER = "#", "header:", "~"   # beside the fields: whether a page was served, which headers were sent, all values of a small set
SERVED, TURNED = "served", "turned away"
DAY = "@day"            # the days on which a client was here
NUMBERS = 50            # numbers of records in one answer that are remembered together
SETTLED = 30            # ordinary answers after which a header that nobody sent is a strange one
ROLE = frozenset(("role", "roles", "user_role", "userrole", "usertype", "user_type", "account_type", "accounttype", "access_level", "is_admin", "isadmin", "admin"))
RANK = ("admin", "administrator", "administrators", "superadmin", "superuser", "root", "sysadmin", "true")
OWNER = frozenset(("office", "owner", "owner_id", "tenant", "tenant_id", "department", "dept", "team", "branch", "site", "region", "customer", "customer_id", "client", "client_id",
                   "account", "account_id", "user", "user_id", "username", "org", "org_id", "organization", "organisation", "company", "company_id", "group", "group_id", "store",
                   "shop", "clinic", "school", "location", "assignee", "assigned_to", "author", "created_by", "belongs_to", "member", "member_id"))
AUDIENCE = frozenset(("audience", "visibility", "visible_to", "restricted_to", "intended_for", "access", "clearance", "readers", "recipients", "for"))
RECORD = frozenset(("id", "uuid", "guid", "number", "no", "num", "nr", "ref", "reference", "key", "record"))
_RESERVED = re.compile(r"(?:^|[/_.-])(?:admin|admins|administrator|administrators|administration|superadmin|superuser|sysadmin|backoffice)(?=\Z|[/_.-])")
_CLAIM = re.compile(r"(?:^|[_-])(?:role|roles|admin|user|username|userid|uid|group|groups|identity|principal|permission|permissions|privilege|privileges|office|tenant|account|subject|impersonate|sudo)(?=\Z|[_-])")


def fields(text: str | bytes) -> dict[str, set[str]]:
    """The short values in a JSON answer by where they stand. Places in a list do not count. The edge reads an answer the same way."""
    try:
        data = json.loads((text.decode("utf-8") if isinstance(text, bytes) else text).removeprefix("\ufeff"))
    except (ValueError, RecursionError):
        return {}
    out: dict[str, set[str]] = {}

    def walk(node: Any, path: str, depth: int) -> None:
        if isinstance(node, list):
            for one in node[:500] if path.count("[]") < LISTS else ():
                walk(one, path + "[]", depth)
        elif isinstance(node, dict):
            if depth <= DEEP:
                for key, value in list(node.items())[:FIELDS]:
                    walk(value, "%s.%s" % (path, str(key)[:LONG]), depth + 1)
        elif isinstance(node, bool) and name(path) not in ROLE:
            return
        elif isinstance(node, (str, int)) and 0 < len(str(node)) <= LONG and (path in out or len(out) < FIELDS):
            out.setdefault(path, set()).add(str(node).lower() if isinstance(node, bool) else str(node))
    walk(data, "", 0)
    return out


def words(field: str) -> set[str]:
    """The words a field is called by: admin_note and adminNote are both admin and note."""
    return set(re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", field.rpartition(".")[2].removesuffix("[]")).lower().replace("-", "_").split("_"))


def name(field: str) -> str:
    return field.rpartition(".")[2].removesuffix("[]").lower()


def record(field: str) -> bool:
    """Whether a field says which record it is, such as id, orderId or ticket_no, and not whose."""
    return name(field) not in OWNER and not RECORD.isdisjoint(words(field))


def _kind(page: str) -> str:
    """What the pages about one kind of record have in common: /cases/list and /cases/view are both about cases."""
    return page.strip("/").partition("/")[0]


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
        self.ranks = {called: {self.digest(called, spelled) for word in RANK for spelled in (word, word.upper(), word.capitalize())} for called in ROLE} if self.key else {}
        self.roles: list[tuple[str, str]] = []              # questions whose answer names the client's role
        self.use: dict[str, dict[str, set[str]]] = {}       # by page: who was served there, and who was turned away
        self.headers: set[str] = set()                      # unusual headers that ordinary clients send
        self.answers = 0
        self.lofty: dict[tuple[str, str], set[str]] = {}    # by page and field: values that the same question gets administrators only
        self.labels = {called: {self.digest(called, spelled) for word in RANK[:-1] for spelled in (word, word + "s", word.upper(), word.capitalize())} for called in AUDIENCE} if self.key else {}
        self.labelled: dict[tuple[str, str], set[str]] = {}     # by page and field: who ordinarily gets what says that it is for administrators
        self.regulars: set[str] = set()                     # clients who were here on more than one day
        self.hints: dict[str, list[tuple[str, str]]] = {}   # by name: questions that might get everybody their own, not tried yet
        self.tried: dict[tuple[str, str], set[str]] = {}    # by question and field: whose answer to a hint is on record
        self.vain: Counter[tuple[str, str]] = Counter()     # hints that got a client nothing of its own
        self.spelled: dict[tuple[str, str], frozenset[str]] = {}
        self.records: dict[tuple[str, str], tuple[str, dict[str, str]]] = {}    # by kind of page and field: the name of the home, and whose each number is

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
            self._count(page, USE, who, SERVED, now)
            self._count("", DAY, who, str(int(now // 86400)), now)
            for header in unusual_headers(view):
                self._count("", SENT + header[:LONG], who, SERVED, now)
            if ask and len(ask) <= 300:
                for field, values in found.items():
                    if len(values) <= (NUMBERS if record(field) else SEVERAL):
                        self._asked_for(ask, field + TOGETHER, who, ",".join(sorted(self.digest(name(field), value) for value in values)), now)
            for field, values in found.items():
                value = self.digest(name(field), next(iter(values))) if len(values) == 1 else MIXED
                have = {r["value"] for r in store._all("SELECT value FROM owner_answers WHERE page=? AND field=? AND who=?", (page, field, who))}
                if MANY in have:
                    continue
                if value not in have and len(have) >= SEVERAL:
                    store._run("DELETE FROM owner_answers WHERE page=? AND field=? AND who=?", (page, field, who))
                    value = MANY
                self._count(page, field, who, value, now)
                if ask and len(ask) <= 300 and value not in (MIXED, MANY):
                    self._asked_for(ask, field, who, value, now)

    def _count(self, page: str, field: str, who: str, value: str, now: float) -> None:
        self.engine.store._run("INSERT INTO owner_answers (page, field, who, value, n, seen) VALUES (?, ?, ?, ?, 1, ?) "
                               "ON CONFLICT(page, field, who, value) DO UPDATE SET n = n + 1, seen = excluded.seen", (page, field, who, value, now))

    def _asked_for(self, target: str, field: str, who: str, value: str, now: float) -> None:
        self.engine.store._run("INSERT INTO owner_asked (target, field, who, value, seen) VALUES (?, ?, ?, ?, ?) "
                               "ON CONFLICT(target, field, who) DO UPDATE SET value = excluded.value, seen = excluded.seen", (target, field, who, value, now))

    def turned_away(self, event: Any) -> None:
        """The application itself refused an ordinary request of a signed-in client."""
        if identity(event.view):
            self._count(str(event.view.get("route", "")), USE, self.digest(identity(event.view)), TURNED, self.engine.clock())

    def read(self) -> None:
        """Work out homes and owners from the record, once a minute."""
        now = time.monotonic()
        if now - self.read_at < FRESH:
            return
        by_name: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
        by_page: dict[tuple[str, str], dict[str, Counter[str]]] = defaultdict(lambda: defaultdict(Counter))
        use: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        headers, answers = set(), 0
        days: dict[str, set[str]] = defaultdict(set)
        for r in self.engine.store._all("SELECT page, field, who, value, n FROM owner_answers ORDER BY seen DESC LIMIT ?", (ROWS,)):
            if r["field"] == USE:
                use[r["page"]][r["value"]].add(r["who"])
                answers += r["n"]
                continue
            if r["field"].startswith(SENT):
                headers.add(r["field"][len(SENT):])
                continue
            if r["field"] == DAY:
                days[r["who"]].add(r["value"])
                continue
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
            if not field.endswith(TOGETHER) and len(set(values.values())) > 1:
                for who, value in values.items():
                    votes[who, name(field)][value] += 1
        for (who, called), seen in votes.items():
            value, times = seen.most_common(1)[0]
            if times >= AGREE * sum(seen.values()) and by_name[who, called][value] >= OFTEN:
                homes[who][called] = value
        self.fair = self._fair(homes, {k: v for k, v in asked.items() if not k[1].endswith(TOGETHER)})
        self.use, self.headers, self.answers = {page: dict(found) for page, found in use.items()}, headers, answers
        self.roles = [found[2:] for found in sorted((-len(values), len(target), target, field) for (target, field), values in asked.items()
                                                    if name(field) in ROLE and field.count("[]") == 0 and len(values) > 1)][:3]
        for target, field in self.roles:            # said once is enough, where the question names nobody
            for who, value in asked[target, field].items() if "?" not in target else ():
                homes[who].setdefault(name(field), value)
        self.regulars = {who for who, seen in days.items() if len(seen) > 1}
        personal = {name(field) for questions in self.fair.values() for _, field in questions}
        plain = {k: v for k, v in asked.items() if not k[1].endswith(TOGETHER)}
        habits = self._habits(homes, plain) - personal
        personal |= habits
        self.hints = {called: found for called in sorted(habits) if (found := self._hints(called, homes, plain))}
        self.tried = {(target, field): set(asked.get((target, field), ())) for found in self.hints.values() for target, field in found}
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
        self.labelled = self._labelled(by_page, asked)
        self.records = self._records(by_page, asked)
        lofty: dict[tuple[str, str], set[str]] = defaultdict(set)
        wider = self._wider(asked)
        for (target, field), values in asked.items():
            if field.endswith(TOGETHER) and target not in wider:
                above = [set(value.split(",")) for who, value in values.items() if self.rank(who) is True]
                below = [set(value.split(",")) for who, value in values.items() if self.rank(who) is False]
                if above and len(below) > 1 and self._comparable(values):
                    lofty[route_of(target.partition("?")[0].lower()), field[:-1]] |= set.intersection(*above) - set().union(*below)
        self.lofty = {place: values for place, values in lofty.items() if values}

    def _groups(self) -> list[str]:
        """The names of homes that several people share, such as office. A name that everybody has for himself is none."""
        return [called for called in self.fair if called not in ROLE and max(Counter(
            known[called] for known in self.homes.values() if known.get(called, NOBODY) != NOBODY).values(), default=0) > 1]

    def _wider(self, asked: dict[tuple[str, str], dict[str, str]]) -> set[str]:
        """The questions that got administrators records of offices from which nobody else has asked. What else they got there
        may be what people of these offices get as well."""
        groups, out = self._groups(), set()
        for (target, field), values in asked.items():
            if field.endswith(TOGETHER) and name(field[:-1]) in groups:
                got = {rank: {one for who, value in values.items() if self.rank(who) is rank for one in value.split(",")} for rank in (True, False)}
                if got[True] - got[False]:
                    out.add(target)
        return out

    def _comparable(self, people: Any) -> bool:
        """Whether what administrators got beyond others can be due to their rank. If all of them belong to one office and none of
        their colleagues asked the same, it may as well be what that office gets."""
        for called in self._groups():
            of = {rank: {self.homes[who][called] for who in people if self.rank(who) is rank and called in self.homes.get(who, {})} for rank in (True, False)}
            if len(of[True]) == 1 and not of[True] & of[False]:
                return False
        return True

    def _named(self, target: str, called: str, value: str) -> list[str]:
        """The parameters of a question that say the value the answer has: then the value goes by what was asked."""
        out = []
        for key, said in parse_qsl(target.partition("?")[2], keep_blank_values=True):
            if (called, said) not in self.spelled:
                if len(self.spelled) >= ROWS:
                    self.spelled.clear()
                self.spelled[called, said] = frozenset(self.digest(called, one) for one in {said, said.strip(), said.lower(), said.upper(), said.capitalize()})
            if value in self.spelled[called, said]:
                out.append(key)
        return out

    def _habits(self, homes: dict[str, dict[str, str]], asked: dict[tuple[str, str], dict[str, str]]) -> set[str]:
        """Names whose value goes by who asks, although no question shows it in the same words: several clients asked different
        questions that did not name the value, and got their own nearly every time. Two offices would do that by chance once in 2 ** PAIRS."""
        fits: dict[str, Counter[bool]] = defaultdict(Counter)
        people: dict[str, dict[str, str]] = defaultdict(dict)
        for (target, field), values in asked.items():
            called = name(field)
            for who, value in values.items():
                home = homes.get(who, {}).get(called)
                if home and not self._named(target, called, value):
                    fits[called][value == home] += 1
                    people[called][who] = home
        return {called for called, seen in fits.items() if called not in ROLE and sum(seen.values()) >= PAIRS * (1 if called in OWNER else 2)
                and seen[True] >= ALIKE * sum(seen.values()) and len(people[called]) >= PEOPLE + (called not in OWNER) and len(set(people[called].values())) > 1}

    def _hints(self, called: str, homes: dict[str, dict[str, str]], asked: dict[tuple[str, str], dict[str, str]]) -> list[tuple[str, str]]:
        """Questions in which people name the value themselves, without that part. Many applications then answer with the client's own."""
        found: dict[tuple[str, str], set[str]] = defaultdict(set)
        for (target, field), values in asked.items():
            if name(field) == called:
                for who, value in values.items():
                    if (named := self._named(target, called, value)) and value == homes.get(who, {}).get(called):
                        path, _, query = target.partition("?")
                        rest = "&".join(part for part in query.split("&") if unquote_plus(part.partition("=")[0]) not in named)
                        found[path + ("?" + rest if rest else ""), field].add(who)
        # One that several clients were asked for already and that got them nothing of their own is no use.
        good = [(-len(who), len(target), target, field) for (target, field), who in found.items() if len(asked.get((target, field), ())) < PEOPLE]
        return [(target, field) for _, _, target, field in sorted(good)[:2]]

    def _records(self, by_page: dict[tuple[str, str], dict[str, Counter[str]]], asked: dict[tuple[str, str], dict[str, str]]) -> dict[tuple[str, str], tuple[str, dict[str, str]]]:
        """Whose each number is, for kinds of records of which the same question got every home its own. That people only ever looked at
        some of them by number, or in lists for which they named their office, shows what they do and not what the application lets them."""
        got: dict[tuple[str, str], dict[str, dict[str, set[str]]]] = defaultdict(lambda: defaultdict(lambda: defaultdict(set)))     # then by page and client
        same: dict[tuple[str, str], list[dict[str, set[str]]]] = defaultdict(list)
        for (page, field), people in by_page.items():
            if record(field):
                for who, seen in people.items():
                    got[_kind(page), name(field)][page][who] |= set(seen) - {MIXED, MANY}
        for (target, field), values in asked.items():
            if field.endswith(TOGETHER) and record(field[:-1]):
                page = route_of(target.partition("?")[0].lower())
                sets = {who: set(value.split(",")) for who, value in values.items()}
                same[_kind(page), name(field[:-1])].append(sets)
                for who, numbers in sets.items():
                    got[_kind(page), name(field[:-1])][page][who] |= numbers
        out: dict[tuple[str, str], tuple[str, dict[str, str]]] = {}
        for place, questions in same.items():
            for called in sorted(called for called in self.fair if called not in ROLE):
                home = {who: self.homes[who][called] for pages in got[place].values() for who in pages if self.homes.get(who, {}).get(called, NOBODY) != NOBODY}
                claims: dict[str, set[str]] = defaultdict(set)
                for sets in questions:
                    for number, whose in self._apart({who: numbers for who, numbers in sets.items() if who in home}, home).items():
                        claims[number].add(whose)
                sure = {number: next(iter(homes)) for number, homes in claims.items() if len(homes) == 1}
                plain = {page: [(who, numbers) for who, numbers in people.items() if who in home and self.rank(who) is not True] for page, people in got[place].items()}
                if not sure or any(sum(any(sure.get(number, home[who]) != home[who] for number in numbers) for who, numbers in people) > 1 for people in plain.values()):
                    continue
                # A number that no such question showed belongs to those who got it, if they are of one home.
                for people in plain.values():
                    for who, numbers in people:
                        for number in numbers:
                            claims[number].add(home[who])
                out[place] = called, {**{number: next(iter(homes)) for number, homes in claims.items() if len(homes) == 1}, **sure}
                break
        return out

    @staticmethod
    def _apart(sets: dict[str, set[str]], home: dict[str, str]) -> dict[str, str]:
        """The numbers that one question got people, with their home, if every home got its own. Nothing, unless in two homes several
        people got the same: a question such as /latest gets everybody another number at another time."""
        homes: dict[str, set[str]] = defaultdict(set)
        times: Counter[tuple[str, str]] = Counter()
        size = Counter(home[who] for who in sets)
        for who, numbers in sets.items():
            for number in numbers:
                homes[number].add(home[who])
                times[home[who], number] += 1
        agree = all(size[home[who]] == 1 or any(times[home[who], number] > 1 for number in numbers) for who, numbers in sets.items())
        if not agree or sum(n > 1 for n in size.values()) < 2 or any(len(found) > 1 for found in homes.values()):
            return {}
        return {number: next(iter(found)) for number, found in homes.items()}

    def _shared(self) -> dict[str, set[str]]:
        """The homes that more than one regular client has, by name."""
        return {called: {value for value, n in Counter(self.homes.get(one, {}).get(called) for one in self.regulars).items() if value and value != NOBODY and n > 1}
                for called in self.fair if called not in ROLE}

    def _labelled(self, by_page: dict[tuple[str, str], dict[str, Counter[str]]], asked: dict[tuple[str, str], dict[str, str]]) -> dict[tuple[str, str], set[str]]:
        out: dict[tuple[str, str], set[str]] = defaultdict(set)
        for (page, field), people in by_page.items():
            out[page, field] |= {who for who, seen in people.items() if self._reserved(field) or self.labels.get(name(field), set()) & set(seen)}
        for (target, field), values in asked.items():
            if field.endswith(TOGETHER) and (known := self.labels.get(name(field[:-1]))):
                out[route_of(target.partition("?")[0].lower()), field[:-1]] |= {who for who, value in values.items() if known & set(value.split(","))}
        return {place: who for place, who in out.items() if who}

    @staticmethod
    def _reserved(field: str) -> bool:
        return name(field) not in ROLE and not {"admin", "admins", "administrator", "administrators"}.isdisjoint(words(field))

    def study(self, event: Any, ask: Callable[[str], str | None]) -> None:
        """Try a hint in the name of a regular client, after its own request was answered. What it gets is learned like any answer,
        and once it got several clients their own, new ones can be introduced by it."""
        who, now = self.digest(identity(event.view)), self.engine.clock()
        with self.lock:
            due = [(called, target, field) for called, found in self.hints.items() if called in self.homes.get(who, {}) for target, field in found
                   if self.vain[target, field] < PEOPLE and who not in self.tried.get((target, field), ()) and now - self.introduced.get((who, target), -AGAIN) >= AGAIN][:1]
            for _, target, _ in due:
                self.introduced[who, target] = now
        for called, target, field in due:
            values = fields(ask(target) or "").get(field, set())
            with self.lock:
                self.tried.setdefault((target, field), set()).add(who)
                self.vain[target, field] += len(values) != 1
            if len(values) == 1:
                self._asked_for(target, field, who, self.digest(called, next(iter(values))), now)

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

    # ── administrators ────────────────────────────────────
    def rank(self, who: str) -> bool | None:
        """Whether a client is an administrator, as far as the application has said. None if it has not."""
        known = [value in self.ranks[called] for called, value in self.homes.get(who, {}).items() if called in ROLE]
        return any(known) if known else None

    def ranked(self, who: str, ask: Callable[[str], str | None]) -> bool | None:
        """The same, and the application is asked if it has not said so yet."""
        with self.lock:
            known, questions, now = self.rank(who), self.roles, self.engine.clock()
            if known is not None or not questions or now - self.introduced.get((who, USE), -AGAIN) < AGAIN:
                return known
            self.introduced[who, USE] = now
        for target, field in questions:
            values = fields(ask(target) or "").get(field, set())
            if len(values) == 1:
                with self.lock:
                    self.homes.setdefault(who, {})[name(field)] = self.told.setdefault(who, {})[name(field)] = self.digest(name(field), next(iter(values)))
                    return self.rank(who)
        return None

    def others_like(self, page: str, how: str) -> int:
        """How many clients who are known to be no administrators were served on a page, or turned away."""
        return sum(self.rank(who) is False for who in self.use.get(page, {}).get(how, ()))

    def entry(self, event: Any, ask: Callable[[str], str | None]) -> str:
        """Why a request should not reach the application at all, or an empty string. The caller says what became of it (``entered``)."""
        view = event.view
        if self.mode == "off" or not identity(view):
            return ""
        page, who = str(view.get("route", "")), self.digest(identity(view))
        with self.lock:
            self.read()
            strange = [header for header in unusual_headers(view) if _CLAIM.search(header) and header not in self.headers] if self.answers >= SETTLED else []
            reserved, usual = bool(_RESERVED.search(page)), self.others_like(page, SERVED)
        why = "the header %s says who the client is, and nobody here ordinarily sends it" % strange[0][:60] if strange else ""
        if not why and reserved:
            rank = self.ranked(who, ask)
            if rank is False and not usual:
                why = "the page is for administrators, and the application says that the client is none"
            elif rank is not True and self.stranger(who, ask):
                why = "the page is for administrators, and the client belongs to nobody who was here before"
        return why

    def stranger(self, who: str, ask: Callable[[str], str | None]) -> bool:
        """Whether a client is new here and no colleague of those who are not. Where nothing shows who belongs together, new is enough."""
        with self.lock:
            if not self.regulars or who in self.regulars:
                return False
            shared = self._shared()
        for called in (called for called, values in shared.items() if values):
            if called not in self.homes.get(who, {}):
                self.introduce(who, called, ask)
            with self.lock:
                if self.homes.get(who, {}).get(called) in shared[called]:
                    return False
        return True

    def entered(self, event: Any, why: str, served: bool) -> None:
        """Report such a request: refused here, or served by the application. One that the application refused shows no weakness."""
        self._report(event, why, "role", "somebody else's rights", passed=served)

    def _report(self, event: Any, why: str, kind: str, title: str, *, answer: int = 0, passed: bool = True) -> str:
        from . import notify, weak_spots
        weak_spots.crossed(self.engine, event, why, answer, kind=kind, title=title, passed=passed, withheld=self.mode == "enforce")
        notify.emit(self.engine.home, "owner-crossing", {"page": event.view.get("route", ""), "why": why, "withheld": self.mode == "enforce",
                                                         "principal": event.principals[0]})
        return why if self.mode == "enforce" else ""

    def above(self, view: dict[str, Any], found: dict[str, set[str]], ask: Callable[[str], str | None]) -> str:
        """Why an answer is only for administrators, for a client who is none."""
        page, who = str(view.get("route", "")), self.digest(identity(view))
        with self.lock:
            turned = self.others_like(page, TURNED) > 1 and not self.others_like(page, SERVED)
            lofty = [field for field, values in found.items() if self.lofty.get((page, field), set()) & {self.digest(name(field), value) for value in values}]
            labelled = [field for field, values in found.items() if self._reserved(field) or self.labels.get(name(field), set()) & {self.digest(name(field), value) for value in values}]
            # What people like the client get every day is not for administrators only, whatever it is called.
            labelled = [field for field in labelled if all(self.rank(other) is True for other in self.labelled.get((page, field), ()))]
        if not (turned or lofty or labelled):
            return ""
        rank = self.ranked(who, ask)
        if rank is False and (turned or lofty):
            return "the application turned everybody like this client away here" if turned else \
                "the answer holds a %s that the same question gets administrators only" % name(lofty[0])
        if labelled and (rank is False or rank is None and self.stranger(who, ask)):
            return "the answer says with its %s that it is for administrators" % name(labelled[0])
        return ""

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
            answer = ask(target)
            values = fields(answer or "").get(field, set())
            # An answer without any, where everybody else finds their own: the client belongs to none of them.
            if len(values) == 1 or not values and answer is not None and answer.lstrip("\ufeff \t\r\n")[:1] in ("{", "["):
                with self.lock:
                    self.homes.setdefault(who, {})[called] = self.told.setdefault(who, {})[called] = self.digest(called, next(iter(values))) if values else NOBODY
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
        return self._foreign(view, found, who, ask)

    def _foreign(self, view: dict[str, Any], found: dict[str, set[str]], who: str, ask: Callable[[str], str | None]) -> str:
        """The field with the number of a record that only people of another home ever got."""
        page = str(view.get("route", ""))
        for field in found:
            called, whose = self.records.get((_kind(page), name(field)), ("", {})) if record(field) else ("", {})
            homes = {whose[number] for value in found[field] if (number := self.digest(name(field), value)) in whose}
            if not homes or self.ranked(who, ask) is True:
                continue
            if called not in self.homes.get(who, {}):
                self.introduce(who, called, ask)
            with self.lock:
                home = self.homes.get(who, {}).get(called)
            if home and homes - {home}:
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
        if field:
            return self._report(event, "the answer holds records of another %s than the client's own" % name(field), "owner", "records of others in the answer", answer=len(text))
        why = self.above(event.view, found, ask)
        if why:
            return self._report(event, why, "role", "what is only for administrators", answer=len(text))
        if ordinary:
            self.learn(event, found)
        return ""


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
