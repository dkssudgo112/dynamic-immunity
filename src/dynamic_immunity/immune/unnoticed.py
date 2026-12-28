"""Requests that no rule objected to and that differ from what others ordinarily send.

A built-in rule knows how an injection looks. It does not know that this export was never meant to be combined with that
stage, so such an attack succeeds quietly and even counts as a sample of normal traffic. Here every recorded request is
compared with what *other* clients do on the same page. Good standing does not spare anybody: an intruder who first uses
the site like everybody else has it after ten minutes. Being unusual is no verdict: a new colleague also tries a choice
nobody used before. It only selects what a model should read (``Defender.patrol``).
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from functools import cached_property
from itertools import combinations, islice
from typing import Any, Iterable

from .verify import capability, example_view

# Nothing is unusual where one request in so many brings something new anyway. After n requests of one kind the next is of another
# with 1/(n+1), so it also takes as many of them to say that. Somebody new on a page that regulars know gets less benefit of the
# doubt than a regular, who does something for the first time now and then, or than a visitor among visitors.
MANY, FEW = 10, 4
ON_RECORD = 3   # somebody put a request on record on purpose, so it counts for more than one that came by
CHOICES = 8     # a parameter with more different values than this is free text or a number
COMBINED = 16   # a request with more choices than this is a long form: which of them go together says little
LEAST = 3       # different unusual requests from one client that no model has seen
LARGER = 1.5    # times the largest answer that a known request to the page got
SETTLED = 86400.0       # a client in good standing that has been around this long makes known use by itself
LOOK_BACK = 7 * 86400.0
_SITE = re.compile(r"[a-z][a-z0-9+.-]*:/*([^/?#]+)")


def answer_size(row: dict[str, Any], sent: dict[str, Any] | None = None) -> int | None:
    """How long the answer to a recorded request was, if that is known. What it said is never kept."""
    status, _, size = str(row.get("outcome") or "").partition(" ")
    if size.isdigit():
        return int(size)
    size = (sent or json.loads(row["payload"])).get("answer")
    return size if type(size) is int else None


def arrived(row: dict[str, Any]) -> bool:
    """Whether a recorded request reached the application and was not turned down there."""
    return row["action"] == "allow" and row.get("outcome") != "refused" and not str(row.get("outcome") or "").startswith("4")


def respelled(row: dict[str, Any], sent: dict[str, Any] | None = None) -> list[str]:
    """Parameters of a recorded request that were sent in another spelling than the one on record."""
    return [str(name) for name in (sent or json.loads(row["payload"])).get("respelled") or []]


def _args(view: dict[str, Any]) -> list[tuple[str, str]]:
    """The parameters of a request, and for each that holds the address of another site which site that is."""
    args = [(name, value) for name, _, value in (str(a).partition("=") for a in view.get("args") or [])]
    return args + [(name + " site", site[1]) for name, value in args if (site := _SITE.match(value))]


def _plain(value: str) -> bool:
    return value.isascii() and value.isdigit()


class Seen:
    """Who did something: used a page, sent a value, combined two."""

    __slots__ = ("clients", "counted", "settled", "steady", "windows")

    def __init__(self) -> None:
        self.clients: dict[str, tuple[int, int, int]] = {}      # how often, how much of that counts, first window
        self.settled: set[str] = set()                          # two of them are enough to know
        self.steady = self.counted = 0                          # how often by settled clients, and with anybody's a while ago
        self.windows: Counter[int] = Counter()

    def add(self, who: str, settled: bool, window: int, earlier: bool) -> None:
        times, counted, first = self.clients.get(who, (0, 0, window))
        self.clients[who] = (times + 1, counted + (settled or earlier), first)
        self.steady += settled
        self.counted += settled or earlier
        if not times:
            self.windows[window] += 1
            if settled and len(self.settled) < 2:
                self.settled.add(who)

    def others(self, who: str) -> int:
        return len(self.clients) - (who in self.clients)

    def times(self, who: str, steady: bool, settled: bool) -> int:
        """How often others who are settled did it, with ``steady`` only they, otherwise also anybody else a while ago."""
        times, counted, _ = self.clients.get(who, (0, 0, 0))
        return self.steady - times * settled if steady else self.counted - counted


class Page:
    """How one page is used, and by whom.

    Nobody makes known use for himself, so an intruder cannot turn an attack into it by repeating it. What others do counts
    if they have been around for a day, or if they are as many as it takes to overrule a learned rule: ``many`` clients in
    ``spread`` windows of time (``verify.replay``). On a page that no two settled clients use, as on a site whose visitors
    come once, it is what anybody else in good standing did a while ago: then patrol has already had a look at it.
    """

    def __init__(self, many: int, spread: int, regulars: Iterable[str] = ()) -> None:
        self.many, self.spread, self.regulars = many, spread, frozenset(regulars)
        self.requests = Seen()
        self.names: dict[str, Seen] = defaultdict(Seen)
        self.numbers: dict[str, Seen] = defaultdict(Seen)              # parameters that held a whole number and nothing else
        self.twice: dict[str, Seen] = defaultdict(Seen)
        self.respelled: dict[str, Seen] = defaultdict(Seen)
        self.values: dict[str, dict[str, Seen]] = defaultdict(lambda: defaultdict(Seen))
        self.wrote: dict[str, Counter[str]] = defaultdict(Counter)     # how many values of a parameter each client sent
        self.written: set[str] = set()          # parameters that people write: their values are not kept
        self.picked: list[tuple[tuple[str, bool, int, bool], list[tuple[str, str]]]] = []
        self.answers: dict[str, tuple[int, int]] = {}                  # how many, and the largest
        self.sizes: dict[str, int | None] = {}
        self.steady: dict[str, bool] = {}
        self.settled: dict[str, int] = {}                              # settled clients, and how often they came
        self.examples: list[tuple[str, bool, str]] = []

    def learn(self, by: tuple[str, bool, int, bool], view: dict[str, Any], answer: int | None = None,
              respelled: Iterable[str] = ()) -> None:
        """``by``: which client, whether it is settled, the window of time, and whether that was a while ago."""
        args, (who, settled, _, _) = _args(view), by
        self.requests.add(*by)
        if settled:
            self.settled[who] = self.settled.get(who, 0) + 1
        sent: dict[str, list[str]] = {}
        for name, value in args:
            sent.setdefault(name, []).append(value)
        for name, values in sent.items():
            self.names[name].add(*by)
            if len(values) > 1:
                self.twice[name].add(*by)
            if all(map(_plain, values)):
                self.numbers[name].add(*by)
        for name in respelled:
            self.respelled[name].add(*by)
        if answer is not None:
            times, most = self.answers.get(who, (0, 0))
            self.answers[who] = (times + 1, max(most, answer))
        self.picked.append((by, [(name, value) for name, value in sorted(set(args)) if self._value(name, value, by)]))
        text = f"{view.get('method', '')} {view.get('target', '')} {view.get('body') or ''}".strip()[:200]
        if sum(one == who for one, _, _ in self.examples) < 4 and len(self.examples) < 24 and text not in (x[2] for x in self.examples):
            self.examples.append((who, settled, text))

    def _value(self, name: str, value: str, by: tuple[str, bool, int, bool]) -> bool:
        """Remember a value while the parameter may still be a choice."""
        if name in self.written:
            return False
        values, who = self.values[name], by[0]
        if value not in values or who not in values[value].clients:
            if self.wrote[name][who] > CHOICES:         # this client writes it
                return False
            self.wrote[name][who] += 1
        values[value].add(*by)
        if self._writes(name, None):
            self.written.add(name)
            del self.values[name], self.wrote[name]
        return name not in self.written

    def _writes(self, name: str, who: str | None) -> bool:
        """Whether others write this parameter, as opposed to picking from a few values. None: whoever is left out."""
        values = self.values[name].values()
        if len(values) <= CHOICES:
            return False
        alone = Counter(next(iter(seen.settled)) for seen in values if len(seen.settled) == 1)
        settled = sum(1 for seen in values if seen.settled) - (max(alone.values(), default=0) if who is None else alone[who])
        if settled > CHOICES:
            return True
        # Two or three clients who send nonsense do not make free text of a choice. It takes as many as overrule a rule.
        own = Counter(next(iter(seen.clients)) for seen in values if len(seen.clients) == 1)
        return len(own) - (who is None or who in own) >= self.many and \
            len(values) - (max(own.values(), default=0) if who is None else own[who]) > CHOICES

    def ordinary(self, seen: Seen | None, who: str) -> bool:
        """Whether others do this too."""
        if seen is None:
            return False
        if self.times(seen, who):
            return True
        mine = seen.clients.get(who)
        return seen.others(who) >= self.many and len(seen.windows) - bool(mine and seen.windows[mine[2]] == 1) >= self.spread

    def enough(self, who: str) -> int:
        """How many ordinary requests of one kind it takes before another is unusual for this client."""
        return (MANY if who in self.regulars or not self._steady(who) else FEW) - 1

    def _steady(self, who: str) -> bool:
        """Whether settled clients alone show how the page is used."""
        if who not in self.steady:
            others = len(self.settled) - (who in self.settled)
            requests = sum(self.settled.values()) - self.settled.get(who, 0)
            self.steady[who] = "" in self.settled or others > 1 and requests >= (MANY if who in self.regulars else FEW) - 1
        return self.steady[who]

    def known(self, who: str) -> bool:
        """Whether there is enough of what others do here to compare with."""
        return self.times(self.requests, who) >= self.enough(who)

    def complete(self, seen: Iterable[Seen], who: str) -> bool:
        """Whether what others did so far is about all there is to do.

        The share of what was done only once says how likely the next request is to bring something new
        (Good-Turing). Few requests, or many different ones, and something new is what to expect.
        """
        times = [self.times(one, who) for one in seen]
        return (times.count(1) + 1) * (self.enough(who) + 1) <= sum(times) + 1

    def times(self, seen: Seen, who: str) -> int:
        """How often others did this. Those who are not settled count only where the settled ones are too few to say."""
        return seen.times(who, self._steady(who), who in self.settled)

    def number(self, name: str, who: str) -> bool:
        """Whether others only ever send a whole number here."""
        times = self.times(self.names[name], who)
        return times == self.times(self.numbers[name], who) and times >= self.enough(who)

    def choice(self, name: str, who: str) -> bool:
        """Whether people pick this value from a few, as opposed to writing it."""
        return name in self.values and self.complete(self.values[name].values(), who) and not self._writes(name, who)

    @cached_property
    def pairs(self) -> tuple[dict[tuple[str, str], dict[tuple[str, str], Seen]], Seen]:
        """For two parameters the choices that were made together, and who made too many of them at once to say so."""
        pairs, wide = defaultdict(lambda: defaultdict(Seen)), Seen()
        for by, picked in self.picked:
            picked = [pair for pair in picked if pair[0] not in self.written]
            if len(picked) > COMBINED:
                wide.add(*by)
                continue
            for a, b in combinations(picked, 2):
                pairs[a[0], b[0]][a[1], b[1]].add(*by)
        return pairs, wide

    def largest(self, who: str = "") -> int | None:
        """The largest answer that others got to a known request, if enough of them are on record."""
        if who not in self.sizes:
            self.sizes[who] = self._largest(who)
        return self.sizes[who]

    def _largest(self, who: str) -> int | None:
        others = {one: seen for one, seen in self.answers.items() if one != who or not who}
        settled = [seen for one, seen in others.items() if one in self.settled]
        if sum(times for times, _ in settled) >= MANY - 1:
            return max(most for _, most in settled)
        # Among newcomers a few may have got what they should not, so theirs do not say what is ordinary.
        sizes = sorted((most for _, most in others.values()), reverse=True)
        return sizes[self.many - 1] if self.many * MANY <= len(sizes) + 1 else None

    def use(self, who: str) -> list[str]:
        """Examples of what others do here, first of those who have been around for long."""
        return [text for one, _, text in sorted(self.examples, key=lambda x: not x[1]) if one != who][:8]

    def differs(self, who: str, view: dict[str, Any], answer: int | None = None, respelled: Iterable[str] = ()) -> list[str]:
        args, largest = _args(view), self.largest(who)
        out = [f"the answer had {answer} bytes, the largest answer to a known request had {largest}"] \
            if answer and largest and answer > largest * LARGER else []
        out += [f"{name} is sent more than once" for name, n in Counter(name for name, _ in args).items()
                if n > 1 and not self.ordinary(self.twice.get(name), who)]
        picked = []
        # Only requests that are on record with the length of their answer also say how they were spelled.
        unlike = {name for name in respelled if not self.ordinary(self.respelled.get(name), who)} if largest is not None else set()
        for name, value in dict.fromkeys(args):
            if not self.ordinary(self.names.get(name), who):
                if self.complete(self.names.values(), who):
                    out.append(f"{name} is a parameter nobody sends")
            elif self.choice(name, who):
                if name in unlike:
                    out.append(f"{name} was sent in another spelling and only reads like {value[:60]}")
                elif self.ordinary(self.values[name].get(value), who):
                    picked.append((name, value))
                else:
                    out.append(f"{name}={value[:60]} is a value nobody uses")
            elif self.number(name, who):
                if not _plain(value):
                    out.append(f"{name}={value[:60]} is no whole number, and nobody sends anything else there")
                elif name in unlike:
                    out.append(f"{name} was sent in another spelling and only reads like {value[:60]}")
        pairs, wide = self.pairs
        if len(picked) <= COMBINED and not self.ordinary(wide, who):
            out += islice((f"{a[0]}={a[1][:60]} is never used together with {b[0]}={b[1][:60]}" for a, b in combinations(sorted(picked), 2)
                           if a[0] != b[0] and not self.ordinary(pairs[a[0], b[0]].get((a[1], b[1])), who)
                           and self.complete(pairs[a[0], b[0]].values(), who)), 6)
        return out[:6]


def pages(engine: Any) -> dict[str, Page]:
    """What clients in good standing and the requests on record (``immunity keep``) do on every page."""
    learning, now = engine.config["learning"], engine.clock()
    width = float(learning["normal_window_seconds"]) or SETTLED
    rows = [row for row in engine.store.corpus_samples("server") if row["vouched"]]
    settled = {key for key in engine.store.seen_for(SETTLED) if not engine.held_against(engine._load(key, now), now)} | {""}
    spread = min(int(learning["normal_support_windows"]), len({row["ts"] // width for row in rows}))
    out: dict[str, Page] = {}
    kept = (example_view("server", k["example"], engine.config["agent"]) for k in engine.store.keeps("server")
            if k["source"] != "foresight")      # a model thought of these, nobody sent them
    sent = ((row["principal"], row["ts"], json.loads(row["payload"])) for row in rows)
    for who, ts, one in (*(("", 0.0, {"view": built[1]}) for built in kept if built), *sent):
        name = capability(one.get("view", {}))
        if name:
            page = out.setdefault(name, Page(int(learning["reject_quorum"]), spread, settled))
            for _ in range(1 if who else ON_RECORD):
                page.learn((who, who in settled, int(ts // width), not who or now - ts > 2 * width), one["view"], one.get("answer"),
                           one.get("respelled") or ())
    return out


def sign(page: str, reason: str) -> str:
    """What to remember of a reason that a model has seen. The length of an answer is another one every time."""
    text = "size" if reason.startswith("the answer had ") else reason
    return hashlib.sha256(f"{page}\n{text}".encode()).hexdigest()[:12]


def find(engine: Any, shown: dict[str, list[str]] | None = None, *, clients: int = 5, each: int = 8) -> list[dict[str, Any]]:
    """Clients whose requests passed and are unusual, the most active first, with those requests as event rows.

    ``shown`` says which reasons a model has already seen of which client (``signs``). A colleague with a task of his own
    is unusual every day, and it is enough to look at that once.
    """
    now = engine.clock()
    rows = engine.store.passed_requests(now - LOOK_BACK)
    known = pages(engine) if rows else {}
    found: dict[str, dict[str, Any]] = {}
    for row in rows:
        sent, who = json.loads(row["payload"]), row["principal"]
        view = sent.get("view", {})
        page = known.get(capability(view))
        if page is None or not page.known(who):
            continue
        spelled = respelled(row, sent)
        why = page.differs(who, view, answer_size(row, sent), spelled)
        signs = [sign(capability(view), reason) for reason in why]
        if not set(signs) - set((shown or {}).get(who, ())):
            continue
        one = found.setdefault(who, {"principal": who, "rows": [], "why": [], "shapes": set(), "use": [], "signs": set()})
        # Several spellings of one value look the same on record.
        shape = json.dumps([view.get("method"), view.get("target"), view.get("body"), row["id"] if spelled else ""])
        if shape not in one["shapes"] and len(one["rows"]) < 40:
            one["shapes"].add(shape)
            one["rows"].append(row)
            one["why"].append(why)
            one["signs"].update(signs)
            one["use"] += [text for text in page.use(who) if text not in one["use"]]
    busy = []
    for one in sorted((one for one in found.values() if len(one["rows"]) >= LEAST), key=lambda one: -len(one["rows"])):
        state = engine.store.principal(one["principal"])
        if len(busy) < clients and not engine.under_investigation(state, now):
            # The requests that differ most are the ones to show.
            most = sorted(sorted(range(len(one["rows"])), key=lambda n: -len(one["why"][n]))[:each])
            busy.append({"principal": one["principal"], "rows": one["rows"], "examples": [(one["rows"][n], one["why"][n]) for n in most],
                         "use": one["use"][:12], "signs": sorted(one["signs"]),
                         "hours": round((now - (state["first_seen"] or one["rows"][0]["ts"])) / 3600, 1),
                         "standing": engine.standing(state, now, "server") == "clean"})
    return busy


def largest(engine: Any, rows: list[dict[str, Any]]) -> dict[str, int]:
    """For the pages of some recorded requests: the length of the largest answer that others got to an ordinary request."""
    who = rows[0]["principal"] if rows else ""
    asked = {capability(json.loads(row["payload"]).get("view", {})) for row in rows if answer_size(row) is not None}
    sizes = {name: page.largest(who) for name, page in pages(engine).items() if name in asked} if asked else {}
    return {name: size for name, size in sizes.items() if size}
