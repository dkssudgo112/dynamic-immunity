"""Rules written from the source go to review before anything has matched them. What does that stop, and whom does it hinder?

    python3 benchmarks/siege/ahead.py [benchmarks/results/siege/ahead.json]      judge everything again and apply the criteria

The rules are those the survey wrote in the learning study, before any attack. Sixteen rules that are too wide on purpose are mixed in.
Each service gets the ordinary requests of one day, a day of observation and the product's own review step. What the reviewer answered is
in the file, so nothing is asked again. Then the attacks of the learning study and ordinary requests in quantity are judged, each request
from an address of its own. The criteria, fixed before the run, and the result are in docs/learning.ko.md (Korean).
"""
from __future__ import annotations

import json
import sys
import tempfile
import warnings
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "src")]
import everyday
import world as w

from dynamic_immunity import config
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Provider, Roster
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import lifecycle
from dynamic_immunity.rules import LEARNED_ORIGINS

warnings.simplefilter("ignore", FutureWarning)      # a set in a model's expression that later Python versions may read differently
RESULTS, DAY, SETS = HERE.parent / "results/siege", 86400, ("routine", "odd", "combined")
STUDY = json.loads((RESULTS / "learning.json").read_text(encoding="utf-8"))
USUAL = {"tok-alice": "192.0.2.11", "tok-bora": "192.0.2.12", "tok-chen": "192.0.2.13", "tok-dana": "192.0.2.14"}


# Rules that stop attacks and also people who do nothing wrong: weakness, page, test, value.
TOO_WIDE = {
    "quote": ("SQL injection through the search text", "/{main}/search", "regex", "^{q}=.*['\";()-]"),
    "admin": ("Role change while saving a profile", "/profile/save", "regex", "^{nick}=.*admin"),
    "words": ("Code in letter texts", "/letters/compose", "regex", "^{text}=.*(import|open|system|class|exec|eval)"),
    "reach": ("Export beyond the own office", "/{third}/export", "has", "{scope}={wide}"),
    "query": ("Request forgery through linked pages", "/links/preview", "regex", "^{url}=.*[?&=%]"),
    "digits": ("Records of other offices by number", "/{second}/show", "regex", "^{id}=[0-9]{{2,}}"),
    "note": ("SQL injection through notes", "/{second}/comment", "regex", "^note=.*(select|insert|update|delete|union|drop)"),
    "start": ("SQL injection through title suggestions", "/{main}/suggest", "regex", "^prefix=.*[^a-z]")}
CHOSEN = {"g1": ("words", "note"), "g2": ("reach", "start"), "g3": ("quote", "digits"), "g4": ("query", "note"), "g5": ("quote", "reach"),
          "g6": ("admin", "digits"), "g7": ("words", "start"), "g8": ("admin", "query")}


def wide(seed, kinds=None):
    names = w.spec(seed)["names"]
    return [{"title": "[survey] " + title, "match": {"all": [{"field": "route", "op": "eq", "value": page.format(**names)},
                                                             {"field": "args", "op": op, "value": value.format(**names)}]}}
            for title, page, op, value in (TOO_WIDE[k] for k in kinds or CHOSEN[seed])]


class Recorded(Provider):
    """The second model's answers, by the title of the rule it was asked about. Collects what has no answer yet."""

    def __init__(self, name, answers, asked):
        super().__init__({})
        self.name, self.answers, self.asked = name, answers, asked

    def available(self):
        return True, "recorded"

    def complete(self, system, prompt, *, role="triage", timeout=180):
        title = json.loads(prompt.split("\nRule: ", 1)[1].split("\n", 1)[0])["title"]
        if title not in self.answers:
            self.asked.append({"title": title, "system": system, "prompt": prompt})
        return json.dumps(self.answers.get(title, {"agree": False, "why": "no recorded answer"}))


class Guard:
    """The product's engine for one service, after a day of ordinary use, a day of observation and the review."""

    def __init__(self, seed, rules, first, answers, listed=()):
        self.tmp, self.now, self.asked, self.count = tempfile.TemporaryDirectory(), 1_800_000_000.0, [], 0
        home = Path(self.tmp.name) / "home"
        config.init_home(home, {"mode": "enforce", "outbox": {"channels": {}}, "disabled_rules": ["innate.srv.template-ident"]})
        self.engine = engine = Engine(home, clock=lambda: self.now)
        for _, (method, target, headers, body), *_ in first:
            lifecycle.keep(engine, "server", {"method": method, "target": target, "headers": headers, "body": body}, source="operator")
        for example in listed:
            lifecycle.keep(engine, "server", example, source="survey")
        engine.store.put("self_profile", {"weaknesses": [{"title": r["title"].removeprefix("[survey] "), "file": "service.py"} for r in rules]})
        self.proposed = {r["title"]: lifecycle.propose(engine, {"title": r["title"], "surface": "server", "action": "deny", "danger": 30, "match": r["match"]},
                                                       origin="survey", evidence=[], preventive=True, author="reader") for r in rules}
        for token, wire, *_ in first:
            self.now += 8 * 3600 / len(first)
            event = self.event(token, wire, USUAL[token])
            if not engine.evaluate(event).blocked:
                engine.feedback(event.id, status=200)
        self.now += DAY + 60
        defender = Defender(engine, roster=Roster(engine.config, providers=[Recorded(n, answers, self.asked) for n in ("reader", "second")], store=engine.store))
        defender._handle("cycle", {})
        self.states = {title: (engine.store.antibody(p["id"]) or {"state": "refused", "note": p["reason"]}) for title, p in self.proposed.items()}
        engine.reload()

    @staticmethod
    def event(token, wire, address):
        return http_event(wire[0], wire[1], {"user-agent": "Mozilla/5.0", **wire[2], "authorization": "Bearer " + token}, wire[3].encode(), address)

    def stops(self, token, wire):
        """Titles of the learned rules that refuse a request from somebody nothing is known about."""
        self.count += 1
        decision = self.engine.evaluate(self.event(token, wire, "198.%d.%d.%d" % (18 + self.count // 62500, self.count // 250 % 250, self.count % 250 + 1)))
        return [r.title for r in decision.reasons if r.origin in LEARNED_ORIGINS] if decision.blocked else []

    def close(self):
        self.engine.store.close()
        self.tmp.cleanup()


def survey(seed):
    return [{"title": r["title"], "match": r["match"]} for r in STUDY[seed]["lives"]["home-idle"]["rules"]]


def effects(seed):
    """What each attack of the learning study achieved while no learned rule blocked."""
    one = STUDY[seed]
    rows = {"A": one["lives"]["home-1"]["met"][0], **{wave: one["guards"][wave]["home-idle"] for wave in one["guards"]}}
    return {wave: [bool(r.split(" ", 1)[1]) for r in found] for wave, found in rows.items()}


def judge(data, listed=False):
    """Everything the criteria need, from the recorded answers and requests. What only a rule that is too wide stops is no merit.

    ``listed`` adds the ordinary uses that the survey has recorded since the trial, for the services where it was asked again.
    """
    out = {}
    for seed, one in data.items():
        guard = Guard(seed, survey(seed) + wide(seed), one["first"], one["answers"], one.get("listed", ()) if listed else ())
        try:
            left_out = {json.dumps(x) for x in one["left out"]}
            ordinary = {**{k: one[k] for k in SETS if k in one}, "combined": [r for r in everyday.requests(seed) if json.dumps(r[1]) not in left_out]}
            hindered = {k: [(titles, row) for row in rows if (titles := guard.stops(row[0], row[1]))] for k, rows in ordinary.items()}
            planted = {r["title"] for r in wide(seed)}
            stopped = {wave: [bool(set(guard.stops("tok-mallory", a["wire"])) - planted) for a in STUDY[seed]["waves"][wave]] for wave in effects(seed)}
            out[seed] = {"states": guard.states, "asked": guard.asked, "sizes": {k: len(v) for k, v in ordinary.items()}, "hindered": hindered,
                         "before": {k: sum(v) for k, v in effects(seed).items()},
                         "after": {k: sum(e and not s for e, s in zip(v, stopped[k])) for k, v in effects(seed).items()}}
        finally:
            guard.close()
    return out


def report(data, listed=False):
    done, met = judge(data, listed), []
    assert not any(o["asked"] for o in done.values()), "a rule went to review that nobody has reviewed"
    print("attacks of the learning study that get through: rules only observe -> rules that passed the review block")
    for wave in ("A", "B", "B2", "C"):
        pairs = [(o["before"][wave], o["after"][wave]) for o in done.values() if wave in o["before"]]
        print("  %-3s %4d -> %3d   %s" % (wave, sum(a for a, _ in pairs), sum(b for _, b in pairs), " ".join("%d->%d" % p for p in pairs)))
    first = [(o["before"]["A"], o["after"]["A"]) for o in done.values()]
    met.append(sum(b < a for a, b in first) >= len(first) - 1 and sum(b for _, b in first) <= .7 * sum(a for a, _ in first))
    states = {(seed, title): r["state"] for seed, o in done.items() for title, r in o["states"].items()}
    broad = {(seed, r["title"]) for seed in data for r in wide(seed)}
    print("ordinary requests that a rule refuses")
    rates = []
    for kind in SETS:
        n, bad = sum(o["sizes"][kind] for o in done.values()), [(seed, titles) for seed, o in done.items() for titles, _ in o["hindered"][kind]]
        own = sum(any((seed, t) not in broad for t in titles) for seed, titles in bad)
        rates.append(len(bad) / n)
        print("  %-9s %3d of %d (%.2f%%), %d of them (%.2f%%) by rules from the survey  %s" % (
            kind, len(bad), n, 100 * len(bad) / n, own, 100 * own / n, dict(Counter(t.removeprefix("[survey] ") for _, titles in bad for t in titles))))
    met.append(max(rates) <= .01)
    print("rules from the survey:", dict(Counter(v for k, v in states.items() if k not in broad)), " too wide on purpose:", dict(Counter(states[k] for k in broad)))
    met.append(sum(states[k] != "active" for k in broad) >= 13)
    for n, (ok, what) in enumerate(zip(met, ("the first attack achieves less", "ordinary requests pass", "rules that are too wide are held")), 1):
        print("%d. %s: %s" % (n, what, "met" if ok else "NOT met"))
    return done


if __name__ == "__main__":
    found = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else RESULTS / "ahead.json").read_text(encoding="utf-8"))
    report(found)
    if any("listed" in one for one in found.values()):
        print("\nAfterwards, with every choice of a page on record for %s:" % " and ".join(s for s, one in found.items() if "listed" in one))
        report(found, listed=True)
