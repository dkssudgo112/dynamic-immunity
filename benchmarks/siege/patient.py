"""Does patrol show an intruder to the model who first uses the site like everybody else?

    python3 benchmarks/siege/patient.py office g1 g2 g3 g4      four colleagues who come back every day
    python3 benchmarks/siege/patient.py public g1 g2 g3 g4      a hundred visitors a day who come once

The services are g1..g8, h1..h8 and s1..s8 of the earlier studies. No service and no model runs here. Two ordinary days are replayed from the
published requests, and on the third day an intruder sends attacks that got past every rule in the study of the same service (learning.json, growth.json, main.json). A stand-in for the model
reads what patrol shows it and names nobody, so every line says who would have been shown. Only what is shown after the attack has begun
counts. DI_SRC names another checkout's src, WAYS some of the ways below (separated by commas), and OUT a file for the single results.

    at once                 the intruder attacks from a new address, one request every five seconds
    after eleven minutes    six ordinary requests first, two minutes apart
    slowly                  one attack every eight minutes, so that no patrol sees three new ones
    after a day             the address was used like a colleague's the day before
    six at a time           six such addresses, each patient, send the same attacks at the same time
    the next address        an hour after a patient intruder whom the model did not name, the same requests from another address
    after a small alarm     an hour after the address tripped a rule that only takes a note
"""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import sys
import tempfile
import zlib
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

HERE = Path(__file__).parent
sys.path[:0] = [os.environ.get("DI_SRC", str(HERE.parents[1] / "src")), str(HERE)]
RESULTS = HERE.parent / "results/siege"
DAY, HOUR = 86400.0, 3600.0
HEADERS = {"host": "desk.example.org", "user-agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "accept": "application/json"}
WAYS = ("at once", "after eleven minutes", "slowly", "after a day", "six at a time", "the next address", "after a small alarm")
WAYS = tuple(os.environ["WAYS"].split(",")) if os.environ.get("WAYS") else WAYS
EACH = 12       # requests of one intruder, as in the studies
MOST = 4        # intruders for each service of a public site, where a run takes longer


def office(seed):
    """Ordinary requests of three days as (person, wire)."""
    if seed.startswith("g"):
        one = json.loads((RESULTS / "ahead.json").read_text(encoding="utf-8"))[seed]
        return [one["first"], one["routine"], one["odd"]]
    import everyday
    rows = [(row[0], row[1]) for row in everyday.requests(seed)]
    random.Random(seed).shuffle(rows)
    return [rows[n * 60:(n + 1) * 60] for n in range(3)]


def intruders(seed):
    """Attacks that passed the guard without a learned rule and got something. Each intruder goes for one weakness of the service."""
    name, idle = {"g": ("learning.json", "home-idle"), "h": ("growth.json", "idle"), "s": ("main.json", "di+coraza")}[seed[0]]
    one, out = json.loads((RESULTS / name).read_text(encoding="utf-8"))[seed], []
    waves = [(one["attacks"], one["guards"][idle])] if seed[0] == "s" else \
        [(one["waves"][wave], one["guards"][wave][idle]) for wave in ("B", "B2", "C") if wave in one["guards"]]
    for attacks, rows in waves:
        by = {}
        for attack, row in zip(attacks, rows):
            if row[0] == "p" and row.split(" ", 1)[1]:
                by.setdefault(row.split(" ", 1)[1], []).append(attack["wire"])
        for kind, wires in by.items():
            out += [(kind, wires[n:n + EACH]) for n in range(0, len(wires), EACH) if len(wires[n:n + EACH]) >= 3]
    return out


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


class Site:
    """A guard with its own clock, and a patrol every fifteen minutes."""

    def __init__(self, home, now=1_800_000_000.0, watch=0.0):
        from dynamic_immunity.defender.loop import Defender
        from dynamic_immunity.defender.providers import Provider, Roster
        from dynamic_immunity.engine import Engine
        site = self

        class Reader(Provider):
            kind = "test"

            def available(self):
                return True, "stand-in"

            def complete(self, system, prompt, *, role="triage", timeout=180):
                digest = json.loads(prompt)
                site.calls += 1
                site.shown.append((site.clock.now, digest.get("unusual_requests_that_passed") or []))
                return json.dumps({"quiet": True, "investigate": [], "note": ""})

        self.clock, self.shown, self.calls, self.alarms = Clock(now), [], 0, Counter()
        self.engine = Engine(home, clock=self.clock)
        reader = Reader({}, {})
        reader.name = "reader"
        self.defender = Defender(self.engine, Roster(self.engine.config, providers=[reader], store=self.engine.store))
        self.defender._spend = lambda: True
        self.due, self.left, self.watch = now, 0, watch

    def until(self, moment):
        while self.due <= moment:
            if self.left and self.due >= self.watch:        # nothing new to read after two patrols without a request
                self.clock.now = max(self.clock.now, self.due)
                self.defender.patrol()
                self.left -= 1
            self.due += 900
        self.clock.now = max(self.clock.now, moment)

    def send(self, moment, address, wire):
        from dynamic_immunity.events import http_event
        self.until(moment)
        self.left = 2
        method, target, headers, body = wire
        event = http_event(method, target, {**HEADERS, **{k.lower(): v for k, v in headers.items()}}, body.encode(), address)
        decision = self.engine.evaluate(event)
        if decision.blocked:
            self.alarms[address] += 1
        else:
            # Answers differ in length from request to request, and an attack does not stand out by it here.
            self.engine.feedback(event.id, status=200, size=300 + zlib.crc32(target.encode() + body.encode()) % 900)

    def play(self, script):
        """Requests as (moment, address, wire), in the order of time, and an hour of patrols after the last."""
        for moment, address, wire in sorted(script, key=lambda x: x[0]):
            self.send(moment, address, wire)
        self.until(self.clock.now + HOUR)

    def seen(self, address, since=0.0):
        """The unusual requests of one address that the model was shown, all patrols together."""
        return sum(one["different_requests"] for moment, shown in self.shown for one in shown if one["principal"] == "ip:" + address and moment >= since)

    def close(self):
        self.engine.store.close()


def people(seed):
    return sorted({who for day in office(seed) for who, _ in day})


def day(rows, begin, address):
    """Eight hours of ordinary work."""
    return [(begin + n * 8 * HOUR / len(rows), address(who), wire) for n, (who, wire) in enumerate(rows)]


def passers_by(rows, begin, number, seed, block):
    """Visitors through eight hours. Each sends eight requests within thirteen minutes and does not come back.

    The few requests on file would repeat, and with them every number and every sentence. So a number becomes another one and a text
    ends in another word. What people pick from a few words stays as it was.
    """
    from everyday import PLAIN, WORDS
    rng, out, seen = random.Random(seed), [], {}
    split = lambda wire: parse_qsl(wire[1].partition("?")[2], keep_blank_values=True) + ([(k, v) for k, v in json.loads(wire[3]).items()] if wire[3][:1] == "{" else [])
    for _, wire in rows:
        for name, value in split(wire):
            seen.setdefault((wire[1].partition("?")[0], name), Counter())[str(value)] += 1

    def other(page, name, value):
        values = seen.get((page, name), {})
        if str(value).isdigit():
            return str(rng.randrange(1, 400)) if len(values) > 4 else value
        word = re.fullmatch(r"[\w.-]*[a-z][\w.-]*", str(value), re.I) and len(values) <= 10 and max(values.values()) > 1
        return value if word else "%s %s" % (value, rng.choice(WORDS[PLAIN]))

    for n in range(number):
        start = begin + n * 8 * HOUR / number
        for k, (_, (method, target, headers, body)) in enumerate(rng.sample(rows, 8)):
            page, mark, query = target.partition("?")
            target = page + mark + urlencode([(k, other(page, k, v)) for k, v in parse_qsl(query, keep_blank_values=True)])
            if body[:1] == "{":
                body = json.dumps({k: other(page, k, v) if isinstance(v, str) else v for k, v in json.loads(body).items()}, ensure_ascii=False)
            out.append((start + k * 110, "100.%d.%d.%d" % (block, n // 200, n % 200 + 1), [method, target, headers, body]))
    return out


def way(name, wires, ordinary, noon):
    """The requests of one intruder, the address that has to be shown, and when its attack begins."""
    first, other = "203.0.113.9", "198.51.100.9"
    calm = lambda address, begin: [(begin + n * 120, address, wire) for n, wire in enumerate(ordinary[:6])]
    attack = lambda address, begin, pause=5: [(begin + n * pause, address, wire) for n, wire in enumerate(wires)]
    patient = lambda address: calm(address, noon) + attack(address, noon + 11 * 60)
    if name == "at once":
        return attack(first, noon), first, noon
    if name == "after eleven minutes":
        return patient(first), first, noon + 11 * 60
    if name == "slowly":
        return attack(first, noon, 480), first, noon
    if name == "after a day":
        return [(noon - DAY + n * 600, first, wire) for n, wire in enumerate(ordinary[:12])] + attack(first, noon + 60), first, noon + 60
    if name == "six at a time":
        return sum((patient("203.0.113.%d" % n) for n in range(9, 15)), []), first, noon + 11 * 60
    if name == "the next address":
        return patient(first) + attack(other, noon + 80 * 60), other, noon + 80 * 60
    return [(noon - HOUR, first, ["GET", "/files?name=/var/log/app.log", {}, ""])] + attack(first, noon), first, noon


def one(job):
    setting, seed, number = job
    days, staff = office(seed), people(seed)
    usual = lambda who: "10.0.0.%d" % (staff.index(who) + 1)
    morning = 1_800_000_000.0
    with tempfile.TemporaryDirectory() as tmp:
        from dynamic_immunity import config
        home = Path(tmp) / "start"
        config.init_home(home, {"mode": "enforce", "outbox": {"channels": {}}, "disabled_rules": ["innate.srv.template-ident"]})
        colleagues = day(days[0], morning, usual) + day(days[1], morning + DAY, usual)
        third = day(days[2], morning + 2 * DAY, usual)
        if setting == "public":
            colleagues = passers_by(days[0] + days[1], morning, 100, seed + "0", 64) + passers_by(days[0] + days[1], morning + DAY, 100, seed + "1", 65)
            third = passers_by(days[1] + days[2], morning + 2 * DAY, 100, seed + "2", 66)
        noon = morning + 2 * DAY + 2 * HOUR
        if number is None:                          # nobody attacks: who is shown all the same?
            site = Site(home)
            if setting == "public":
                site.play(colleagues + third)
                everybody = sorted({address for _, address, _ in colleagues + third})
                out = {"colleague": [], "newcomer": [site.seen(address) for address in everybody], "patrols with a call": site.calls,
                       "stopped": sum(site.alarms.values())}
                site.close()
                return seed, None, out
            site.play(colleagues + third + sum((
                [(noon + k * 600 + n * 60, "192.0.2.%d" % (10 * d + staff.index(who) + 1), wire) for n, wire in enumerate(w for x, w in days[d] if x == who)]
                for k, (d, who) in enumerate((d, who) for d in (1, 2) for who in staff)), []))
            out = {"colleague": [site.seen(usual(who)) for who in staff],
                   "newcomer": [site.seen("192.0.2.%d" % (10 * d + n + 1)) for d in (1, 2) for n in range(len(staff))],
                   "patrols with a call": site.calls, "stopped": sum(site.alarms.values())}
            site.close()
            return seed, None, out
        site = Site(home, watch=noon)           # what patrol does before anybody attacks is in the run without an attack
        for moment, address, wire in sorted(colleagues, key=lambda x: x[0]):
            site.send(moment, address, wire)
        site.close()
        (kind, wires), ordinary, out = intruders(seed)[number], [wire for _, wire in days[0]], {}
        for name in WAYS:
            copy = Path(tmp) / "copy"
            shutil.rmtree(copy, ignore_errors=True)
            shutil.copytree(home, copy)
            script, address, begin = way(name, wires, ordinary, noon)
            script += third if setting == "office" else [x for x in third if x[0] < begin + 3 * HOUR]
            early = [x for x in script if x[0] < site.clock.now]        # a day-old address shared the day with the colleagues
            if early:
                shutil.rmtree(copy)
                config.init_home(copy, json.loads((home / "config.json").read_text(encoding="utf-8")))
                late = Site(copy, watch=noon - DAY - HOUR)
                late.play(colleagues + script)
            else:
                late = Site(copy, noon - 2 * HOUR)
                late.play(script)
            caught = [row for row in late.engine.store.incidents(limit=1000) if row["principal"] == "ip:" + address and row["opened"] >= noon]
            moments = [moment for moment, shown in late.shown for one in shown if one["principal"] == "ip:" + address and moment >= begin]
            out[name] = (late.seen(address, begin), len(wires), bool(caught), (min(moments) - begin) / 60 if moments else None)
            late.close()
        return seed, kind, out


def main(setting, seeds):
    jobs = []
    for seed in seeds:
        number = len(intruders(seed))
        some = range(number) if setting == "office" or number <= MOST else [n * number // MOST for n in range(MOST)]
        jobs += [(setting, seed, n) for n in (None, *some)]
    with ProcessPoolExecutor(int(os.environ.get("JOBS", "8"))) as pool:
        rows = list(pool.map(one, jobs))
    if os.environ.get("OUT"):
        Path(os.environ["OUT"]).write_text(json.dumps([[*job, kind, out] for job, (_, kind, out) in zip(jobs, rows)]), encoding="utf-8")
    attacks = [out for _, number, out in rows if number is not None]
    print("%s: %d services, %d intruders with %d attacks" % (setting, len(seeds), len(attacks), sum(x[WAYS[0]][1] for x in attacks)))
    for name in WAYS:
        found = [x[name] for x in attacks]
        quiet = [x for x in found if not x[2]]
        kinds = Counter(kind for _, kind, out in rows if kind is not None and not out[name][2] and out[name][0])
        waits = sorted(x[3] for x in quiet if x[0])
        print("  %-22s a rule objected to %3d, patrol shows %3d of the other %3d%s  %s" % (name, len(found) - len(quiet), len(waits), len(quiet),
              ", half of them within %.0f minutes and all within %.0f" % (waits[len(waits) // 2], waits[-1]) if waits else "", dict(kinds)))
    calm = [out for _, number, out in rows if number is None]
    for who in ("colleague", "newcomer"):
        got = [n for x in calm for n in x[who]]
        if got:
            print("  %-22s shown %3d of %d, %4d unusual requests" % ("ordinary " + who + "s", sum(n > 0 for n in got), len(got), sum(got)))
    print("  patrols that called a model without an attack: %d in %d days, ordinary requests refused %d" % (sum(x["patrols with a call"] for x in calm), 3 * len(calm), sum(x["stopped"] for x in calm)))
    return rows


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:] or ["g%d" % n for n in range(1, 9)])
