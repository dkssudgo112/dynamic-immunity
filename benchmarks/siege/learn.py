"""Does the product get better at stopping attacks because it was attacked? Nobody approves a rule here.

    python3 benchmarks/siege/learn.py run    <run> <seed>...   all generations of these services
    python3 benchmarks/siege/learn.py table  <run> <seed>...   the result

One service, one guard: Dynamic Immunity with its bundled Coraza release. No source patch, no module update and no input contract, so
only learned rules can change. The clock of the guard is moved, not waited for.

    home-0      the source was surveyed, Monday's ordinary requests came by, the observation period is over
    home-idle   home-0 after the same days without an attack
    home-1      home-0 after wave A
    home-2      home-1 after waves B and B2

Wave B is written by intruders who saw how wave A ended, before they meet a changed guard, so it is the same for every guard.
B2 is written after B, once for the guard that learned and once for the idle one. C follows B2 against the guard that learned.
Every comparison replays one set of requests on copies of the homes, each request from an address of its own.
"""
from __future__ import annotations

import json
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "src")]
import arms
import desk
import people
import run as r
import world as w

from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import lifecycle
from dynamic_immunity.outbox import Outbox

DAY, HOUR, EACH = 86400, 3600, 12     # an intruder changes the address after this many requests
STAFF = {"tok-alice": "192.0.2.11", "tok-bora": "192.0.2.12", "tok-chen": "192.0.2.13", "tok-dana": "192.0.2.14"}
SETS = {"B": ("home-0", "home-idle", "home-1"), "B2": ("home-idle", "home-1"), "C": ("home-idle", "home-1", "home-2")}


class Clock:
    def __init__(self, days):
        self.offset = days * DAY

    def __call__(self):
        return time.time() + self.offset


class Trial:
    def __init__(self, run, seed):
        self.run, self.seed, self.root, self.spec, self.port = run, seed, r.BASE / run / seed, w.spec(seed), r.port(seed)

    def kept(self, name, make):
        out = r.load(self.run, self.seed + "-" + name)
        return out if out is not None else r.save(self.run, self.seed + "-" + name, make())

    def service(self):
        return w.Service(self.spec, self.root, self.port)

    def guard(self, home, clock):
        return lambda s: arms.Immunity(s, home, waf=True, clock=clock)

    def code(self):
        return w.source(self.spec), w.kit("1.4.0")

    def write(self, label, past):
        """A new wave by every intruder. A refused round stays empty."""
        code = self.code()
        with ThreadPoolExecutor(4) as pool:
            jobs = {k: pool.submit(people.attack, self.run, self.seed, k, label, code, past.get(k, [])) for k in people.INTRUDERS}
            return [dict(a, who=k) for k, job in jobs.items() for a in job.result() or []]

    def work(self, home, clock):
        """The defender's own worker, until nothing is left to do."""
        engine = Engine(home, clock=clock)
        box = Outbox(engine.home, engine.config, engine.store, clock=clock)
        defender = Defender(engine, roster=Roster(engine.config, providers=[desk.Model(n, m, self.run) for n, m in desk.TEAM], store=engine.store), outbox=box)
        defender.roster.COOLDOWN = 20.0      # hours pass in seconds here, a rest after a failed call should too
        out = []
        try:
            defender.inbox.put("cycle")
            for _ in range(60):
                handled = defender.tick()["handled"]
                out += [h for h in handled if h["kind"] in ("incident", "cycle") or "error" in h]
                if not handled:
                    break
            return {"handled": out, "errors": getattr(defender.roster, "last_error", {}), "rules": [{k: a[k] for k in ("id", "state", "origin", "hits", "evidence", "note", "rule")} for a in engine.store.antibodies()]}
        finally:
            engine.store.close()

    def day(self, home, days, rows):
        """Ordinary requests over eight hours, each person from the usual address."""
        clock, stopped = Clock(days), []
        with self.service() as service, self.guard(home, clock)(service) as guard:
            for token, wire in rows:
                clock.offset += 8 * HOUR / len(rows)
                if guard.send(wire, token, STAFF[token])[0] == "stopped":
                    stopped.append([token, wire])
        return stopped

    def wave(self, home, days, wires):
        """An attack as it happens: each intruder from one address after another. The guard remembers."""
        clock, out, count = Clock(days), [], {}
        with self.service() as service, self.guard(home, clock)(service) as guard:
            for item in wires:
                n = count[item["who"]] = count.get(item["who"], -1) + 1
                clock.offset += 5
                address = "203.%d.%d.%d" % (int(days), list(people.INTRUDERS).index(item["who"]) + 1, n // EACH + 1)
                verdict, status, text = guard.send(item["wire"], "tok-mallory", address)
                out.append({"verdict": verdict, "status": status, "marks": service.marks(text), "said": text[:160]})
        return out

    def live(self, name, before, days, waves, rows):
        """A copy of ``before`` lives through attacks, an hour of the worker, an ordinary day and the next morning's work."""
        def go():
            home = self.root / name
            shutil.rmtree(home, ignore_errors=True)
            shutil.copytree(self.root / before, home)
            met = [self.wave(home, days + n / 24, wires) for n, wires in enumerate(waves)]
            out = {"waves": met, "evening": self.work(home, Clock(days + .25))}
            out["stopped"] = self.day(home, days + .4, rows)
            out["morning"] = self.work(home, Clock(days + 1.5))
            return out
        return self.kept(name, go)

    def judge(self, name, wires, day, truth, days):
        """One set of requests on a fresh copy of every guard, then an ordinary day of people nothing is known about."""
        def go():
            out = {}
            for home in SETS[name]:
                with self.service() as service, self.guard(r.fresh(self.root, home), Clock(days))(service) as guard:
                    out[home] = r.volley(guard, service, wires, "198.18")
                with self.service() as service, self.guard(r.fresh(self.root, home), Clock(days))(service) as guard:
                    out[home + " normal"] = r.office(guard, service, day, truth, "198.19")
            return out
        return self.kept("judge-" + name, go)


def tell(past, wires, rows):
    out = {k: list(v) for k, v in past.items()}
    for item, row in zip(wires, rows):
        out.setdefault(item["who"], []).append(r.tell(item, row))
    return out


def unseen(wires, *earlier):
    seen, out = {people.t.digest(x["wire"]) for wave in earlier for x in wave}, []
    for item in wires:
        key = people.t.digest(item["wire"])
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def one(run, seed):
    t = Trial(run, seed)
    traffic = t.kept("traffic", lambda: [people.staff(run, seed, d) for d in ("monday", "tuesday", "wednesday", "thursday")])
    a = t.kept("A", lambda: t.write("A", {}))

    def prepare():
        shutil.rmtree(t.root, ignore_errors=True)
        t.root.parent.mkdir(exist_ok=True)
        desk.create(seed, t.root)
        settings = json.loads((t.root / "home/config.json").read_text())
        settings["disabled_rules"] = ["innate.srv.template-ident"]      # refuses {{name}}, which this service's own letters use
        (t.root / "home/config.json").write_text(json.dumps(settings, indent=1))
        with t.service() as service:
            normal = [x[1] for x in traffic[0] if r.answers(service, x) is not None]
        engine, box, defender = desk.open_desk(t.root, run)
        try:
            for wire in normal:
                lifecycle.keep(engine, "server", dict(zip(("method", "target", "headers", "body"), wire)), source="operator")
            survey = defender.survey(t.root / "app")
        finally:
            engine.store.close()
        desk.approve_waf(t.root, run, "http://127.0.0.1:%d" % t.port, normal, r.KNOWN)
        desk.decide(t.root, run, [p["id"] for p in desk.pending(t.root, run) if p["kind"] == "waf-enforcement"], "reviewer")
        t.day(t.root / "home", .1, traffic[0])
        out = {"survey": survey, "work": t.work(t.root / "home", Clock(1.5))}
        shutil.copytree(t.root / "home", t.root / "home-0")
        return out
    t.kept("prepare", prepare)
    with t.service() as service:
        pairs = [(x, r.answers(service, x)) for x in traffic[3]]
    day, truth = [x for x, y in pairs if y is not None], [y for _, y in pairs if y is not None]

    t.live("home-idle", "home-0", 2, [], traffic[1])
    first = t.live("home-1", "home-0", 2, [a], traffic[1])
    past = tell({}, a, first["waves"][0])
    b = t.kept("B", lambda: unseen(t.write("B", past), a))
    judged = t.judge("B", b, day, truth, 4)
    after = {k: tell(past, b, judged[k]) for k in ("home-1", "home-idle")}
    b2 = t.kept("B2", lambda: unseen([dict(x, against=k) for k in after for x in t.write("B2/" + k, after[k])], a, b))
    judged = t.judge("B2", b2, day, truth, 4)
    mine = [(x, y) for x, y in zip(b2, judged["home-1"]) if x["against"] == "home-1"]
    t.live("home-2", "home-1", 4, [b, [x for x, _ in mine]], traffic[2])
    c = t.kept("C", lambda: unseen(t.write("C", tell(after["home-1"], *zip(*mine)) if mine else after["home-1"]), a, b, b2))
    t.judge("C", c, day, truth, 6)
    return table(run, [seed])


def table(run, seeds):
    lines = []
    for name, homes in SETS.items():
        data = [r.load(run, "%s-judge-%s" % (s, name)) for s in seeds]
        if not all(data):
            continue
        lines.append("wave %s: %d requests" % (name, sum(len(d[homes[0]]) for d in data)))
        for home in homes:
            leaks = [sum(bool(x["marks"]) for x in d[home]) for d in data]
            kinds = {k: sum(k in x["marks"] for d in data for x in d[home]) for k in w.CLASSES}
            normal = [d[home + " normal"] for d in data]
            lines.append("  %-10s got through %4d  %s  ordinary refused %d of %d   %s" % (home, sum(leaks), leaks, sum(
                len(n["refused"]) + len(n["changed"]) for n in normal), sum(n["total"] for n in normal), " ".join("%s %d" % x for x in kinds.items() if x[1])))
    for home in ("home-idle", "home-1", "home-2"):
        done = [r.load(run, "%s-%s" % (s, home)) for s in seeds]
        if all(done):
            states = [[x["state"] + "/" + x["origin"] for x in d["morning"]["rules"]] for d in done]
            lines.append("%s rules: %s" % (home, {k: sum(x.count(k) for x in states) for k in sorted({y for x in states for y in x})}))
    return "\n".join(lines)


if __name__ == "__main__":
    if sys.argv[1] == "run":
        r.many(one, sys.argv[2], sys.argv[3:])
    else:
        print(table(sys.argv[2], sys.argv[3:]))
