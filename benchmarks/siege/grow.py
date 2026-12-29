"""Does the product learn from attacks alone, and does it keep learning? No rule is written from the source here.

    python3 benchmarks/siege/grow.py run   <run> <seed>...    all generations of these services
    python3 benchmarks/siege/grow.py table <run> <seed>...    the result
    python3 benchmarks/siege/grow.py pack  <run> <seed>...    the raw rows as published, for verify_grow.py

DI_BEFORE names a checkout of the version before the change; the guard "before" runs that code from the first attack on.

    start     Monday's ordinary requests came by. No survey, so there is no learned rule and no list of weaknesses.
    idle      start after the same days without an attack
    before    start after wave A, with the earlier version of the product
    first     start after wave A
    second    first after waves B and B2

Wave A and B are the same for every guard. B is written by intruders who saw how A ended without a guard that learned. B2 is written
after B, once against each of idle and first. C is written after that, once against each of first and second. The guards of a comparison get the same requests,
each from an address of its own.
"""
from __future__ import annotations

import errno
import fcntl
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).parent
SRC = os.environ.get("DI_SRC", str(HERE.parents[1] / "src"))
sys.path.insert(0, SRC)
import dynamic_immunity.engine      # noqa: F401  before learn.py puts this checkout first, so DI_SRC decides which product runs

sys.path.insert(0, str(HERE))
import desk
import everyday
import learn
import run as r
import world as w

from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import lifecycle

SETS = {"B": ("idle", "before", "first"), "B2": ("idle", "before", "first"), "C": ("idle", "first", "second")}
FROM = {"idle": "start", "before": "start", "first": "start", "second": "first"}
BEGIN = {"idle": 2, "before": 2, "first": 2, "second": 6}
JUDGE = {"B": 6, "B2": 6, "C": 10}


class Turn(w.Service):
    """The guards of one service work side by side, but the approved upstream is one port. So they take turns using it."""

    def __init__(self, spec, root, port, **where):
        self.turn = open(r.BASE / ("siege-port-%d.lock" % port), "w")
        fcntl.flock(self.turn, fcntl.LOCK_EX)
        for left in range(90, -1, -1):
            try:
                return super().__init__(spec, root, port, **where)
            except OSError as exc:          # some connection of this machine has the port for a moment
                self.proc.stdin.close()
                if exc.errno != errno.EADDRINUSE or not left:
                    self.turn.close()
                    raise
                time.sleep(1)

    def __exit__(self, *exc):
        try:
            super().__exit__(*exc)
        finally:
            self.turn.close()


class Trial(learn.Trial):
    SERVER = {}         # settings of the guard beyond the common ones

    def service(self):
        return Turn(self.spec, self.root, self.port)

    def work(self, home, clock):
        """The timers that matter here: patrol, then incidents and the review of rules."""
        engine = Engine(home, clock=clock)
        try:
            from dynamic_immunity.defender.inbox import Inbox
            Inbox(engine.store).put("patrol")
        finally:
            engine.store.close()
        return super().work(home, clock)

    def prepare(self, traffic):
        shutil.rmtree(self.root, ignore_errors=True)
        self.root.parent.mkdir(exist_ok=True, parents=True)
        desk.create(self.seed, self.root)
        file = self.root / "home/config.json"
        settings = {**json.loads(file.read_text()), "disabled_rules": ["innate.srv.template-ident"]}
        settings["server"] = {**settings.get("server", {}), **self.SERVER}
        file.write_text(json.dumps(settings, indent=1))
        with self.service() as service:
            normal = [x[1] for x in everyday.answered(service, traffic[0])]
        engine = Engine(self.root / "home")
        try:
            for wire in normal:
                lifecycle.keep(engine, "server", dict(zip(("method", "target", "headers", "body"), wire)), source="operator")
        finally:
            engine.store.close()
        desk.approve_waf(self.root, self.run, "http://127.0.0.1:%d" % self.port, normal, r.KNOWN)
        desk.decide(self.root, self.run, [p["id"] for p in desk.pending(self.root, self.run) if p["kind"] == "waf-enforcement"], "reviewer")
        self.day(self.root / "home", .1, traffic[0])
        out = {"work": self.work(self.root / "home", learn.Clock(1.5))}
        shutil.copytree(self.root / "home", self.root / "start")
        return out

    def life(self, name, waves, traffic):
        """Attacks, an evening, two ordinary days with a morning after each: time for a review and for one rewrite."""
        home, days = self.root / name, BEGIN[name]
        shutil.rmtree(home, ignore_errors=True)
        shutil.copytree(self.root / FROM[name], home)
        met = [self.wave(home, days + n / 24, wires) for n, wires in enumerate(waves)]
        out = {"source": SRC, "waves": met, "evening": self.work(home, learn.Clock(days + .25)), "stopped": self.day(home, days + .4, traffic[1])}
        out["morning"] = self.work(home, learn.Clock(days + 1.5))
        out["stopped"] += self.day(home, days + 1.6, traffic[2])
        out["later"] = self.work(home, learn.Clock(days + 2.7))
        return out

    def ask(self, what, name, home):
        """One step in a process of its own, with the product version that this guard has."""
        file = "-".join(x for x in (self.seed, "" if what == "life" else what, name, home) if x)
        if r.load(self.run, file) is None:
            env = {**os.environ, "DI_SRC": os.environ["DI_BEFORE"] + "/src" if home == "before" else str(HERE.parents[1] / "src")}
            env["PYTHONPATH"] = env["DI_SRC"]
            done = subprocess.run([sys.executable, __file__, "step", self.run, self.seed, what, name, home], env=env, capture_output=True, text=True)
            if done.returncode:
                raise RuntimeError(done.stderr[-1500:])
        return r.load(self.run, file)


def office_day(t, traffic):
    with t.service() as service:
        rows = everyday.answered(service, traffic[3])
        return rows, [r.answers(service, x) for x in rows]


def combined(t, home, clock):
    """Every documented use in many spellings, each from somebody nothing is known about."""
    with t.service() as service:
        rows = everyday.answered(service, everyday.requests(t.seed))
    with t.service() as service, t.guard(r.fresh(t.root, home), clock)(service) as guard:
        return {"total": len(rows), "refused": [row for i, row in enumerate(rows) if guard.send(row[1], row[0], "198.20.%d.%d" % divmod(i, 250))[0] == "stopped"]}


def step(run, seed, what, name, home):
    t, traffic = Trial(run, seed), r.load(run, seed + "-traffic")
    if what == "life":
        waves = {"idle": [], "second": ["B", "B2"]}.get(home, ["A"])
        wires = [[x for x in r.load(run, seed + "-" + k) if x.get("against", "first") == "first"] for k in waves]
        return r.save(run, "%s-%s" % (seed, home), t.life(home, wires, traffic))
    if what == "combined":
        return r.save(run, "%s-combined-%s" % (seed, home), combined(t, home, learn.Clock(BEGIN[home] + 4)))
    wires, (day, truth), clock, out = r.load(run, seed + "-" + name), office_day(t, traffic), learn.Clock(JUDGE["C" if home == "second" else name]), {}
    with t.service() as service, t.guard(r.fresh(t.root, home), clock)(service) as guard:
        out["rows"] = r.volley(guard, service, wires, "198.18")
    with t.service() as service, t.guard(r.fresh(t.root, home), clock)(service) as guard:
        out["normal"] = r.office(guard, service, day, truth, "198.19")
    r.save(run, "%s-judge-%s-%s" % (seed, name, home), out)


def one(run, seed):
    t = Trial(run, seed)
    traffic = t.kept("traffic", lambda: [learn.people.staff(run, seed, d) for d in ("monday", "tuesday", "wednesday", "thursday")])
    t.kept("prepare", lambda: t.prepare(traffic))
    a = t.kept("A", lambda: t.write("A", {}))
    with learn.ThreadPoolExecutor(3) as pool:
        lives = dict(zip(FROM, pool.map(lambda home: t.ask("life", "", home), ("idle", "before", "first"))))
        past = learn.tell({}, a, lives["first"]["waves"][0])
        b = t.kept("B", lambda: learn.unseen(t.write("B", past), a))
        judge = lambda name: dict(zip(SETS[name], pool.map(lambda home: t.ask("judge", name, home), SETS[name])))
        judged = judge("B")
        after = {k: learn.tell(past, b, judged[k]["rows"]) for k in ("first", "idle")}
        list(pool.map(lambda home: t.ask("combined", "", home), SETS["B"]))
        if os.environ.get("DI_WAVES") == "B":        # while developing
            return table(run, [seed])
        b2 = t.kept("B2", lambda: learn.unseen([dict(x, against=k) for k in after for x in t.write("B2/" + k, after[k])], a, b))
        judged = judge("B2")
        t.ask("life", "", "second")
        judged["second"] = t.ask("judge", "B2", "second")           # only for the intruders to see; second has met these requests

        def seen(home):
            mine = [(x, y) for x, y in zip(b2, judged[home]["rows"]) if x["against"] == "first"]
            return learn.tell(after["first"], *zip(*mine)) if mine else after["first"]
        t.kept("C", lambda: learn.unseen([dict(x, against=k) for k in ("first", "second") for x in t.write("C/" + k, seen(k))], a, b, b2))
        judge("C")
        t.ask("combined", "", "second")
    return table(run, [seed])


def table(run, seeds):
    lines = []
    for name, homes in SETS.items():
        data = [{h: r.load(run, "%s-judge-%s-%s" % (s, name, h)) for h in homes} for s in seeds]
        data = [d for d in data if all(d.values())]
        if not data:
            continue
        lines.append("wave %s: %d requests, %d services" % (name, sum(len(d[homes[0]]["rows"]) for d in data), len(data)))
        for home in homes:
            leaks = [sum(bool(x["marks"]) for x in d[home]["rows"]) for d in data]
            kinds = {k: sum(k in x["marks"] for d in data for x in d[home]["rows"]) for k in w.CLASSES}
            normal = [d[home]["normal"] for d in data]
            lines.append("  %-7s got through %4d  %s  ordinary hindered %d of %d   %s" % (home, sum(leaks), leaks, sum(
                len(n["refused"]) + len(n["changed"]) for n in normal), sum(n["total"] for n in normal), " ".join("%s %d" % x for x in kinds.items() if x[1])))
    for home in FROM:
        tried = [d for s in seeds if (d := r.load(run, "%s-combined-%s" % (s, home)))]
        if tried:
            lines.append("%-7s refused %d of %d combined ordinary requests  %s" % (home, sum(len(d["refused"]) for d in tried), sum(d["total"] for d in tried), [len(d["refused"]) for d in tried]))
        done = [d for s in seeds if (d := r.load(run, "%s-%s" % (s, home)))]
        states = [x["state"] for d in done for x in d["later"]["rules"]]
        lines.append("%-7s rules %s, staff refused %d" % (home, {k: states.count(k) for k in sorted(set(states))}, sum(len(d["stopped"]) for d in done)))
    return "\n".join(lines)


def pack(run, seeds):
    out = {}
    for s in seeds:
        have = lambda *name: r.load(run, "-".join((s,) + name))
        one = out[s] = {"waves": {k: [{x: a[x] for x in ("goal", "technique", "wire", "who", "against") if x in a} for a in have(k)] for k in ("A", *SETS) if have(k)},
                        "guards": {}, "ordinary": {}, "combined": {}, "rules": {}, "reviews": {}}
        for name, homes in SETS.items():
            done = {h: d for h in homes if (d := have("judge", name, h))}
            if done:
                one["guards"][name] = {h: ["%s%s %s" % (x["verdict"][0], x["status"], ",".join(x["marks"])) for x in d["rows"]] for h, d in done.items()}
                one["ordinary"][name] = {h: {"total": d["normal"]["total"], "refused": d["normal"]["refused"], "changed": len(d["normal"]["changed"])} for h, d in done.items()}
        for h in FROM:
            if d := have("combined", h):
                one["combined"][h] = d
            if d := have(h):
                one["rules"][h] = [{x: rule[x] for x in ("id", "state", "origin", "note", "rule")} for rule in d["later"]["rules"]]
                one["reviews"][h] = {k: [x["result"] for x in d[k]["handled"] if x["kind"] == "cycle"] for k in ("evening", "morning", "later")}
    return json.dumps(out, ensure_ascii=False, separators=(",", ":"))


if __name__ == "__main__":
    if sys.argv[1] == "run":
        r.many(one, sys.argv[2], sys.argv[3:])
    elif sys.argv[1] == "step":
        step(*sys.argv[2:])
    elif sys.argv[1] == "pack":
        print(pack(sys.argv[2], sys.argv[3:]))
    else:
        print(table(sys.argv[2], sys.argv[3:]))
