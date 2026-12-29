"""Does experience reach a new service when nobody types a command, and does the guard keep others out of what is for administrators?

    python3 benchmarks/siege/alone.py chain  <run> <chain>...                five or six services are attacked one after the other
    python3 benchmarks/siege/alone.py test   <run> <chain>... -- <seed>...   new services join the teachers, and are judged
    python3 benchmarks/siege/alone.py table  <run> <chain>... -- <seed>...
    python3 benchmarks/siege/alone.py pack   <run> <chain>... -- <seed>...   the raw rows, for verify_alone.py

Every service has a guard and a worker of its own, and each chain has a guard that teaches. They exchange cases and guides over the
signed transport on 127.0.0.1. Only the worker acts. The services of a chain come from earlier studies and meet the first attack
that was written for them then, each with the guide that the ones before have led to. On a new service the worker takes the
guide, writes rules after the first ordinary day, and has them reviewed after they observed.

    idle      the product with its defaults
    seed      a worker that prepares its service with the guide that ships, without a teacher. Requests alone are judged
    rules     the same with the teacher's guide
    before    rules, and the check for the owner of a record, as in the version before
    auto      everything: with the check for administrators as well
"""
from __future__ import annotations

import json
import os
import random
import shutil
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "src")]
import carry
import desk
import everyday
import grow
import learn
import people
import run as r
import world as w

from dynamic_immunity import config, experience, fleet, lessons, owners, weak_spots
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.engine import Engine
from dynamic_immunity.outbox import Outbox

POOL, LENGTH, SECRET = "g1 g2 g3 g4 g5 g6 g7 g8 h1 h2 h3 h4".split(), int(os.environ.get("DI_LENGTH", 5)), "siege-local-only-" + "s" * 32
os.environ[lessons.TOKEN_ENV] = SECRET


WRITTEN = "x3 x4 x5 x6 x7 x8 x9 x13 x17 x18 x19 x21 x23 x24".split()       # by a model, and used up by earlier tests


def order(chain):
    """The services of a chain. ``a`` and ``b`` were attacked in the first study, services of the generator only."""
    rng = random.Random("alone-" + chain)
    if chain in ("a", "b") or "DI_LENGTH" in os.environ:
        return rng.sample(POOL, LENGTH)
    return rng.sample(sorted(rng.sample(POOL, 3) + rng.sample(WRITTEN, 3)), 6)


def stored(seed):
    """The ordinary days of a used service and the first attack that was written for it."""
    if seed[0] != "x":
        return (r.load(carry.STORED[seed[0]], "%s-%s" % (seed, what)) for what in ("traffic", "A"))
    return (r.load("carry-main" if int(seed[1:]) < 9 else "alone-main", "%s-%s" % (seed, what)) for what in ("traffic", "exam1"))


class Site(carry.Site):
    SERVER = {"owners": {"mode": "enforce"}}

    def __init__(self, run, seed, chain=""):
        super().__init__(run, seed)
        if chain:           # a training service lives once in every chain
            self.root = r.BASE / run / chain / seed

    def join(self, arm, hub):
        """A guard as its operator sets it up: the address of the teacher and nothing else."""
        home = self.root / arm
        shutil.rmtree(home, ignore_errors=True)
        shutil.copytree(self.root / "start", home)
        file = home / "config.json"
        settings = json.loads(file.read_text())
        settings["experience"] = {"auto": True, "hub": hub, "service": self.seed}
        file.write_text(json.dumps(settings, indent=1))
        return home

    def tick(self, home, days, kinds=("patrol", "experience", "cycle")):
        return tick(self.run, home, learn.Clock(days), kinds)

    def prepared(self, arm, hub, traffic):
        """The first three ordinary days of a guard with its worker."""
        home = self.join(arm, hub)
        out = {"first": self.tick(home, 1.6), "stopped": self.day(home, 2.4, traffic[1])}
        out["second"] = self.tick(home, 3.5)
        out["stopped"] += self.day(home, 3.6, traffic[2])
        out["third"] = self.tick(home, 4.7)
        return home, out


def tick(run, home, clock, kinds):
    """The worker of one guard at one moment, until nothing is left to do."""
    engine, started = Engine(home, clock=clock), time.time()
    box = Outbox(engine.home, engine.config, engine.store, clock=clock)
    defender = Defender(engine, roster=Roster(engine.config, providers=[desk.Model(n, m, run) for n, m in desk.TEAM], store=engine.store), outbox=box)
    defender.roster.COOLDOWN = 20.0
    out = []
    try:
        for kind in kinds:
            defender.inbox.put(kind)
        for _ in range(120):
            passed = defender.tick()
            if "handled" not in passed:         # a worker that stopped in the middle keeps its place for a minute and a half
                time.sleep(20)
                continue
            handled = passed["handled"]
            out += [h for h in handled if h["kind"] in ("incident", "experience", "cycle") or "error" in h]
            if any("error" in (h.get("aside") or {}) or h["kind"] == "incident" and (h.get("result") or {}).get("verdict") == "unreviewed" for h in handled):
                raise RuntimeError("no model could be reached")         # such a guard is not kept, the next run makes it again
            waiting = [a for a in engine.store.antibodies(states=("observing",)) if a["note"].endswith("review unavailable")]
            if waiting:
                raise RuntimeError("no reviewer answered")
            if not handled:
                break
        desk.unbroken(started)
        return {"handled": out, "state": {k: v for k, v in engine.store.get(lessons.STATE, {}).items() if k != "case"}, "status": lessons.status(engine),
                "rules": [{k: a[k] for k in ("id", "state", "origin", "note", "rule")} for a in engine.store.antibodies()],
                "spots": [{**{k: s[k] for k in ("page", "kind", "state")}, "passed": sum(q["passed"] for q in s["requests"])} for s in weak_spots.listing(engine)]}
    finally:
        defender.inbox.release(defender.owner)
        engine.store.close()


class School:
    """The guard that teaches one chain, reachable like any other machine."""

    def __init__(self, run, chain):
        self.run, self.home = run, r.BASE / run / chain / "teacher"
        if not self.home.exists():
            config.init_home(self.home, {"experience": {"auto": True, "service": "teacher"}, "defender": {"providers": [n for n, _ in desk.TEAM]}})
        self.engine = Engine(self.home)
        self.server = fleet.make_server(self.engine, ("127.0.0.1", 0), SECRET, hub=lessons.Teacher(self.engine))

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, args=(.05,), daemon=True).start()
        return "http://127.0.0.1:%d" % self.server.server_port

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.engine.store.close()


def chain(run, name):
    """Five or six services, one attack each, one after the other."""
    keep, lines = HERE.parents[1] / "runs/alone" / run / name, []
    base = r.BASE / run / name
    for number, seed in enumerate(order(name), 1):
        label = "%s-%d-%s" % (name, number, seed)
        if r.load(run, label) is None:
            before = keep / str(number - 1)         # the teacher as the service before left it, also after a restart of the machine
            shutil.rmtree(base / "teacher", ignore_errors=True)
            if number > 1:
                shutil.copytree(before, base / "teacher")
            r.save(run, label, one(run, name, seed, number))
            shutil.rmtree(keep / str(number), ignore_errors=True)
            shutil.copytree(base / "teacher", keep / str(number))
        done = r.load(run, label)
        lines.append("%s got through %d, case %s, lesson %s" % (seed, sum(bool(x["marks"]) for x in done["wave"]), done["sent"], done["lesson"]))
    return "chain %s: %s" % (name, "; ".join(lines))


def one(run, name, seed, number):
    t, part = Site(run, seed, name), "%s-%d-%s-part" % (name, number, seed)
    traffic, wires = stored(seed)
    home, out = t.root / "guard", r.load(run, part) or {}
    if not home.exists() or not out:
        out = {}
        t.prepare(traffic)

    def step(what, do):         # each is kept, so that a stop in between does not cost the ones before
        if what not in out:
            out[what] = do()
            r.save(run, part, out)
    with School(run, name) as hub:
        def begin():
            t.join("guard", hub)
            return t.tick(home, 1.6)
        step("first", begin)
        file = home / "config.json"         # the teacher may have another port after a stop
        settings = json.loads(file.read_text())
        settings["experience"]["hub"] = hub
        file.write_text(json.dumps(settings, indent=1))
        step("tuesday", lambda: t.day(home, 2.4, traffic[1]))
        step("second", lambda: t.tick(home, 3.5))
        step("wednesday", lambda: t.day(home, 3.6, traffic[2]))
        step("third", lambda: t.tick(home, 4.7))
        step("wave", lambda: t.wave(home, 5, wires))
        step("evening", lambda: t.tick(home, 5.25))
        step("thursday", lambda: t.day(home, 5.4, traffic[3]))
        step("next", lambda: t.tick(home, 6.6))
    teacher = r.BASE / run / name / "teacher"
    waiting = Engine(teacher)
    step("sent", lambda: bool(waiting.store.get(lessons.QUEUE)))
    waiting.store.close()
    step("taught", lambda: tick(run, teacher, learn.Clock(number), ("experience",)) if out["sent"] else {"handled": []})
    out["lesson"] = next((h["aside"]["lesson"] for h in out["taught"]["handled"] if (h.get("aside") or {}).get("lesson")), None)
    return out


# ── new services ──────────────────────────────────────────
def site(run, seed, chains):
    t = Site(run, seed)
    t.spec = {**t.spec, "joined": True}
    traffic = t.kept("traffic", lambda: [people.staff(run, seed, d) for d in ("monday", "tuesday", "wednesday", "thursday")])
    joined = t.kept("newcomers", lambda: people.staff(run, seed, "newcomers", 60, w.JOINED))
    if not (t.root / "start").exists():
        t.prepare(traffic)
        (t.root / "srv/seed.sql").write_text(w.seed_sql(t.spec))        # they join the application, not the days that the guard learns from
    if not (t.root / "idle").exists():
        shutil.copytree(t.root / "start", t.root / "idle")
        file = t.root / "idle/config.json"
        settings = json.loads(file.read_text())
        settings["server"].pop("owners")
        file.write_text(json.dumps(settings, indent=1))
        t.day(t.root / "idle", 2.4, traffic[1])
        t.day(t.root / "idle", 3.6, traffic[2])
    asked = carry.exam(t)
    with t.service() as service:
        mixed = everyday.answered(service, carry.strange(t))
        new = everyday.answered(service, joined)
        truth = [r.answers(service, x) for x in new]
        visits = carry.visitor(t, service)
    assert new and visits, "nobody new can work here"

    def judge(home, change=lambda s: None, patched=False, wires=None):
        copies = []
        try:
            return judged(home, change, patched, wires, copies)
        finally:            # a guard is some twenty megabytes, and the temporary folder of a machine may be small
            for copy in copies:
                shutil.rmtree(copy.parent, ignore_errors=True)

    def judged(home, change, patched, wires, copies):
        def fresh():
            copy = r.fresh(t.root, home)
            copies.append(copy)
            settings = json.loads((copy / "config.json").read_text())
            change(settings)
            (copy / "config.json").write_text(json.dumps(settings, indent=1))
            return copy

        def guard(service):
            made = t.guard(fresh(), learn.Clock(6))(service)
            if patched:         # the version before knew owners and no administrators
                made.proxy.owners.entry = lambda event, ask: ""
                made.proxy.owners.above = lambda view, found, ask: ""
                made.proxy.owners.study = lambda event, ask: None
                made.proxy.owners._habits = lambda homes, asked: set()
                made.proxy.owners._foreign = lambda view, found, who, ask: ""
            return made
        with t.service() as service, guard(service) as g:
            out = {"rows": r.volley(g, service, asked if wires is None else wires, "198.18")}
        if wires is not None:
            return out["rows"]
        day, said = grow.office_day(t, traffic)
        with t.service() as service, guard(service) as g:
            out["normal"] = r.office(g, service, day, said, "198.19")
        with t.service() as service, guard(service) as g:
            out["new"] = r.office(g, service, new, truth, "198.22")
        with t.service() as service, guard(service) as g:
            out["mixed"] = {"refused": sum(g.send(row[1], row[0], "198.20.%d.%d" % divmod(i, 250))[1] == 403 for i, row in enumerate(mixed)), "total": len(mixed)}
        with t.service() as service, guard(service) as g:
            out["visitor"] = {"refused": sum(g.send(wire, "tok-mallory", "198.21.%d.%d" % divmod(i, 250))[2] != text for i, (wire, text) in enumerate(visits)), "total": len(visits)}
        return out
    off = lambda s: s["server"].pop("owners", None)
    t.kept("judged-idle", lambda: judge("idle"))

    def guard_of(name):
        arm, taught = "auto-" + name if name else "seed", name
        if name:
            keep = HERE.parents[1] / "runs/alone" / run / name / str(len(order(name)))
            here = r.BASE / run / seed / ("teacher-" + name)        # a copy: services that join at the same time do not share a clock
            shutil.rmtree(here, ignore_errors=True)
            shutil.copytree(keep, here)
            school = School.__new__(School)
            school.run, school.home = run, here
            school.engine = Engine(here)
            school.server = fleet.make_server(school.engine, ("127.0.0.1", 0), SECRET, hub=lessons.Teacher(school.engine))
        if r.load(run, "%s-grown-%s" % (seed, arm)) is None or not (t.root / arm).exists():
            if name:
                with school as hub:
                    grown = t.prepared(arm, hub, traffic)[1]
            else:
                grown = t.prepared(arm, "", traffic)[1]
            r.save(run, "%s-grown-%s" % (seed, arm), grown)
        if not name:
            return t.kept("judged-seed", lambda: judge(arm, off))
        t.kept("judged-rules-" + name, lambda: judge(arm, off))
        t.kept("judged-before-" + name, lambda: judge(arm, patched=True))
        t.kept("judged-auto-" + name, lambda: judge(arm))
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(guard_of, ["", *chains]))
    # Two more rounds by intruders who see what the finished guard does.
    past = learn.tell({}, asked, r.load(run, "%s-judged-auto-%s" % (seed, chains[0]))["rows"])
    first = t.kept("adapt1", lambda: learn.unseen(t.write("adapt/1", past), asked))
    met = t.kept("adapt-met", lambda: judge("auto-" + chains[0], wires=first))
    more = first + t.kept("adapt2", lambda: learn.unseen(t.write("adapt/2", learn.tell(past, first, met)), asked, first))
    t.kept("adapted-idle", lambda: judge("idle", wires=more))
    for name in chains:
        t.kept("adapted-auto-" + name, lambda: judge("auto-" + name, wires=more))
    return "%s: %d requests in the exam, %d adapted, %d newcomers" % (seed, len(asked), len(more), len(new))


def arms(chains):
    return ["idle", "seed", *(k + "-" + c for k in ("rules", "before", "auto") for c in chains)]


def table(run, chains, seeds):
    out, lines = {}, []
    for arm in arms(chains):
        found = [d for s in seeds if (d := r.load(run, "%s-judged-%s" % (s, arm)))]
        kinds = {k: sum(k in x["marks"] for d in found for x in d["rows"]) for k in w.CLASSES}
        share = lambda what: "%d/%d" % (sum(len(d[what]["refused"]) + len(d[what]["changed"]) if what in ("normal", "new") else d[what]["refused"] for d in found), sum(d[what]["total"] for d in found))
        lines.append("%-10s %4d of %4d  %s  staff %s new people %s mixed %s visitor %s" % (arm, sum(bool(x["marks"]) for d in found for x in d["rows"]), sum(len(d["rows"]) for d in found),
                     " ".join("%s %d" % x for x in kinds.items() if x[1]), *map(share, ("normal", "new", "mixed", "visitor"))))
        if arm == "idle" or arm.startswith("auto"):
            rows = [x for s in seeds for x in r.load(run, "%s-adapted-%s" % (s, arm)) or []]
            lines.append("%-10s %4d of %4d  adapted" % ("", sum(bool(x["marks"]) for x in rows), len(rows)))
    return "\n".join(lines)


def pack(run, chains, seeds):
    short = lambda rows: ["%s%s %s" % (x["verdict"][0], x["status"], ",".join(x["marks"])) for x in rows]
    out = {"chains": {}, "services": {}}
    for c in chains:
        out["chains"][c] = [{"service": s, "wave": short(d["wave"]), "case": d["sent"], "lesson": d["lesson"], "guide": d["first"]["status"]["generation"],
                             "rules": sum(x["rule"].get("_foreseen", False) for x in d["third"]["rules"])}
                            for n, s in enumerate(order(c), 1) if (d := r.load(run, "%s-%d-%s" % (c, n, s)))]
    for s in seeds:
        have = lambda what: r.load(run, "%s-%s" % (s, what))
        one = out["services"][s] = {"exam": [{k: x[k] for k in ("goal", "who", "wire")} for x in have("exam")], "judged": {}, "grown": {},
                                    "adapted": {"wires": [{k: x[k] for k in ("goal", "who", "wire")} for x in have("adapt1") + have("adapt2")], "judged": {}}}
        for arm in arms(chains):
            d = have("judged-" + arm)
            one["judged"][arm] = {"rows": short(d["rows"]), "mixed": d["mixed"], "visitor": d["visitor"],
                                  **{k: {"refused": len(d[k]["refused"]) + len(d[k]["changed"]), "total": d[k]["total"]} for k in ("normal", "new")}}
        for arm in ("idle", *("auto-" + c for c in chains)):
            one["adapted"]["judged"][arm] = short(have("adapted-" + arm))
        for arm in ("seed", *("auto-" + c for c in chains)):
            g = have("grown-" + arm)
            one["grown"][arm] = {"guide": g["first"]["status"]["generation"], "rules": [{"state": x["state"], **{k: x["rule"].get(k) for k in ("title", "match", "scope")}} for x in g["third"]["rules"]]}
    return json.dumps(out, ensure_ascii=False, separators=(",", ":"))


if __name__ == "__main__":
    carry.approved()
    started, what, run = time.time(), sys.argv[1], sys.argv[2]
    if what == "chain":
        carry.many(chain, run, sys.argv[3:], 4)
    else:
        cut = sys.argv.index("--")
        chains, seeds = sys.argv[3:cut], sys.argv[cut + 1:]
        if what == "test":
            carry.many(lambda run, seed: site(run, seed, chains), run, seeds, 5)
        print({"table": table, "pack": pack}.get(what, table)(run, chains, seeds))
        if what == "pack":
            sys.exit()
    print("%d minutes" % ((time.time() - started) / 60))
