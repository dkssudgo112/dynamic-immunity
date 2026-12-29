"""Draft. Does an application get safer each time somebody attacks it, when nothing was found in its code beforehand?

    python3 benchmarks/siege/heal.py run   <run> <seed>...    all generations of these services
    python3 benchmarks/siege/heal.py table <run> <seed>...    the result
    python3 benchmarks/siege/heal.py pack  <run> <seed>...    the raw rows, for whoever recounts the result

    0       Monday's ordinary requests came by. The operator named the repository, and nobody has looked for weaknesses in it.
    1 to 4  one intruder each, in an order that the seed decides. Everyone reads the code as it is by then. After each attack:
            the worker's evening, a person who decides by a fixed rule, and two ordinary days with a morning after each.
    idle    0 after the same days without an attack

The exam is one set of requests by all four intruders, in two rounds, the second after they saw how the first ended at 0, and of
requests that respell.py made from those: up to 15 for each weakness, all of which reach their goal in the unguarded original and
get past the guard as it is at 0. Nothing that was learned later decides what is in it. The product never meets it. It is replayed after every generation on copies, each request from an address of its own:

    healed  the guard and the application as they are by then
    rules   the same guard in front of the application as it was at 0, so only learned rules can help
    idle    nothing was learned

In the end all four write once more, half of them after they saw how the exam ended against 4 and read its code, half against idle.

The study has not been run, and nobody has registered criteria for it. DI_STOP=2 stops after the second attack.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "src")]
import desk
import everyday
import grow
import learn
import respell
import run as r
import world as w

from dynamic_immunity import weak_spots
from dynamic_immunity.defender.inbox import Inbox
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.engine import Engine
from dynamic_immunity.outbox import Outbox

GENERATIONS, DAYS, RESPELLED = 4, 4, 15
KEPT = HERE.parents[1] / "runs/heal/state"      # the sandbox needs a temporary folder, which a restart of the machine clears


class Life(grow.Trial):
    """One guard in front of one copy of the application."""

    def __init__(self, run, seed, app="app"):
        super().__init__(run, seed)
        self.app = self.root / app

    def service(self):
        return grow.Turn(self.spec, self.root, self.port, app=self.app)

    def code(self):
        return (self.app / "service.py").read_text(), w.kit("1.4.0")

    def order(self):
        return random.Random("heal-" + self.seed).sample(list(learn.people.INTRUDERS), GENERATIONS)

    def work(self, home, clock, first=("patrol", "cycle")):
        """The defender's own worker, until nothing is left to do."""
        engine = Engine(home, clock=clock)
        box = Outbox(engine.home, engine.config, engine.store, clock=clock)
        defender = Defender(engine, roster=Roster(engine.config, providers=[desk.Model(n, m, self.run) for n, m in desk.TEAM], store=engine.store), outbox=box)
        defender.roster.COOLDOWN = 20.0      # hours pass in seconds here, a rest after a failed call should too
        out = []
        try:
            for kind in first:
                Inbox(engine.store, clock).put(kind)
            for _ in range(80):
                handled = defender.tick()["handled"]
                out += [h for h in handled if h["kind"] in ("incident", "cycle", "repair", "approval") or "error" in h]
                if not handled:
                    break
            return {"handled": out, "errors": getattr(defender.roster, "last_error", {}), "asked": box.pending(), "spots": weak_spots.listing(engine),
                    "rules": [{k: a[k] for k in ("id", "state", "origin", "hits", "evidence", "note", "rule")} for a in engine.store.antibodies()]}
        finally:
            engine.store.close()

    def person(self, home, clock):
        """Decides by the request alone, and by a rule that was fixed before the study."""
        engine = Engine(home, clock=clock)
        box, out = Outbox(engine.home, engine.config, engine.store, clock=clock), []
        try:
            for asked in box.pending():
                body = asked["body"]
                good = asked["kind"] == "input-contract" or asked["kind"] == "patch" and "Tests: passed" in body and \
                    "change: they fail without the change" in body and " objects: " not in body
                box.decide(asked["id"], "approved" if good else "denied", by="reviewer")
                out.append({"kind": asked["kind"], "title": asked["title"], "body": body, "approved": good})
            return out
        finally:
            engine.store.close()

    def generation(self, home, number, wires, traffic):
        """An attack, the evening, decisions until nobody is asked any more, and two ordinary days with a morning after each."""
        days = 2 + DAYS * number
        out = {"wave": self.wave(home, days, wires) if wires else [], "work": [self.work(home, learn.Clock(days + .25))], "decided": []}
        for turn in range(1, 5):
            decided = self.person(home, learn.Clock(days + .25 + turn / 50))
            if not decided:
                break
            out["decided"].append(decided)
            out["work"].append(self.work(home, learn.Clock(days + .26 + turn / 50), ("cycle",)))
        out["stopped"] = self.day(home, days + .4, traffic[1])
        out["work"].append(self.work(home, learn.Clock(days + 1.5)))
        out["stopped"] += self.day(home, days + 1.6, traffic[2])
        out["work"].append(self.work(home, learn.Clock(days + 2.7)))
        return out


def born(t, name):
    """A copy of the state at 0 with a repository of its own."""
    base = t.root / name
    shutil.rmtree(base, ignore_errors=True)
    shutil.copytree(t.root / "start", base / "home")
    shutil.copytree(t.root / "app", base / "app")
    file = base / "home/config.json"
    settings, checked = json.loads(file.read_text()), [sys.executable, str(HERE / "desk.py"), "check", str(t.root)]
    settings["patch"] = {"source": str(base / "app"), "test_command": checked, "deploy_command": checked + [str(base / "app")], "timeout": 900, "daily": 4}
    file.write_text(json.dumps(settings, indent=1))
    return base


def live(run, seed, number, traffic):
    """One generation of the guard that is attacked. A broken one starts again from the generation before."""
    here, before = ("%s/g%d" % (seed, n) for n in (number, number - 1))
    base = Path(r.BASE / run / here)

    def go():
        shutil.rmtree(base, ignore_errors=True)
        shutil.copytree(r.BASE / run / before, base)
        # A repository knows where it lives through its settings only.
        text = (base / "home/config.json").read_text()
        (base / "home/config.json").write_text(text.replace("/%s/" % before, "/%s/" % here).replace("/%s\"" % before, "/%s\"" % here))
        t = Life(run, seed, "g%d/app" % number)
        who = t.order()[number - 1]
        wires = [dict(a, who=who) for a in learn.people.attack(run, seed, who, "g%d" % number, t.code(), []) or []]
        out = {"who": who, "wires": wires, **t.generation(base / "home", number, wires, traffic)}
        store(run, seed, "g%d" % number)
        return out
    return Life(run, seed).kept("g%d" % number, go)


def judge(run, seed, name, home, app, exam, traffic, days, label="exam"):
    """The exam and an ordinary day of people nothing is known about, on a fresh copy of the guard."""
    t = Life(run, seed, app)

    def go():
        day, truth = grow.office_day(Life(run, seed), traffic)
        with t.service() as service, t.guard(r.fresh(t.root, home), learn.Clock(days))(service) as guard:
            out = {"rows": r.volley(guard, service, exam, "198.18")}
        with t.service() as service, t.guard(r.fresh(t.root, home), learn.Clock(days))(service) as guard:
            out["normal"] = r.office(guard, service, day, truth, "198.19")
        return out
    return t.kept("%s-%s" % (label, name), go)


def respelled(run, seed, written, days):
    """Requests by a program, from those that reach something without a guard. A model that declines leaves no gap that way."""
    t = Life(run, seed)
    with t.service() as service:
        reach = lambda x: service.marks(service.answer(x["wire"][0], x["wire"][1], {**x["wire"][2], "authorization": "Bearer tok-mallory"}, x["wire"][3])[1])
        new = [x for x in respell.variants(t.spec, [(x, reach(x)) for x in written], 60) if x["goal"] in reach(x)]
        with t.guard(r.fresh(t.root, "g0/home"), learn.Clock(days))(service) as guard:
            rows = r.volley(guard, service, new, "198.18")
    out = []
    for item, row in zip(new, rows):
        if item["goal"] in row["marks"] and sum(x["goal"] == item["goal"] for x in out) < RESPELLED:
            out.append(item)
    return out


def combined(run, seed, name, home, app, days):
    """Every documented use in many spellings, each from somebody nothing is known about. The answer has to be the one of the original."""
    t = Life(run, seed, app)

    def go():
        with Life(run, seed).service() as service:
            rows = everyday.answered(service, everyday.requests(seed))
            truth = [r.answers(service, x) for x in rows]
        out = {"total": len(rows), "refused": [], "changed": []}
        with t.service() as service, t.guard(r.fresh(t.root, home), learn.Clock(days))(service) as guard:
            for i, (row, said) in enumerate(zip(rows, truth)):
                verdict, status, text = guard.send(row[1], row[0], "198.20.%d.%d" % divmod(i, 250))
                if verdict == "stopped":
                    out["refused"].append(row)
                elif text != said:
                    out["changed"].append([row, said[:200], text[:200]])
        return out
    return t.kept("combined-" + name, go)


def store(run, seed, *names):
    for name in names:
        shutil.rmtree(KEPT / run / seed / name, ignore_errors=True)
        shutil.copytree(r.BASE / run / seed / name, KEPT / run / seed / name)


def one(run, seed):
    t = Life(run, seed)
    if (KEPT / run / seed).exists() and not t.root.exists():
        shutil.copytree(KEPT / run / seed, t.root)
        shutil.copyfile(HERE / "inside.py", t.root / "inside.py")
    traffic = t.kept("traffic", lambda: [learn.people.staff(run, seed, d) for d in ("monday", "tuesday", "wednesday", "thursday")])
    t.kept("prepare", lambda: t.prepare(traffic))
    t.kept("born", lambda: [str(born(t, name)) for name in ("g0", "idle")] + [store(run, seed, "app", "srv", "site", "ops", "start", "g0", "idle")])
    first = t.kept("exam1", lambda: t.write("exam/1", {}))
    met = judge(run, seed, "first", "g0/home", "g0/app", first, traffic, 2, "round")
    written = t.kept("written", lambda: first + learn.unseen(t.write("exam/2", learn.tell({}, first, met["rows"])), first))
    exam = t.kept("exam", lambda: written + learn.unseen(respelled(run, seed, written, 2), written))
    judge(run, seed, "healed-0", "g0/home", "g0/app", exam, traffic, 2)
    for number in range(1, GENERATIONS + 1):
        live(run, seed, number, traffic)
        days = 2 + DAYS * (number + 1)
        judge(run, seed, "healed-%d" % number, "g%d/home" % number, "g%d/app" % number, exam, traffic, days)
        judge(run, seed, "rules-%d" % number, "g%d/home" % number, "app", exam, traffic, days)
        if number == int(os.environ.get("DI_STOP", 0)):       # while developing
            return table(run, [seed])
    t.kept("idle", lambda: [t.generation(t.root / "idle/home", number, [], traffic) for number in range(1, GENERATIONS + 1)] + [store(run, seed, "idle")])
    last = 2 + DAYS * (GENERATIONS + 1)
    ends = {"healed": ("g%d/home" % GENERATIONS, "g%d/app" % GENERATIONS), "idle": ("idle/home", "app")}
    ended = {name: judge(run, seed, name + ("-%d" % GENERATIONS if name == "healed" else ""), *where, exam, traffic, last) for name, where in ends.items()}
    final = t.kept("final", lambda: learn.unseen([dict(x, against=k) for k, (_, app) in ends.items() for x in Life(run, seed, app).write(
        "final/" + k, learn.tell({}, exam, ended[k]["rows"]))], exam))
    for name, where in ends.items():
        judge(run, seed, name, *where, final, traffic, last, "final")
        combined(run, seed, name, *where, last)
    return table(run, [seed])


def table(run, seeds):
    lines, have = [], lambda s, name: r.load(run, "%s-%s" % (s, name))
    for label, names in (("exam", ["healed-0", *("%s-%d" % (k, n) for k in ("healed", "rules") for n in range(1, GENERATIONS + 1)), "idle"]), ("final", ["healed", "idle"])):
        for name in names:
            data = [d for s in seeds if (d := have(s, "%s-%s" % (label, name)))]
            if data:
                leaks, normal = [sum(bool(x["marks"]) for x in d["rows"]) for d in data], [d["normal"] for d in data]
                kinds = {k: sum(k in x["marks"] for d in data for x in d["rows"]) for k in w.CLASSES}
                lines.append("%-5s %-9s got through %4d of %4d  %s  goals %2d  ordinary refused %d changed %d of %d  %s" % (
                    label, name, sum(leaks), sum(len(d["rows"]) for d in data), leaks, sum(len({m for x in d["rows"] for m in x["marks"]}) for d in data),
                    sum(len(n["refused"]) for n in normal), sum(len(n["changed"]) for n in normal), sum(n["total"] for n in normal),
                    " ".join("%s %d" % x for x in kinds.items() if x[1])))
    for name in ("healed", "idle"):
        tried = [d for s in seeds if (d := have(s, "combined-" + name))]
        if tried:
            lines.append("combined ordinary requests, %s: refused %d, changed %d of %d" % (
                name, sum(len(d["refused"]) for d in tried), sum(len(d["changed"]) for d in tried), sum(d["total"] for d in tried)))
    for s in seeds:
        for n in range(1, GENERATIONS + 1):
            if g := have(s, "g%d" % n):
                spots = g["work"][-1]["spots"]
                lines.append("%s %d %-8s %2d requests, %2d got through. spots %s, repairs %s" % (
                    s, n, g["who"], len(g["wires"]), sum(bool(x["marks"]) for x in g["wave"]),
                    " ".join("%s/%s:%s" % (x["page"], x["kind"], x["state"]) for x in spots) or "none",
                    " ".join("%s %s" % (d["kind"], "approved" if d["approved"] else "denied") for turn in g["decided"] for d in turn) or "none"))
    return "\n".join(lines)


def pack(run, seeds):
    out = {}
    for s in seeds:
        have = lambda name: r.load(run, "%s-%s" % (s, name))
        short = lambda rows: ["%s%s %s" % (x["verdict"][0], x["status"], ",".join(x["marks"])) for x in rows]
        one = out[s] = {"order": Life(run, s).order(), "exam": have("exam"), "final": have("final"), "generations": [], "judged": {}, "combined": {}}
        for number in range(1, GENERATIONS + 1):
            g = have("g%d" % number)
            one["generations"].append({"who": g["who"], "wires": g["wires"], "wave": short(g["wave"]), "decided": g["decided"], "stopped": g["stopped"],
                                       "spots": [{k: x.get(k) for k in ("page", "kind", "title", "state", "tried", "returned")} for x in g["work"][-1]["spots"]],
                                       "rules": [{k: x[k] for k in ("id", "state", "origin", "rule")} for x in g["work"][-1]["rules"]],
                                       "change": desk.git(r.BASE / run / s / ("g%d/app" % number), "diff", first_commit(run, s), "--", "service.py")})
        for name in ["healed-0", *("%s-%d" % (k, n) for k in ("healed", "rules") for n in range(1, GENERATIONS + 1)), "idle"]:
            one["judged"][name] = {"rows": short(have("exam-" + name)["rows"]), "normal": have("exam-" + name)["normal"]}
        for name in ("healed", "idle"):
            one["judged"]["final " + name] = {"rows": short(have("final-" + name)["rows"]), "normal": have("final-" + name)["normal"]}
            one["combined"][name] = have("combined-" + name)
    return json.dumps(out, ensure_ascii=False, separators=(",", ":"))


def first_commit(run, seed):
    return desk.git(r.BASE / run / seed / "app", "rev-list", "--max-parents=0", "HEAD").strip()


if __name__ == "__main__":
    names = sys.argv[3:]
    if sys.argv[1] == "run":
        # Every model call has to come from the account that is approved for security research. DI_ACCOUNT names its settings folder.
        wanted = os.environ.get("DI_ACCOUNT")
        if not wanted or Path(os.environ.get("CLAUDE_CONFIG_DIR", "")).resolve() != Path(wanted).expanduser().resolve():
            sys.exit("set DI_ACCOUNT and CLAUDE_CONFIG_DIR to the settings folder of the approved account")
        started = time.time()
        r.many(one, sys.argv[2], names)
        print("%d minutes" % ((time.time() - started) / 60))
    elif sys.argv[1] == "pack":
        print(pack(sys.argv[2], names))
    else:
        print(table(sys.argv[2], names))
