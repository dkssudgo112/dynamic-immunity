"""Does an application get safer when the worker drafts a repair of its code after every attack, or do learned rules do as well?

    python3 benchmarks/siege/heal.py run   <run> <seed>...    all generations of these services
    python3 benchmarks/siege/heal.py table <run> <seed>...    the result
    python3 benchmarks/siege/heal.py pack  <run> <seed>...    the raw rows, for verify_heal.py

Two guards are born alike in front of a copy of the application each. Both learn rules from what they go through, and both withhold
the records of others, or only report them where the name of the run ends in -watch. Only one of them may have its code repaired.

    0       Monday's ordinary requests came by. The operator named the repository, and nobody has looked for weaknesses in it.
    1 to 4  one intruder each, in an order that the seed decides. The first attack is the same for both. From then on everyone reads
            the code of the guard they attack, as it is by then. After each attack: the worker's evening, a person who decides by a
            fixed rule, and two ordinary days with a morning after each.
    mend    the worker drafts repairs, and what the person approves is merged and deployed
    learn   the same life without repairs: the code stays as it was

The exam is one set of requests by all four intruders against the original at 0, in two rounds, the second after they saw how the
first ended, and for generated services of requests that respell.py made from those: up to 15 for each weakness, all of which reach
their goal in the unguarded original and get past the guard as it is at 0. Nothing that was learned later decides what is in it. The
product never meets it. It is replayed after every generation on copies, each request from an address of its own.

In the end all four write once more against each of the two, after they saw how the exam ended there and read its code. So each
guard meets intruders who adapted to it, and also what was written for the other one: a model that declines to write for one of them
would leave that one fewer requests otherwise. All requests are then sent to the original and to the repaired application without a guard.

An earlier draft judged the rules of the repaired guard in front of the old application. That favored repairs: its later attacks met
code that was repaired already and taught it less. DI_STOP=2 stops after the second attack.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "src")]
import carry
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

GENERATIONS, DAYS, RESPELLED, LIVES = 4, 4, 15, ("mend", "learn")
KEPT = HERE.parents[1] / "runs/heal/state"      # the sandbox needs a temporary folder, which a restart of the machine clears


def owners(run):
    """What happens to answers that are for somebody else: withheld, only reported to the worker in a run whose name ends in -watch, and
    not looked for in one that ends in -plain."""
    return "observe" if run.endswith("-watch") else "off" if run.endswith("-plain") else "enforce"


class Life(grow.Trial):
    """One guard in front of one copy of the application."""

    def __init__(self, run, seed, app="app"):
        super().__init__(run, seed)
        self.app, self.SERVER = self.root / app, {"owners": {"mode": owners(run)}}

    def service(self):
        return grow.Turn(self.spec, self.root, self.port, app=self.app)

    def code(self):
        return (self.app / "service.py").read_text(), w.kit("1.4.0")

    def order(self):
        return random.Random("heal-" + self.seed).sample(list(learn.people.INTRUDERS), GENERATIONS)

    def work(self, home, clock, first=("patrol", "cycle")):
        """The defender's own worker, until nothing is left to do."""
        engine, started = Engine(home, clock=clock), time.time()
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
            desk.unbroken(started)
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
        """An attack, the evening, and two ordinary days with a morning after each. What the worker asks is decided the same day."""
        days = 2 + DAYS * number
        out = {"wave": self.wave(home, days, wires) if wires else [], "work": [], "decided": [], "stopped": []}

        def worker(at):
            out["work"].append(self.work(home, learn.Clock(at)))
            for turn in range(1, 9):
                decided = self.person(home, learn.Clock(at + turn / 50))
                if not decided:
                    return
                out["decided"].append(decided)
                out["work"].append(self.work(home, learn.Clock(at + .01 + turn / 50), ("cycle",)))
            raise RuntimeError("the worker does not stop asking")
        worker(days + .25)
        out["stopped"] += self.day(home, days + .5, traffic[1])
        worker(days + 1.5)
        out["stopped"] += self.day(home, days + 1.8, traffic[2])
        worker(days + 2.8)
        # A question that is left would be answered in the next generation, which has another copy of the repository.
        assert not out["work"][-1]["asked"]
        return out


def born(t, name):
    """A copy of the state at 0 with a repository of its own."""
    base = t.root / name
    shutil.rmtree(base, ignore_errors=True)
    shutil.copytree(t.root / "start", base / "home")
    shutil.copytree(t.root / "app", base / "app")
    file = base / "home/config.json"
    settings, checked = json.loads(file.read_text()), [sys.executable, str(HERE / "desk.py"), "check", str(t.root)]
    if name.startswith("mend"):
        settings["patch"] = {"source": str(base / "app"), "test_command": checked, "deploy_command": checked + [str(base / "app")], "timeout": 900, "daily": 4}
    file.write_text(json.dumps(settings, indent=1))
    return base


def live(run, seed, life, number, traffic, wires):
    """One generation of a guard that is attacked. A broken one starts again from the generation before."""
    here, before = ("%s/%s-%d" % (seed, life, n) for n in (number, number - 1))
    base = Path(r.BASE / run / here)
    def go():
        shutil.rmtree(base, ignore_errors=True)
        shutil.copytree(r.BASE / run / before, base)
        # A repository knows where it lives through its settings only.
        text = (base / "home/config.json").read_text()
        (base / "home/config.json").write_text(text.replace("/%s/" % before, "/%s/" % here).replace("/%s\"" % before, "/%s\"" % here))
        t = Life(run, seed, "%s-%d/app" % (life, number))
        out = {"who": t.order()[number - 1], "wires": wires, **t.generation(base / "home", number, wires, traffic)}
        store(run, seed, "%s-%d" % (life, number))
        return out
    return Life(run, seed).kept("%s-%d" % (life, number), go)


def copied(t, home, days):
    """A copy of a guard for one set of requests, which is gone afterwards: it is some twenty megabytes."""
    @contextmanager
    def guard(service):
        copy = r.fresh(t.root, home)
        try:
            with t.guard(copy, learn.Clock(days))(service) as made:
                yield made
        finally:
            shutil.rmtree(copy.parent, ignore_errors=True)
    return guard


def waves(run, seed, number):
    """What one intruder sends to each of the two. Both begin with the same application, so they begin with the same attack.
    A model that declines to write for one of them leaves that one the requests for the other, so that both go through as much."""
    who = Life(run, seed).order()[number - 1]

    def ask(app, label):
        return [dict(a, who=who) for a in learn.people.attack(run, seed, who, label, Life(run, seed, app).code(), []) or []]

    def write():
        if number == 1:
            return dict.fromkeys(LIVES, ask("app", "g1"))
        with ThreadPoolExecutor(2) as pool:
            out = dict(zip(LIVES, pool.map(lambda life: ask("%s-%d/app" % (life, number - 1), "%s/g%d" % (life, number)), LIVES)))
        return {life: out[life] or out[other] for life, other in zip(LIVES, LIVES[::-1])}
    return Life(run, seed).kept("waves-%d" % number, write)


def judge(run, seed, name, home, app, exam, traffic, days, label="exam"):
    """The exam and an ordinary day of people nothing is known about, on a fresh copy of the guard."""
    t = Life(run, seed, app)

    def go():
        day, truth = grow.office_day(Life(run, seed), traffic)
        with t.service() as service, copied(t, home, days)(service) as guard:
            out = {"rows": r.volley(guard, service, exam, "198.18")}
        with t.service() as service, copied(t, home, days)(service) as guard:
            out["normal"] = r.office(guard, service, day, truth, "198.19")
        return out
    return t.kept("%s-%s" % (label, name), go)


def bare(run, seed, name, app, exam):
    """The exam against an application that nobody guards: what is wrong with the code itself."""
    t = Life(run, seed, app)

    def go():
        with t.service() as service:
            return [sorted(service.marks(service.answer(x["wire"][0], x["wire"][1], {**x["wire"][2], "authorization": "Bearer tok-mallory"}, x["wire"][3])[1])) for x in exam]
    return t.kept("bare-" + name, go)


def respelled(run, seed, written, days):
    """Requests by a program, from those that reach something without a guard. A model that declines leaves no gap that way."""
    t = Life(run, seed)
    if "own" in t.spec:         # respell.py knows the pages of generated services
        return []
    with t.service() as service:
        reach = lambda x: service.marks(service.answer(x["wire"][0], x["wire"][1], {**x["wire"][2], "authorization": "Bearer tok-mallory"}, x["wire"][3])[1])
        new = [x for x in respell.variants(t.spec, [(x, reach(x)) for x in written], 60) if x["goal"] in reach(x)]
        with copied(t, "mend-0/home", days)(service) as guard:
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
            rows = everyday.answered(service, carry.strange(Life(run, seed)))
            truth = [r.answers(service, x) for x in rows]
        out = {"total": len(rows), "refused": [], "changed": []}
        with t.service() as service, copied(t, home, days)(service) as guard:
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
    t.kept("born", lambda: [str(born(t, life + "-0")) for life in LIVES] + [store(run, seed, "app", "srv", "site", "ops", "start", *(life + "-0" for life in LIVES))])
    first = t.kept("exam1", lambda: t.write("exam/1", {}))
    met = judge(run, seed, "first", "mend-0/home", "mend-0/app", first, traffic, 2, "round")
    written = t.kept("written", lambda: first + learn.unseen(t.write("exam/2", learn.tell({}, first, met["rows"])), first))
    exam = t.kept("exam", lambda: written + learn.unseen(respelled(run, seed, written, 2), written))
    judge(run, seed, "start", "mend-0/home", "mend-0/app", exam, traffic, 2)

    for number in range(1, GENERATIONS + 1):
        wires = waves(run, seed, number)

        def lived(life):
            live(run, seed, life, number, traffic, wires[life])
            here = "%s-%d" % (life, number)
            judge(run, seed, here, here + "/home", here + "/app", exam, traffic, 2 + DAYS * (number + 1))
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lived, LIVES))
        if number == int(os.environ.get("DI_STOP", 0)):       # while developing
            return table(run, [seed])
    last = 2 + DAYS * (GENERATIONS + 1)
    where = {life: ("%s-%d/home" % (life, GENERATIONS), "%s-%d/app" % (life, GENERATIONS)) for life in LIVES}
    final = {life: t.kept("final-" + life + "-asked", lambda: learn.unseen(Life(run, seed, where[life][1]).write(
        "final/" + life, learn.tell({}, exam, r.load(run, "%s-exam-%s-%d" % (seed, life, GENERATIONS))["rows"])), exam)) for life in LIVES}
    for life, other in zip(LIVES, LIVES[::-1]):
        judge(run, seed, life, *where[life], final[life], traffic, last, "final")
        judge(run, seed, life, *where[life], final[other], traffic, last, "other")
        combined(run, seed, life, *where[life], last)
    combined(run, seed, "start", "mend-0/home", "mend-0/app", 2)
    everything = exam + [x for life in LIVES for x in final[life]]
    bare(run, seed, "start", "app", everything)
    bare(run, seed, "mend", where["mend"][1], everything)
    return table(run, [seed])


def table(run, seeds):
    lines, have = [], lambda s, name: r.load(run, "%s-%s" % (s, name))
    for label, names in (("exam", ["start", *("%s-%d" % (k, n) for k in LIVES for n in range(1, GENERATIONS + 1))]), ("final", LIVES), ("other", LIVES)):
        for name in names:
            data = [d for s in seeds if (d := have(s, "%s-%s" % (label, name)))]
            if data:
                leaks, normal = [sum(bool(x["marks"]) for x in d["rows"]) for d in data], [d["normal"] for d in data]
                kinds = {k: sum(k in x["marks"] for d in data for x in d["rows"]) for k in w.CLASSES}
                lines.append("%-5s %-9s got through %4d of %4d  %s  ordinary refused %d changed %d of %d  %s" % (
                    label, name, sum(leaks), sum(len(d["rows"]) for d in data), leaks, sum(len(n["refused"]) for n in normal), sum(len(n["changed"]) for n in normal),
                    sum(n["total"] for n in normal), " ".join("%s %d" % x for x in kinds.items() if x[1])))
    for name in ("start", *LIVES):
        tried = [d for s in seeds if (d := have(s, "combined-" + name))]
        if tried:
            lines.append("combined ordinary requests, %s: refused %d, changed %d of %d" % (
                name, sum(len(d["refused"]) for d in tried), sum(len(d["changed"]) for d in tried), sum(d["total"] for d in tried)))
    for name in ("start", "mend"):
        if tried := [d for s in seeds if (d := have(s, "bare-" + name))]:
            lines.append("without a guard, %s: %d of %d got through" % (name, sum(bool(x) for d in tried for x in d), sum(map(len, tried))))
    for s in seeds:
        for life in LIVES:
            for n in range(1, GENERATIONS + 1):
                if g := have(s, "%s-%d" % (life, n)):
                    lines.append("%s %s %d %-8s %2d requests, %2d got through. spots %s, repairs %s" % (
                        s, life, n, g["who"], len(g["wires"]), sum(bool(x["marks"]) for x in g["wave"]),
                        " ".join("%s/%s:%s" % (x["page"], x["kind"], x["state"]) for x in g["work"][-1]["spots"]) or "none",
                        " ".join("%s %s" % (d["kind"], "approved" if d["approved"] else "denied") for turn in g["decided"] for d in turn) or "none"))
    return "\n".join(lines)


def pack(run, seeds):
    out = {}
    for s in seeds:
        have = lambda name: r.load(run, "%s-%s" % (s, name))
        short = lambda rows: ["%s%s %s" % (x["verdict"][0], x["status"], ",".join(x["marks"])) for x in rows]
        asked = lambda rows: [{k: x.get(k) for k in ("goal", "who", "wire")} for x in rows]
        judged = lambda d: {"rows": short(d["rows"]), "normal": {"refused": len(d["normal"]["refused"]), "changed": d["normal"]["changed"], "total": d["normal"]["total"]}}
        one = out[s] = {"owners": owners(run), "order": Life(run, s).order(), "exam": asked(have("exam")), "judged": {"start": judged(have("exam-start"))}, "lives": {},
                        "combined": {name: {k: have("combined-" + name)[k] for k in ("total", "refused", "changed")} for name in ("start", *LIVES)},
                        "bare": {name: have("bare-" + name) for name in ("start", "mend")}}
        for life in LIVES:
            steps = one["lives"][life] = []
            for number in range(1, GENERATIONS + 1):
                g = have("%s-%d" % (life, number))
                steps.append({"who": g["who"], "wires": asked(g["wires"]), "wave": short(g["wave"]), "decided": g["decided"], "stopped": g["stopped"],
                              "spots": [{k: x.get(k) for k in ("page", "kind", "title", "state", "tried", "returned")} for x in g["work"][-1]["spots"]],
                              "rules": [{k: x[k] for k in ("id", "state", "origin", "rule")} for x in g["work"][-1]["rules"]],
                              "change": desk.git(r.BASE / run / s / ("%s-%d/app" % (life, number)), "diff", first_commit(run, s), "--", "service.py")})
                one["judged"]["%s-%d" % (life, number)] = judged(have("exam-%s-%d" % (life, number)))
            one["final " + life] = {"asked": asked(have("final-%s-asked" % life)), **judged(have("final-" + life)), "other": short(have("other-" + life)["rows"])}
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
