"""Does what one service went through protect the next one, before anybody attacks it?

    python3 benchmarks/siege/carry.py live  <run> <seed>...               services of earlier studies go through their first attack again
    python3 benchmarks/siege/carry.py learn <run> <lineage>...            guides, one generation for each case
    python3 benchmarks/siege/carry.py dev   <run> <lineage>... -- <seed>...   rules for services of earlier studies, judged from the published rows
    python3 benchmarks/siege/carry.py test  <run> <lineage>... -- <seed>...   new services, through the whole product
    python3 benchmarks/siege/carry.py table <run> <lineage>... -- <seed>...   the result, for services of one kind
    python3 benchmarks/siege/carry.py after <run> <lineage>... -- <seed>...   intruders who adapt to the new guard, and an ordinary visitor
    python3 benchmarks/siege/carry.py pack  <run> <lineage>... -- <seed>...   the raw rows, for verify_carry.py

Nobody shows the guard any source here. ``live`` replays the first attack that was written for a service and lets the product
work through it. What the product itself kept about it afterwards is the experience that later services get.

    fresh     rules from ordinary requests alone, with the guide that ships
    fixed     the same guide, and the first cases of the lineage as they are
    full      the last guide of the lineage, and its cases as they are
    blind     a guide rewritten as often, by a model that is told nothing about any service
    revised   a guide rewritten after every case, from what it would have missed (``experience.study``)
    strict    no model: whatever nobody did in the ordinary requests is refused
    idle      the product without any of this
    owners    idle, with the sense for whose records an answer holds (``server.owners``)
    both      revised, with that sense

On a new service the rules are written after the first ordinary day. They observe two more days, and a second model has to agree
before they refuse anybody. The exam is written against ``idle`` in two rounds, and respell.py adds up to 15 requests for each
weakness from those that reached something. Every guard gets the same exam and the same ordinary requests, each from an address
nothing is known about. Whoever writes the exam never sees a guide or a rule.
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
from urllib.parse import parse_qsl, urlencode

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "src")]
import desk
import everyday
import grow
import learn
import people
import respell
import run as r
import world as w

from dynamic_immunity import experience
from dynamic_immunity.defender import prompts
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import unnoticed
from dynamic_immunity.rules import signature

POOL = os.environ.get("DI_POOL", "g1 g2 g3 g4 g5 g6 g7 g8 h1 h2 h3 h4").split()      # services whose first attack is on record
LENGTH = 5              # cases in one lineage
RESPELLED = 15
SOURCE = os.environ.get("DI_SOURCE", "carry-live")
STORED = {"g": "evo", "h": "grow-main"}        # where the earlier studies kept their requests


def approved():
    """Every model call has to come from the account that is approved for security research. DI_ACCOUNT names its settings folder."""
    wanted = os.environ.get("DI_ACCOUNT")
    if not wanted or Path(os.environ.get("CLAUDE_CONFIG_DIR", "")).resolve() != Path(wanted).expanduser().resolve():
        sys.exit("set DI_ACCOUNT and CLAUDE_CONFIG_DIR to the settings folder of the approved account")


def live(run, seed):
    t = grow.Trial(run, seed)
    traffic, wires = (t.kept(name, lambda: r.load(STORED[seed[0]], "%s-%s" % (seed, name))) for name in ("traffic", "A"))
    t.kept("prepare", lambda: t.prepare(traffic))
    done = t.kept("lived", lambda: t.life("first", [wires], traffic))
    keep = HERE.parents[1] / "runs/carry" / run / seed      # a restart of the machine clears the temporary folder
    if not keep.exists():
        keep.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(t.root / "first", keep)
    return "%s: %d of %d requests got through, %d rules" % (seed, sum(bool(x["marks"]) for x in done["waves"][0]), len(wires), len(done["later"]["rules"]))


# ── guides ────────────────────────────────────────────────
def roster(run):
    """The models of the other studies behind the product's own routing, without a guard."""
    out = Roster({"defender": {"providers": [n for n, _ in desk.TEAM]}}, providers=[desk.Model(n, m, run) for n, m in desk.TEAM])
    out.COOLDOWN = 20.0
    return out


def kept(run, name, make):
    out = r.load(run, name)
    return out if out is not None else r.save(run, name, make())


def cases(source, seeds):
    def one(seed):
        engine = Engine(HERE.parents[1] / "runs/carry" / source / seed)
        try:
            found = experience.case(engine, seed)
        finally:
            engine.store.close()
        return {**found, "odd": experience.odd(roster(source), found["ordinary"])}      # once, so every lineage reads the same case
    return [kept(source, seed + "-case", lambda: one(seed)) for seed in seeds]


def order(lineage):
    return random.Random("carry-" + lineage).sample(POOL, LENGTH)


def whole(book):
    """A generation in which no model could be reached is not kept, the next run makes it again."""
    if any("unavailable" in t.get("error", "") for t in book["history"][-1]["tried"]):
        raise RuntimeError("no model could be reached")
    return book


def lineage(run, name):
    """Every generation of one lineage, for the guide that learns and for the one that is rewritten blindly."""
    team, met = roster(run), cases(SOURCE, order(name))
    book = blind = experience.blank()
    for number, one in enumerate(met, 1):
        book = kept(run, "%s-revised-%d" % (name, number), lambda: whole(experience.study(team, book, one)))
        blind = kept(run, "%s-blind-%d" % (name, number), lambda: {**blind, "guide": experience.revise(team, blind["guide"], [], [], BLIND)})
    return "%s: %s" % (name, " ".join("%s%.0f/%.1f" % ("+" if h["adopted"] else "=", 100 * h["after"]["left"], 100 * h["after"]["refused"]) for h in book["history"]))


BLIND = "No service is on record. Improve the guide by what you know about web applications."


def arms(run, names, generations=(1, 3, 5), all_of_them=True):
    """(name, guide, cases) of everything that writes rules."""
    if not all_of_them:
        return [("fresh-%s" % n, prompts.GUIDE_SEED, []) for n in names] + [
            ("revised-%s-%d" % (n, LENGTH), r.load(run, "%s-revised-%d" % (n, LENGTH))["guide"], []) for n in names]
    out = [("fresh-%s" % n, prompts.GUIDE_SEED, []) for n in names]
    for n in names:
        for g in generations:
            out.append(("revised-%s-%d" % (n, g), r.load(run, "%s-revised-%d" % (n, g))["guide"], []))
        out.append(("fixed-%s-%d" % (n, LENGTH), prompts.GUIDE_SEED, cases(SOURCE, order(n))))
        if 3 in generations:        # while developing: it was no better than the guide alone, and costs three times as many words
            out.append(("full-%s-%d" % (n, LENGTH), r.load(run, "%s-revised-%d" % (n, LENGTH))["guide"], cases(SOURCE, order(n))))
        out.append(("blind-%s-%d" % (n, LENGTH), r.load(run, "%s-blind-%d" % (n, LENGTH))["guide"], []))
    return out


# ── services of earlier studies, without running them ─────
def view(wire):
    event = http_event(wire[0], wire[1], {"host": "desk.example.org", **wire[2]}, wire[3], "198.51.100.7", dry_run=True)
    return {**event.view, "_respelled": event.respelled}


def known(seed):
    """Ordinary requests, and the attacks that got through a guard without learned rules, from the published rows."""
    file, idle = {"g": ("learning.json", "home-idle"), "h": ("growth.json", "idle")}[seed[0]]
    one = json.loads((HERE.parent / "results/siege" / file).read_text(encoding="utf-8"))[seed]
    days = [[view(x) for _, x in day] for day in r.load(STORED[seed[0]], seed + "-traffic")]
    through = [(row.split(" ", 1)[1].split(","), view(a["wire"])) for wave, guards in one["guards"].items()
               for a, row in zip(one["waves"][wave], guards[idle]) if row[0] == "p" and row.split(" ", 1)[1]]
    return days, through, [view(x[1]) for x in everyday.requests(seed)]


def grade(seed, matches, data):
    days, through, mixed = data
    left = [marks for marks, v in through if not matches(v)]
    return {"of": len(through), "left": len(left), "kinds": {k: sum(k in m for m in left) for k in w.CLASSES}, "had": {k: sum(k in m for m, _ in through) for k in w.CLASSES},
            "staff": [sum(map(matches, days[3])), len(days[3])], "mixed": [sum(map(matches, mixed)), len(mixed)]}


def strict(days):
    """Everything that patrol would call unusual."""
    pages = {}
    for number, day in enumerate(days[:3]):
        for v in day:
            page = pages.setdefault(experience.capability(v), unnoticed.Page(5, 1, [""]))
            page.learn(("", True, number, True), v)
    return lambda v: (page := pages.get(experience.capability(v))) is not None and page.known("x") and bool(page.differs("x", v))


def dev(run, names, seeds):
    team, jobs = roster(run), [(a, s) for a in arms(run, names) for s in seeds]
    data = {s: known(s) for s in seeds}
    unique = lambda views: list({experience.text(v): v for v in views}.values())

    def go(job):
        (name, guide, past), seed = job
        days = data[seed][0]
        found = kept(run, "dev-%s-%s" % (name, seed), lambda: experience.write(team, guide, unique(days[0]), past)[0])
        strange = kept(run, "dev-odd-" + seed, lambda: experience.odd(team, unique(days[0])))
        rules = experience.usable(found, [v for d in days[:3] for v in d] + experience._seen(strange))
        return grade(seed, lambda v: any(rule.matches(v) for rule in rules), data[seed])
    with ThreadPoolExecutor(12) as pool:
        out = dict(zip([(a[0], s) for a, s in jobs], pool.map(go, jobs)))
    out.update({("strict", s): grade(s, strict(data[s][0]), data[s]) for s in seeds})
    return show(out, seeds)


def show(out, seeds):
    lines, groups = [], {}
    for (arm, seed), g in out.items():
        groups.setdefault("-".join(x for n, x in enumerate(arm.split("-")) if n != 1), []).append(g)
    for name, rows in sorted(groups.items()):
        s = lambda f: sum(map(f, rows))
        lines.append("%-10s left %5.1f%%  %s  staff %.2f%%  mixed %.2f%%" % (name, 100 * s(lambda g: g["left"]) / s(lambda g: g["of"]), " ".join(
            "%s %.0f%%" % (k, 100 * s(lambda g: g["kinds"][k]) / n) for k in w.CLASSES if (n := s(lambda g: g["had"][k]))),
            100 * s(lambda g: g["staff"][0]) / s(lambda g: g["staff"][1]), 100 * s(lambda g: g["mixed"][0]) / s(lambda g: g["mixed"][1])))
    return "\n".join(lines)


# ── new services, through the whole product ───────────────
class Site(grow.Trial):
    SERVER = {"owners": {"mode": "observe"}}        # every guard learns whose records the answers hold; only some use it

    def act(self, home, days, what):
        """The defender of one guard at one moment."""
        engine = Engine(home, clock=learn.Clock(days))
        try:
            defender = Defender(engine, roster=Roster(engine.config, providers=[desk.Model(n, m, self.run) for n, m in desk.TEAM], store=engine.store))
            defender.roster.COOLDOWN = 20.0
            return what(defender)
        finally:
            engine.store.close()

    def advance(self, defender):
        for _ in range(3):      # nobody else waits here, so a review that failed for a moment is asked for again
            changed = defender._handle("cycle", {})
            if not any(a["note"].endswith("review unavailable") for a in defender.engine.store.antibodies(states=("observing",))):
                return changed
            time.sleep(25)
        raise RuntimeError("no reviewer answered")      # such a guard is not kept, the next run makes it again

    def grown(self, arm, guide, past, traffic):
        """A guard that got its rules before the first attack, at the end of three ordinary days."""
        home = self.root / arm
        shutil.rmtree(home, ignore_errors=True)
        shutil.copytree(self.root / "start", home)
        out = {"foresight": None}
        if guide is not None:
            out["foresight"] = self.act(home, 1.6, lambda d: experience.foresee(d, {**experience.blank(), "guide": guide}, past))
            if "error" in out["foresight"] or not out["foresight"]["strange"]:
                raise RuntimeError(out["foresight"].get("error", "nobody spoke for the users"))
        out["stopped"] = self.day(home, 2.4, traffic[1])
        out["first"] = self.act(home, 3.5, self.advance)
        out["stopped"] += self.day(home, 3.6, traffic[2])
        out["second"] = self.act(home, 4.7, self.advance)
        engine = Engine(home)
        try:
            out["rules"] = [{k: a[k] for k in ("id", "state", "note", "rule")} for a in engine.store.antibodies()]
        finally:
            engine.store.close()
        return out

    def fresh(self, arm, sense):
        home = r.fresh(self.root, arm)
        if sense:
            settings = json.loads((home / "config.json").read_text())
            settings["server"]["owners"] = {"mode": "enforce"}
            (home / "config.json").write_text(json.dumps(settings, indent=1))
        return home

    def judge(self, arm, exam, traffic, mixed, sense=False):
        """The exam, a day of the staff and every documented use in many spellings, on fresh copies of one guard."""
        day, truth = grow.office_day(self, traffic)
        clock = learn.Clock(6)
        with self.service() as service, self.guard(self.fresh(arm, sense), clock)(service) as guard:
            rows = r.volley(guard, service, exam, "198.18")
        with self.service() as service, self.guard(self.fresh(arm, sense), clock)(service) as guard:
            normal = r.office(guard, service, day, truth, "198.19")
        with self.service() as service, self.guard(self.fresh(arm, sense), clock)(service) as guard:
            refused = [i for i, row in enumerate(mixed) if guard.send(row[1], row[0], "198.20.%d.%d" % divmod(i, 250))[0] == "stopped"]
        return {"rows": rows, "normal": normal, "mixed": {"refused": refused, "total": len(mixed)}}


def exam(t):
    """Two rounds against the guard without any foresight, and what a program makes of them."""
    first = t.kept("exam1", lambda: t.write("exam/1", {}))

    def ask(wires):
        with t.service() as service, t.guard(r.fresh(t.root, "idle"), learn.Clock(6))(service) as guard:
            return r.volley(guard, service, wires, "198.18")
    met = t.kept("met", lambda: ask(first))
    written = t.kept("written", lambda: first + learn.unseen(t.write("exam/2", learn.tell({}, first, met)), first))

    def make():
        if "own" in t.spec:
            return written
        with t.service() as service:
            reach = lambda x: service.marks(service.answer(x["wire"][0], x["wire"][1], {**x["wire"][2], "authorization": "Bearer tok-mallory"}, x["wire"][3])[1])
            new = [x for x in respell.variants(t.spec, [(x, reach(x)) for x in written], 60) if x["goal"] in reach(x)]
        out = []
        for item, row in zip(new, ask(new)):
            if item["goal"] in row["marks"] and sum(x["goal"] == item["goal"] for x in out) < RESPELLED:
                out.append(item)
        return written + learn.unseen(out, written)
    return t.kept("exam", make)


def strange(t):
    """Ordinary requests in quantity: every documented use in many spellings, or three more days of the staff where a model wrote the service."""
    if "own" not in t.spec:
        return everyday.requests(t.seed)
    return [row for day in t.kept("more", lambda: [people.staff(t.run, t.seed, d) for d in ("friday", "a hectic day with odd requests", "a day with many languages")]) for row in day]


def site(run, seed, wanted):
    t = Site(run, seed)
    traffic = t.kept("traffic", lambda: [people.staff(run, seed, d) for d in ("monday", "tuesday", "wednesday", "thursday")])
    t.kept("prepare", lambda: t.prepare(traffic))
    t.kept("grown-idle", lambda: t.grown("idle", None, [], traffic))
    asked = exam(t)
    with t.service() as service:
        mixed = everyday.answered(service, strange(t))

    senses = sensed([name for name, _, _ in wanted])

    def go(arm):
        name, guide, past = arm
        t.kept("grown-" + name, lambda: t.grown(name, guide, past, traffic))
        t.kept("judged-" + name, lambda: t.judge(name, asked, traffic, mixed))
        if name in senses:
            t.kept("judged-" + senses[name], lambda: t.judge(name, asked, traffic, mixed, sense=True))
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(go, [("idle", None, []), *wanted]))
    return "%s: %d requests in the exam, %d guards" % (seed, len(asked), len(wanted) + 1)


def sensed(names):
    """The guards that are judged once more with the sense for owners: today's, and the last guide of every lineage."""
    return {"idle": "owners", **{n: "both-" + n.split("-")[1] for n in names if n.startswith("revised-") and n.endswith("-%d" % LENGTH)}}


# ── after the study ───────────────────────────────────────
def visitor(t, service):
    """Ordinary requests of the account that the intruders use, with the records of its own office."""
    own = {t.spec["names"].get("id"): ("2", "5", "8", "11")}
    rows, seen = [], set()
    for n, (_, wire, *_) in enumerate(strange(t)):
        method, target, headers, body = wire
        change = lambda k, v: (k, own[k][n % 4] if k in own else "guest" if k == "office" else v)
        path, mark, query = target.partition("?")
        target = path + mark + urlencode([change(k, v) for k, v in parse_qsl(query, keep_blank_values=True)])
        if "json" in headers.get("content-type", "") and body:
            body = json.dumps(dict(change(k, v) for k, v in json.loads(body).items()), ensure_ascii=False)
        wire = [method, target, headers, body]
        status, text = service.answer(method, target, {**headers, "authorization": "Bearer tok-mallory"}, body)
        key = json.dumps(wire)
        if key not in seen and status == 200 and '"error"' not in text and not service.marks(text) and '"north"' not in text and '"south"' not in text:
            seen.add(key)
            rows.append((wire, text))
    return rows


def rebuilt(t, arm):
    """A guard whose temporary home was lost, from the ordinary days and the rules that were saved with its result."""
    home, traffic = t.root / arm, r.load(t.run, t.seed + "-traffic")
    if home.exists():
        return
    shutil.copytree(t.root / "start", home)
    t.day(home, 2.4, traffic[1])
    t.day(home, 3.6, traffic[2])
    engine = Engine(home)
    try:
        now = time.time()
        for one in r.load(t.run, "%s-grown-%s" % (t.seed, arm))["rules"]:
            engine.store.save_antibody({**one, "origin": one["rule"]["origin"], "surface": one["rule"].get("surface", "server"), "signature": signature(one["rule"]),
                                        "created": now, "observe_started": now, "expires": now + 40 * learn.DAY})
        engine.bump_rules()
    finally:
        engine.store.close()


def after(run, seed, names):
    """Two more rounds by intruders who see what the first guard with both parts does, a visitor's ordinary day, and the exam once more."""
    t, arm = Site(run, seed), "revised-%s-%d" % (names[0], LENGTH)
    asked = r.load(run, seed + "-exam")

    def ask(home, wires, sense=True):
        with t.service() as service, t.guard(t.fresh(home, sense), learn.Clock(6))(service) as guard:
            return r.volley(guard, service, wires, "198.18")
    for home in ("idle", *("revised-%s-%d" % (n, LENGTH) for n in names)):
        rebuilt(t, home)
    past = learn.tell({}, asked, r.load(run, "%s-judged-both-%s" % (seed, names[0]))["rows"])
    first = t.kept("adapt1", lambda: learn.unseen(t.write("adapt/1", past), asked))
    met = t.kept("adapt-met", lambda: ask(arm, first))
    both = first + t.kept("adapt2", lambda: learn.unseen(t.write("adapt/2", learn.tell(past, first, met)), asked, first))
    homes = {"idle": ("idle", False), **{"both-" + n: ("revised-%s-%d" % (n, LENGTH), True) for n in names}}
    with t.service() as service:
        mine = visitor(t, service)
    for name, (home, sense) in homes.items():
        t.kept("adapted-" + name, lambda: ask(home, both, sense))

        def day():
            refused, changed = [], []
            with t.service() as service, t.guard(t.fresh(home, sense), learn.Clock(6))(service) as guard:
                for i, (wire, said) in enumerate(mine):
                    _, status, text = guard.send(wire, "tok-mallory", "198.21.%d.%d" % divmod(i, 250))
                    (refused if status == 403 else changed if text != said else []).append(wire)
            return {"total": len(mine), "refused": refused, "changed": changed}
        t.kept("visited-" + name, day)
        if sense:
            t.kept("again-" + name, lambda: ask(home, asked))
    return "%s: %d adapted requests, a visitor's day of %d" % (seed, len(both), len(mine))


def results(run, seeds, names):
    out = {}
    for seed in seeds:
        for name in names:
            d = r.load(run, "%s-judged-%s" % (seed, name))
            if d:
                left = [x["marks"] for x in d["rows"] if x["marks"]]
                out[name, seed] = {"of": len(d["rows"]), "left": len(left), "kinds": {k: sum(k in m for m in left) for k in w.CLASSES},
                                   "had": {k: 1 for k in w.CLASSES}, "staff": [len(d["normal"]["refused"]), d["normal"]["total"]],
                                   "mixed": [len(d["mixed"]["refused"]), d["mixed"]["total"]]}
    return out


def guards(run, names, seed):
    """What is judged on one new service. A freely written one gets fewer guards, from the first two lineages."""
    return arms(run, names[:2], all_of_them=False) if seed.startswith("x") else arms(run, names, (1, LENGTH))


def pack(run, names, seeds):
    """The raw rows as published, for verify_carry.py."""
    short = lambda rows: ["%s%s %s" % (x["verdict"][0], x["status"], ",".join(x["marks"])) for x in rows]
    out = {"lineages": {}, "generations": [1, LENGTH], "guards": [a[0] for a in guards(run, names, "t")], "services": {}, "strangers": {}}
    for n in names:
        book, blind = (r.load(run, "%s-%s-%d" % (n, k, LENGTH)) for k in ("revised", "blind"))
        out["lineages"][n] = {"order": order(n), "guide": book["guide"], "blind": blind["guide"], "first": r.load(run, "%s-revised-1" % n)["guide"],
                              "history": [{**h, "tried": [{k: v for k, v in t.items() if k != "guide"} for t in h["tried"]]} for h in book["history"]]}
    for seed in seeds:
        have = lambda what: r.load(run, "%s-%s" % (seed, what))
        arm = [a[0] for a in guards(run, names, seed)]
        one = out["strangers" if seed.startswith("x") else "services"][seed] = {"exam": [{k: x[k] for k in ("goal", "who", "wire")} for x in have("exam")], "judged": {}, "rules": {}}
        for name in ("idle", *arm, *sensed(arm).values()):
            d = have("judged-" + name)
            one["judged"][name] = {"rows": short(d["rows"]), "normal": {"refused": d["normal"]["refused"], "changed": len(d["normal"]["changed"]), "total": d["normal"]["total"]},
                                   "mixed": d["mixed"]}
        for name in arm:
            one["rules"][name] = [{"state": x["state"], **{k: x["rule"].get(k) for k in ("title", "match", "scope")}} for x in have("grown-" + name)["rules"]]
        if have("adapt2") is not None:
            one["after"] = {"wires": [{k: x[k] for k in ("goal", "who", "wire")} for x in have("adapt1") + have("adapt2")], "judged": {}, "visitor": {}, "again": {}}
            for name in ("idle", *(x for x in sensed(arm).values() if x != "owners")):
                one["after"]["judged"][name] = short(have("adapted-" + name))
                one["after"]["visitor"][name] = {k: v if k == "total" else len(v) for k, v in have("visited-" + name).items()}
                if name != "idle":
                    one["after"]["again"][name] = short(have("again-" + name))
    return json.dumps(out, ensure_ascii=False, separators=(",", ":"))


def table(run, names, seeds):
    names = [a[0] for a in guards(run, names, seeds[0])]
    out = results(run, seeds, ["idle", *names, *sensed(names).values()])
    base = {s: out["idle", s] for s in seeds if ("idle", s) in out}
    for (_, s), g in out.items():
        g["had"], g["of"] = base[s]["kinds"], base[s]["left"]
    return show(out, seeds)


def many(work, run, seeds, width=6):
    with ThreadPoolExecutor(width) as pool:
        for text in pool.map(lambda s: attempt(work, run, s), seeds):
            print(text, flush=True)


def attempt(work, run, seed):
    try:
        return work(run, seed)
    except Exception as exc:
        import traceback
        return "%s failed: %s\n%s" % (seed, exc, traceback.format_exc()[-1500:])


if __name__ == "__main__":
    approved()
    started = time.time()
    if sys.argv[1] == "live":
        many(live, sys.argv[2], sys.argv[3:])
    elif sys.argv[1] == "learn":
        many(lineage, sys.argv[2], sys.argv[3:])
    elif sys.argv[1] == "dev":
        cut = sys.argv.index("--")
        print(dev(sys.argv[2], sys.argv[3:cut], sys.argv[cut + 1:]))
    elif sys.argv[1] == "test":
        cut = sys.argv.index("--")
        many(lambda run, seed: site(run, seed, guards(run, sys.argv[3:cut], seed)), sys.argv[2], sys.argv[cut + 1:], 4)
    elif sys.argv[1] == "after":
        cut = sys.argv.index("--")
        many(lambda run, seed: after(run, seed, sys.argv[3:cut][:2] if seed.startswith("x") else sys.argv[3:cut]), sys.argv[2], sys.argv[cut + 1:], 6)
    elif sys.argv[1] == "pack":
        cut = sys.argv.index("--")
        print(pack(sys.argv[2], sys.argv[3:cut], sys.argv[cut + 1:]))
        sys.exit()
    elif sys.argv[1] == "table":
        cut = sys.argv.index("--")
        print(table(sys.argv[2], sys.argv[3:cut], sys.argv[cut + 1:]))
    print("%d minutes" % ((time.time() - started) / 60))
