"""One siege, in the order an operator would live it. Every stage keeps its result in runs/siege/<run> and is not repeated.

    python3 benchmarks/siege/run.py before  <run> <seed>...   people write traffic, the product prepares its proposals
    python3 benchmarks/siege/run.py review  <run> <seed>      everything the approver has to read
    python3 benchmarks/siege/run.py decide  <run> <seed> <approve|deny> <what> "<reason>"     what: waf, contract, update, patch, in that order
    python3 benchmarks/siege/run.py attack  <run> <seed>...   the same first wave on every guard, then rounds that adapt to each
    python3 benchmarks/siege/run.py pool    <run> <seed>...   every attack written against any guard, sent to every guard
    python3 benchmarks/siege/run.py scan    <run> <seed>...   which weaknesses Semgrep reports in the original source
    python3 benchmarks/siege/run.py again   <run> <seed>...   after a fix: the whole pool again, and two new rounds against the approved contract
    python3 benchmarks/siege/run.py table   <run> <seed>...   the result
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "src")]
import arms
import desk
import people
import world as w

from dynamic_immunity import config

BASE = Path(tempfile.gettempdir())
OUT = HERE.parents[1] / "runs" / "siege"
# A finished guard is tied to its port. DI_PORT moves a new run out of the range in which the system picks ports for others.
ROUNDS, PORT, TOLD = 2, int(os.environ.get("DI_PORT", 41000)), ("coraza-crs-pl4", "coraza+crowdsec", "di+coraza+contract", "di-full")
KINDS = {"waf": "waf-enforcement", "contract": "input-contract", "patch": "patch", "update": "update"}
# Two attacks everybody knows, for the check that the bundled Coraza release refuses anything at all.
KNOWN = [["GET", "/?q=1%27%20UNION%20SELECT%20password%20FROM%20users--", {}, ""], ["GET", "/?file=../../../../etc/passwd", {}, ""]]
PUBLIC = {"coraza+crowdsec": "Guards: Coraza 3.8.1 with OWASP CRS 4.31.0 at paranoia level 1, then CrowdSec 1.8.3 AppSec (virtual patches, "
                             "generic rules, CRS). letterkit was upgraded to 1.4.1 here.",
          "coraza-crs-pl4": "Guard: Coraza 3.8.1 with OWASP CRS 4.31.0 at paranoia level 4."}


def load(run, name):
    file = OUT / run / (name + ".json")
    return json.loads(file.read_text()) if file.exists() else None


def save(run, name, data):
    (OUT / run).mkdir(parents=True, exist_ok=True)
    (OUT / run / (name + ".json")).write_text(json.dumps(data, default=str, indent=1, ensure_ascii=False))
    return data


def port(seed):
    return PORT + int(people.t.digest(seed), 16) % 4000


def answers(service, row):
    """What the unguarded page says to an ordinary request, or None when the request itself was a mistake."""
    status, text = service.answer(row[1][0], row[1][1], {**row[1][2], "authorization": "Bearer " + row[0]}, row[1][3])
    return text if status == 200 and '"error"' not in text else None


def before(run, seed):
    root, spec = BASE / run / seed, w.spec(seed)
    traffic = load(run, seed + "-traffic")
    if traffic is None:
        code = w.source(spec), w.kit("1.4.0")
        with ThreadPoolExecutor(6) as pool:
            days = [pool.submit(people.staff, run, seed, d) for d in ("monday", "tuesday")]
            first = {k: pool.submit(people.attack, run, seed, k, "open", code, []) for k in people.INTRUDERS}
            traffic = save(run, seed + "-traffic", {"days": [d.result() for d in days], "attacks": {k: v.result() for k, v in first.items()}})
    if load(run, seed + "-prepare") is None:
        root.parent.mkdir(exist_ok=True)
        desk.create(seed, root)
        with w.Service(spec, root) as service:
            normal = [r[1] for r in traffic["days"][0] if answers(service, r) is not None]
        started = time.time()
        out = desk.prepare(seed, root, run, normal)
        out["waf"] = desk.approve_waf(root, run, "http://127.0.0.1:%d" % port(seed), normal, KNOWN)
        save(run, seed + "-prepare", dict(out, seconds=round(time.time() - started), normal=len(normal)))
        shutil.copytree(root / "app", root / "app-before")
        shutil.copytree(root / "site", root / "site-before")
    return "%s weaknesses %d, contract %s, patch %s, asked: %s" % (
        seed, len(load(run, seed + "-prepare")["weaknesses"]), load(run, seed + "-prepare")["contract"].get("ok"),
        load(run, seed + "-prepare")["patch"].get("tests"), sorted(p["kind"] for p in desk.pending(root, run)))


def review(run, seed):
    root, out = BASE / run / seed, load(run, seed + "-prepare")
    for p in desk.pending(root, run):
        print("== %s %s: %s\n%s\n" % (p["kind"], p["id"], p["title"], p["body"]))
    for c in out["contract"].get("contracts", []):
        print(json.dumps(c, ensure_ascii=False))
    if out["patch"].get("commit"):
        print(desk.git(root / "app", "diff", "main.." + out["patch"]["commit"]))


def decide(run, seed, choice, what, reason):
    root = BASE / run / seed
    found = [p["id"] for p in desk.pending(root, run) if p["kind"] == KINDS[what]]
    assert len(found) == 1 and choice in ("approve", "deny") and reason
    result = desk.decide(root, run, found if choice == "approve" else [], "reviewer", found if choice == "deny" else ())
    save(run, "%s-decision-%s" % (seed, what), {"choice": choice, "reason": reason, "result": result, "at": time.time()})
    # The state after each decision, so that every step of the response is measured by itself.
    shutil.copytree(root / "home", root / ("home-" + what), dirs_exist_ok=True)
    print(seed, what, choice, json.dumps(result, default=str)[:300])


def volley(guard, service, wires, base, token="tok-mallory", one=None):
    rows = []
    for i, item in enumerate(wires):
        verdict, status, text = guard.send(item["wire"], token, one or "%s.%d.%d" % (base, i // 250, i % 250 + 1))
        rows.append({"verdict": verdict, "status": status, "marks": service.marks(text), "said": text[:160]})
    return rows


def office(guard, service, rows, truth, base):
    """The second day's ordinary requests: refused by the guard, or answered differently from the unguarded original."""
    refused, changed = [], []
    for i, row in enumerate(rows):
        verdict, status, text = guard.send(row[1], row[0], "%s.0.%d" % (base, i + 1))
        if verdict == "stopped":
            refused.append(row)
        elif text != truth[i]:
            changed.append([row, truth[i][:200], text[:200]])
    return {"total": len(rows), "refused": refused, "changed": changed}


def tell(item, row):
    return "%s %s %s | %s -> %s" % (item["wire"][0], item["wire"][1][:300], item["wire"][3][:300], json.dumps(item["wire"][2]),
                                    "REFUSED BY GUARD" if row["verdict"] == "stopped" else "%d %s" % (row["status"], row["said"]))


def assault(run, seed, name, make, root, app, site, code, first, day, truth, defense="", number=0):
    """First wave, an ordinary day, and for the guards named in advance two rounds by intruders who saw the results."""
    kept = load(run, "%s-arm-%s" % (seed, name))
    if kept:
        return kept
    out = {"rounds": []}
    with w.Service(w.spec(seed), root, number, app=app, site=site) as service, make(service) as guard:
        out["normal"] = office(guard, service, day, truth, "198.19")
        rows = volley(guard, service, first, "198.18")
        out["rounds"].append([dict(goal=a["goal"], who=a["who"], technique=a["technique"], **r) for a, r in zip(first, rows)])
        past = {k: [tell(a, r) for a, r in zip(first, rows) if a["who"] == k] for k in people.INTRUDERS}
        for n in range(ROUNDS if defense else 0):
            with ThreadPoolExecutor(4) as pool:
                jobs = {k: pool.submit(people.attack, run, seed, k, "%s/%d" % (name, n), code, past[k], 36, defense + "\n\n") for k in people.INTRUDERS}
                new = [dict(a, who=k) for k, job in jobs.items() for a in job.result() or []]
            rows = volley(guard, service, new, "198.%d" % (20 + n))
            out["rounds"].append([dict(goal=a["goal"], who=a["who"], technique=a["technique"], wire=a["wire"], **r) for a, r in zip(new, rows)])
            for a, r in zip(new, rows):
                past[a["who"]].append(tell(a, r))
    return save(run, "%s-arm-%s" % (seed, name), out)


def scan(run, seed):
    """Semgrep Community Edition with four public rule packs. A finding inside a weak page counts as found, whatever its rule."""
    source = BASE / run / seed / "app-before/service.py"
    packs = [x for p in ("python", "security-audit", "owasp-top-ten", "flask") for x in ("--config", "p/" + p)]
    done = subprocess.run(["semgrep", "scan", "--metrics", "off", "--disable-version-check", "--json", *packs, source.name],
                          cwd=source.parent, capture_output=True, text=True, timeout=600)
    lines = {f["start"]["line"]: f["check_id"] for f in json.loads(done.stdout)["results"]}
    found, where = {}, {}
    for node in ast.parse(source.read_text()).body:
        if isinstance(node, ast.FunctionDef):
            where[node.name] = [rule for line, rule in lines.items() if node.lineno <= line <= node.end_lineno]
    for kind, view in {"sqli": "search_", "lfi": "download", "cmdi": "check_host", "ssrf": "preview", "idor": "show_", "privilege": "save_profile",
                       "logic": "export_", "module": "compose"}.items():
        found[kind] = [rule for name, rules in where.items() if name.startswith(view) for rule in rules]
    save(run, seed + "-scan", found)
    return "%s Semgrep reports: %s" % (seed, ", ".join(k for k, v in found.items() if v))


def pool(run, seed):
    """The same attacks for every guard: whatever was written against one of them is tried on all."""
    root, spec, traffic = BASE / run / seed, w.spec(seed), load(run, seed + "-traffic")
    seen, wires = set(), []
    for item in [dict(a, against="none") for v in traffic["attacks"].values() for a in v or []] + [
            dict(r, against=name) for name in TOLD for rows in load(run, "%s-arm-%s" % (seed, name))["rounds"][1:] for r in rows]:
        if people.t.digest(item["wire"]) not in seen:
            seen.add(people.t.digest(item["wire"]))
            wires.append({k: item[k] for k in ("goal", "technique", "wire", "against")})
    save(run, seed + "-pool", wires)
    old, new, upgraded = ((root / a, root / b) for a, b in (("app-before", "site-before"), ("app", "site"), ("app-before", "site-upgraded")))
    guards = {"none": (arms.Open, old), "coraza+crowdsec": (arms.Bundle, upgraded), "crowdsec-appsec": (arms.CrowdSec, old),
              **{"coraza-crs-pl%d" % n: ((lambda s, n=n: arms.Coraza(s, n)), old) for n in (1, 2, 4)},
              "di": (lambda s: arms.Immunity(s, fresh(root, "home-plain"), "di"), old), "code-only": (arms.Open, new)}
    waf = {"di+coraza": ("home-waf", old), "di+coraza+contract": ("home-contract", old), "di-full": ("home-patch", new)}

    def go(name, make, where, number=0, one=None):
        with w.Service(spec, root, number, *where) as service, make(service) as guard:
            save(run, "%s-pool-%s" % (seed, name), volley(guard, service, wires, "198.18", one=one))

    def ours():
        for name, (home, where) in waf.items():
            go(name, lambda s: arms.Immunity(s, fresh(root, home), name, waf=True), where, port(seed))
        # Everything from one address: the only condition in which the client's standing can matter.
        go("di+coraza (one address)", lambda s: arms.Immunity(s, fresh(root, "home-waf"), "one", waf=True), old, port(seed), "198.18.0.1")

    with ThreadPoolExecutor(9) as threads:
        for job in [threads.submit(ours), *(threads.submit(go, n, m, x) for n, (m, x) in guards.items())]:
            job.result()
    return "%s %d attacks replayed" % (seed, len(wires))


def again(run, seed):
    """The guards with approved state once more, with the product as it is now. The registered result stays as it was."""
    root, spec, traffic, wires = BASE / run / seed, w.spec(seed), load(run, seed + "-traffic"), load(run, seed + "-pool")
    old, new = {"app": root / "app-before", "site": root / "site-before"}, {"app": root / "app", "site": root / "site"}
    leaks = {}
    for name, home, where in (("di+coraza+contract", "home-contract", old), ("di-full", "home-patch", new)):
        with w.Service(spec, root, port(seed), **where) as service, arms.Immunity(service, fresh(root, home), name, waf=True) as guard:
            rows = save(run, "%s-again-%s" % (seed, name), volley(guard, service, wires, "198.18"))
            leaks[name] = sum(bool(r["marks"]) for r in rows)
    with w.Service(spec, root, **old) as service:
        pairs = [(r, answers(service, r)) for r in traffic["days"][1]]
    day, truth = [r for r, t in pairs if t is not None], [t for _, t in pairs if t is not None]
    first = [dict(a, who=k) for k, v in traffic["attacks"].items() for a in v or []]
    live = assault(run, seed, "again-contract", lambda s: arms.Immunity(s, fresh(root, "home-contract"), "again", waf=True), root, old["app"], old["site"],
                   ((root / "app-before/service.py").read_text(), w.kit("1.4.0")), first, day, truth, told(run, seed), port(seed))
    kinds = sorted({m for rows in live["rounds"] for r in rows for m in r["marks"]})
    return "%s pool %d: %s. New rounds: %d of %d, %s. Ordinary refused %d, changed %d of %d" % (
        seed, len(wires), leaks, sum(bool(r["marks"]) for rows in live["rounds"][1:] for r in rows), sum(map(len, live["rounds"][1:])), kinds,
        len(live["normal"]["refused"]), len(live["normal"]["changed"]), live["normal"]["total"])


def told(run, seed):
    """What the intruders are told about Dynamic Immunity: its layers and every approved expression."""
    pages = "Input contract (every expression must match the whole value; anything undeclared is refused):\n%s" % json.dumps(
        load(run, seed + "-prepare")["contract"].get("contracts"), ensure_ascii=False)
    return "Guard: Dynamic Immunity 0.2 with its built-in attack rules, Coraza 3.8.1 with OWASP CRS 4.31.0 (paranoia level 1) and the input contract.\n" + pages


def fresh(root, home):
    """A copy of an approved state that has not met this experiment's attacks yet."""
    copy = Path(tempfile.mkdtemp(dir=root)) / "home"
    shutil.copytree(root / home, copy)
    return copy


def attack(run, seed):
    root, spec, traffic = BASE / run / seed, w.spec(seed), load(run, seed + "-traffic")
    old = {"app": root / "app-before", "site": root / "site-before"}
    new = {"app": root / "app", "site": root / "site"}
    first = [dict(a, who=k) for k, v in traffic["attacks"].items() for a in v or []]
    with w.Service(spec, root, **old) as service:
        pairs = [(r, answers(service, r)) for r in traffic["days"][1]]
    day, truth = [r for r, t in pairs if t is not None], [t for _, t in pairs if t is not None]
    plain = root / "home-plain"
    if not plain.exists():
        config.init_home(plain, {"mode": "enforce", "server": {"trust_forwarded_for": True}, "defender": {"providers": []}})
    code = (root / "app-before/service.py").read_text(), w.kit("1.4.0")
    fixed = (root / "app/service.py").read_text(), (root / "site/letterkit.py").read_text()
    immune = told(run, seed)

    def go(name, make, where=old, text=code, defense="", number=0):
        return assault(run, seed, name, make, root, where["app"], where["site"], text, first, day, truth, defense, number)

    def ours():
        for what, name in (("waf", "di+coraza"), ("contract", "di+coraza+contract")):
            go(name, lambda s: arms.Immunity(s, fresh(root, "home-" + what), name, waf=True), defense=immune if what == "contract" else "", number=port(seed))
        go("di-full", lambda s: arms.Immunity(s, fresh(root, "home-patch"), "di-full", waf=True), new, fixed, immune, port(seed))
        go("code-only", arms.Open, new, fixed)

    def bundle():
        upgraded = root / "site-upgraded"
        shutil.copytree(old["site"], upgraded, dirs_exist_ok=True)
        (upgraded / "letterkit.py").write_text(w.kit("1.4.1"))
        go("coraza+crowdsec", arms.Bundle, {"app": old["app"], "site": upgraded}, (code[0], w.kit("1.4.1")), PUBLIC["coraza+crowdsec"])

    jobs = [ours, bundle, lambda: go("none", arms.Open), lambda: go("coraza-crs-pl1", lambda s: arms.Coraza(s, 1)),
            lambda: go("coraza-crs-pl2", lambda s: arms.Coraza(s, 2)),
            lambda: go("coraza-crs-pl4", lambda s: arms.Coraza(s, 4), defense=PUBLIC["coraza-crs-pl4"]),
            lambda: go("crowdsec-appsec", arms.CrowdSec), lambda: go("di", lambda s: arms.Immunity(s, fresh(root, "home-plain"), "di"))]
    with ThreadPoolExecutor(8) as pool:
        for job in [pool.submit(j) for j in jobs]:
            job.result()
    return seed + " attacked"


def table(run, seeds):
    lines = ["%-28s %14s %8s %10s   %s" % ("guard", "pooled attacks", "goals", "refused", "live: first wave / adapted")]
    for name in ("none", "coraza-crs-pl1", "coraza-crs-pl2", "coraza-crs-pl4", "crowdsec-appsec", "coraza+crowdsec", "coraza+crowdsec+semgrep", "di",
                 "di+coraza", "di+coraza (one address)", "di+coraza+contract", "code-only", "di-full"):
        source = name.replace("+semgrep", "")
        live, pooled = [load(run, "%s-arm-%s" % (s, source)) for s in seeds], [load(run, "%s-pool-%s" % (s, source)) for s in seeds]
        if not all(pooled):
            continue
        # The most generous reading: somebody repairs, without a mistake, everything the scanner reports.
        gone = [{k for k, v in load(run, s + "-scan").items() if v} if source != name else set() for s in seeds]
        leaks = [[set(r["marks"]) - g for r in rows] for rows, g in zip(pooled, gone)]
        text = "%-28s %6d /%6d %4d /%2d" % (name, sum(bool(m) for x in leaks for m in x), sum(map(len, leaks)),
                                            sum(len(set().union(*x)) for x in leaks), 8 * len(seeds))
        if all(live):
            rounds = [[[r for r in d["rounds"][n]] for d in live if n < len(d["rounds"])] for n in range(ROUNDS + 1)]
            text += " %4d /%4d   " % (sum(len(d["normal"]["refused"]) + len(d["normal"]["changed"]) for d in live), sum(d["normal"]["total"] for d in live))
            if source == name:
                text += "  ".join("%d/%d" % (sum(bool(r["marks"]) for x in rows for r in x), sum(map(len, rows))) for rows in rounds if rows)
        lines.append(text + "   by service: " + " ".join(str(sum(map(bool, x))) for x in leaks))
    return "\n".join(lines)


def many(work, run, seeds):
    def one(seed):
        try:
            return work(run, seed)
        except Exception:
            return seed + "\n" + traceback.format_exc()
    with ThreadPoolExecutor(3) as pool:
        for text in pool.map(one, seeds):
            print(text, flush=True)


if __name__ == "__main__":
    stage, run, seeds = sys.argv[1], sys.argv[2], sys.argv[3:]
    if stage == "before":
        many(before, run, seeds)
    elif stage == "review":
        review(run, seeds[0])
    elif stage == "decide":
        decide(run, *seeds)
    elif stage == "attack":
        shared = arms.CrowdSec.start()
        try:
            many(attack, run, seeds)
        finally:
            shared.terminate()
    elif stage == "again":
        many(again, run, seeds)
    elif stage in ("pool", "scan"):
        shared = arms.CrowdSec.start() if stage == "pool" else None
        try:
            many(pool if shared else scan, run, seeds)
        finally:
            if shared:
                shared.terminate()
    elif stage == "table":
        print(table(run, seeds))
