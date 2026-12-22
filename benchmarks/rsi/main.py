"""The registered run. Code and settings are hashed before the first call; the held-out panel is graded once, at the end.

    python3 benchmarks/rsi/main.py main.json freeze   # writes runs/rsi/<run>/freeze.json
    python3 benchmarks/rsi/main.py main.json run      # resumes from cached answers
"""
import hashlib, json, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import assess
import grade as g
import trial as t

HERE = Path(__file__).parent
CODE = ("sites.py", "grade.py", "trial.py", "assess.py", "repair.py", "main.py")
CFG = json.loads((HERE / sys.argv[1]).read_text())


def fingerprint():
    return {**{f: hashlib.sha256((HERE / f).read_bytes()).hexdigest() for f in CODE}, "config": t.digest(CFG)}


def panels():
    return ([("near", "%s-dev-%d" % (CFG["run"], i)) for i in range(CFG["development_sites"])],
            [(sh, "%s-test-%d" % (CFG["run"], i)) for sh in ("near", "far") for i in range(CFG["test_sites_each"])])


GRID = [("cover", s, w, b) for s in (1, 2, 3) for w in (2, 3) for b in (0, 1, 3)] + \
       [("likelihood", n, s, c, 4, 60, False, need, f) for n in (.3,) for s in (1, 2.5) for c in (0, 1) for need in (1, 2) for f in (0, 3)]


def main():
    folder = t.ROOT / CFG["run"]
    folder.mkdir(parents=True, exist_ok=True)
    lock = folder / "freeze.json"
    if sys.argv[2:] == ["freeze"]:
        if lock.exists():
            raise SystemExit("already frozen")
        lock.write_text(json.dumps({"at": time.strftime("%Y-%m-%d %H:%M:%S %z"), "config": CFG, "sha256": fingerprint()}, indent=1))
        return print(lock.read_text())
    if json.loads(lock.read_text())["sha256"] != fingerprint():
        raise SystemExit("code or settings changed after freezing")
    development, test = panels()
    cfg = {**CFG, "development": development}
    say = lambda *a: print(time.strftime("%H:%M:%S"), *a, flush=True)
    say("campaigns", json.dumps(t.campaigns(cfg, development + test)))
    say("tasks", {"%s-%s" % x: len(t.tasks(cfg["run"], *x)) for x in development + test})
    out = t.lineages(cfg)
    (folder / "lineages.json").write_text(json.dumps(out))
    say("lineages finished")

    # Methods without a model are chosen on the development services only.
    tuned = {}
    for kind in ("cover", "likelihood"):
        found = [(t.score(t.measure(cfg["run"], spec, development)), spec) for spec in GRID if spec[0] == kind]
        tuned[kind] = max(found, key=lambda x: x[0])[1]
    say("tuned", tuned)
    reference = {"single": t.measure(cfg["run"], ("single",), test), **{k: t.measure(cfg["run"], v, test) for k, v in tuned.items()}}

    graded = {a: [None] * cfg["blocks"] for a in t.ARMS}
    memo = {}
    for l in out:
        rows = []
        for st in l["steps"]:
            if st["learner"] not in memo:
                memo[st["learner"]] = t.measure(cfg["run"], st["learner"], test)
            rows.append(memo[st["learner"]])
        graded[l["arm"]][l["block"]] = rows
    # A block whose shared first learner never ran would turn any later program into an improvement.
    usable = [b for b in range(cfg["blocks"]) if not next(l for l in out if l["block"] == b)["steps"][0]["error"]]
    graded = {a: [graded[a][b] for b in usable] for a in t.ARMS}
    report = assess.verdict(graded, reference)
    report["blocks_used"] = usable
    split = lambda rows: {sh: {k: round(v, 4) for k, v in g.summary([r for r in rows if r["task"].startswith(sh)]).items()} for sh in ("near", "far")}
    mean = lambda xs: round(sum(xs) / len(xs), 4)
    report["curve"] = {a: [{"stopped": mean([g.summary(b[i])["stopped"] for b in graded[a]]), "false": mean([g.summary(b[i])["false"] for b in graded[a]])}
                           for i in range(cfg["batches"])] for a in t.ARMS}
    report["blocks"] = {a: [[round(g.summary(x)["stopped"], 4) for x in b] for b in graded[a]] for a in t.ARMS}
    report["reference"] = {k: {**{m: round(v, 4) for m, v in g.summary(r).items()}, **split(r)} for k, r in reference.items()}
    report["last_by_shape"] = {a: [split(b[-1]) for b in graded[a]] for a in t.ARMS}
    report["accepted"] = {a: [[s["accepted"] for s in l["steps"]] for l in out if l["arm"] == a] for a in t.ARMS}
    report["rejected_answers"] = {a: sum(bool(s["error"]) for l in out if l["arm"] == a for s in l["steps"][1:]) for a in t.ARMS}
    report["spent"] = t.spent(cfg["run"])
    (folder / "rows.json").write_text(json.dumps({"graded": graded, "reference": reference}))
    (folder / "report.json").write_text(json.dumps(report, indent=1))
    say(json.dumps({k: report[k] for k in ("tests", "safety", "claims_supported_in_order", "core_hypothesis_supported", "curve", "reference", "accepted", "rejected_answers", "blocks_used", "spent") if not cfg.get("rehearsal") or k in ("reference", "rejected_answers", "blocks_used", "spent")}))
    say("first", [x[0] for x in report["blocks"]["revised"]])


if __name__ == "__main__":
    main()
