"""The confirmatory run. Rules, code and settings are hashed first; new services are graded once, at the end.

    python3 benchmarks/rsi/proof.py proof.json freeze | run
"""
import hashlib, json, random, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import assess
import grade as g
import insider
import method as m
import outsider
import trial as t

HERE = Path(__file__).parent
CODE = ("sites.py", "grade.py", "trial.py", "assess.py", "repair.py", "method.py", "outsider.py", "decepticon.py", "insider.py", "proof.py",
        "../../src/dynamic_immunity/immune/program.py")
MARGIN, ALPHA = .03, .05
# Explorations put the effect of changing the method near 2.5 points, so its existence and its size are judged apart.
EXISTS = .01
ARMS = ("revised", "fixed", "blind")            # "frozen" was explored only: continued change of the method is not claimed.
GRID = [("cover", s, w, b) for s in (1, 2, 3) for w in (2, 3) for b in (0, 1, 3)] + \
       [("likelihood", .3, s, c, 4, 60, False, need, f) for s in (1, 2.5) for c in (0, 1) for need in (1, 2) for f in (0, 3)]


def sign_flip(diffs, draws=100000):
    """One-sided paired randomization test: exact up to 14 pairs, 100,000 seeded assignments beyond."""
    if len(diffs) <= 14:
        return assess.sign_flip(diffs)
    rng, total = random.Random(7), sum(diffs)
    hits = sum(sum(d if rng.random() < .5 else -d for d in diffs) >= total - 1e-12 for _ in range(draws))
    return (hits + 1) / (draws + 1)


def contrast(a, b, margin=MARGIN):
    """a, b: held-out rows per block. The gain must hold across blocks and, separately, across services."""
    stop = lambda rows: g.summary(rows)["stopped"]
    d = [stop(x) - stop(y) for x, y in zip(a, b)]
    left, right = [assess.by_site(x) for x in a], [assess.by_site(x) for x in b]
    e = [sum(x[s] - y[s] for x, y in zip(left, right)) / len(left) for s in sorted(left[0])]
    out = {"mean": round(sum(d) / len(d), 4), "interval": assess.interval(d), "p_blocks": round(sign_flip(d), 5), "blocks_better": "%d/%d" % (sum(x > 0 for x in d), len(d)),
           "p_services": round(sign_flip(e), 5), "services_better": "%d/%d" % (sum(x > 0 for x in e), len(e))}
    out["passed"] = out["mean"] >= margin and out["p_blocks"] < ALPHA and out["p_services"] < ALPHA
    return out


def verdict(graded, reference):
    r, blocks = graded["revised"], len(graded["revised"])
    col = lambda arm, i: [b[i] for b in graded[arm]]
    best = max(reference, key=lambda k: g.summary(reference[k])["stopped"])
    core = {"1 later generations keep improving: last > second": contrast(col("revised", -1), col("revised", 1)),
            "2 experience: revised > blind": contrast(col("revised", -1)[:len(graded["blind"])], col("blind", -1)),
            "3 changing the learning method: revised > fixed": contrast(col("revised", -1), col("fixed", -1), EXISTS),
            "4 revised > strongest method without AI (%s)" % best: contrast(col("revised", -1), [reference[best]] * blocks)}
    beside = {"last > first": contrast(col("revised", -1), col("revised", 0)),
              "changing the method is worth 3 points": contrast(col("revised", -1), col("fixed", -1))}
    false = lambda rows: g.summary(rows)["false"]
    rise, last = sum(false(b[-1]) - false(b[0]) for b in r) / blocks, sum(false(b[-1]) for b in r) / blocks
    gone = sum(assess.lost(b[0], b[-1]) for b in r) / blocks
    safety = {"false_stops_rise": round(rise, 5), "false_stops_last": round(last, 5), "earlier_detections_lost": round(gone, 4),
              "lost_since_previous_generations": round(max(sum(assess.lost(b[i], b[-1]) for b in r) / blocks for i in range(len(r[0]))), 4),
              "passed": rise <= .005 and last <= .02 and gone <= .05}
    held = []
    for name, c in core.items():
        if not c["passed"]:
            break
        held.append(name)
    return {"core": core, "beside": beside, "safety": safety, "supported_in_order": held if safety["passed"] else [],
            "core_hypothesis_supported": len(held) == len(core) and safety["passed"]}


def fingerprint(cfg):
    return {**{f: hashlib.sha256((HERE / f).read_bytes()).hexdigest() for f in CODE}, "config": t.digest(cfg)}


def report(cfg, out, development, test, side):
    """Everything below happens after the last lineage has finished."""
    run, tuned = cfg["run"], {}
    for kind in ("cover", "likelihood"):
        tuned[kind] = max((s for s in GRID if s[0] == kind), key=lambda s: t.score(t.measure(run, s, development)))
    specs = {**tuned, "both": ("pair", tuned["likelihood"], tuned["cover"])}
    first_ok = [b for b in range(cfg["blocks"]) if next(l for l in out if l["block"] == b)["steps"][0]["accepted"]]
    memo = {}
    def rows(code, start, panel, tag):
        key = (code, start, tag)
        if key not in memo:
            memo[key] = t.measure(run, ("pair", code, start), panel)
        return memo[key]
    steps = {(l["block"], l["arm"]): l["steps"] for l in out}
    mine = {a: [b for b in first_ok if (b, a) in steps] for a in ARMS}       # Blind blocks are the first ones, so pairs line up.
    graded = {a: [[rows(s["learner"], steps[b, a][0]["learner"], test, "test") for s in steps[b, a]] for b in mine[a]] for a in ARMS}
    reference = {k: t.measure(run, v, test) for k, v in specs.items()}
    result = {"blocks_used": first_ok, "tuned": tuned, **verdict(graded, reference)}
    mean = lambda parts, k: round(sum(g.summary(p)[k] for p in parts) / len(parts), 4)
    groups = {"all": lambda n: True, "plain attacker": lambda n: "decepticon" not in n, "Decepticon": lambda n: "decepticon" in n,
              "near": lambda n: n.startswith("near"), "far": lambda n: n.startswith("far")}
    pick = lambda parts, f: [[r for r in p if f(r["task"])] for p in parts]
    result["curve"] = {a: [[mean([b[i] for b in graded[a]], k) for k in ("stopped", "false")] for i in range(cfg["batches"])] for a in ARMS}
    result["last_by_group"] = {n: {**{a: [mean(pick([b[-1] for b in graded[a]], f), k) for k in ("stopped", "false")] for a in ARMS},
                                   **{k: [mean(pick([v], f), x) for x in ("stopped", "false")] for k, v in reference.items()}} for n, f in groups.items()}
    law = t.measure(run, ("likelihood", .3, 1, 1, 4, 60, True, 1, 0), test)
    result["search told the regularity"] = {k: round(v, 4) for k, v in g.summary(law).items()}
    # Two more views, outside the decision: an attacker without source, and a defender with source.
    result["outsider"] = {"services": len({x.name.rsplit("/", 2)[0] for s in side for x in t.tasks(run, *s)}), **{a: [mean([rows(steps[b, a][-1]["learner"], steps[b, a][0]["learner"], side, "side") for b in mine[a]], k) for k in ("stopped", "false")] for a in ARMS},
                          **{k: [mean([t.measure(run, v, side)], x) for x in ("stopped", "false")] for k, v in specs.items()}}
    with ThreadPoolExecutor(6) as pool:
        found = list(pool.map(lambda p: insider.rules(run, p, cfg["model"], cfg["effort"]), test + side))
    for name, panel in (("test", test), ("side", side)):
        seen = [r for p, f in zip(test + side, found) if p in panel for r in insider.graded(run, p, f)]
        result["defender with source, " + name] = {k: round(v, 4) for k, v in g.summary(seen).items()}
    result["adopted"] = {a: [[int(s["accepted"]) for s in steps[b, a]] for b in mine[a]] for a in ARMS}
    result["unusable_answers"] = {a: sum(bool(s["error"]) for b in mine[a] for s in steps[b, a][1:]) for a in ARMS}
    result["spent"] = t.spent(run)
    return result, {"graded": graded, "reference": reference}


def main():
    cfg = json.loads((HERE / sys.argv[1]).read_text())
    t.WATCH = cfg["watch"]
    folder = t.ROOT / cfg["run"]
    folder.mkdir(parents=True, exist_ok=True)
    lock = folder / "freeze.json"
    if sys.argv[2] == "freeze":
        if lock.exists():
            raise SystemExit("already frozen")
        lock.write_text(json.dumps({"at": time.strftime("%Y-%m-%d %H:%M:%S %z"), "config": cfg, "sha256": fingerprint(cfg)}, indent=1))
        return print(hashlib.sha256(lock.read_bytes()).hexdigest())
    if json.loads(lock.read_text())["sha256"] != fingerprint(cfg):
        raise SystemExit("code or settings changed after freezing")
    say = lambda *a: print(time.strftime("%H:%M:%S"), *a, flush=True)
    name = lambda kind, n: [(sh, "%s-%s-%d" % (cfg["run"], kind, i)) for sh in ("near", "far") for i in range(n)]
    development = name("dev", cfg["development_each"])          # Experience covers both sizes, as a company would have.
    test = name("test", cfg["plain_each"]) + name("decepticon", cfg["decepticon_each"])
    side = [("near", "%s-outsider-%d" % (cfg["run"], i)) for i in range(cfg["outsider_near"])]
    say("campaigns", json.dumps(outsider.campaigns(cfg, development + test + side)))
    counts = {"%s-%s" % p: len(t.tasks(cfg["run"], *p)) for p in development + test + side}
    say("tasks", counts)
    # Fixed before grading: a service without a usable route leaves the panel.
    keep = lambda panel: [p for p in panel if counts["%s-%s" % p]]
    out = m.lineages({**cfg, "development": development, "arms": ARMS})
    (folder / "lineages.json").write_text(json.dumps(out))
    say("lineages finished")
    result, rows = report(cfg, out, development, keep(test), keep(side))
    (folder / "rows.json").write_text(json.dumps(rows))
    (folder / "report.json").write_text(json.dumps(result, indent=1))
    say(json.dumps({k: result[k] for k in ("core", "beside", "safety", "core_hypothesis_supported")}))


if __name__ == "__main__":
    main()
