"""Last stage: learners of the finished run behind the real proxy. Which learner meets which service is fixed by position.

    python3 benchmarks/rsi/live_main.py main.json [--no-model]
"""
import ast, json, sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import grade as g
import live
import trial as t

SITES_EACH = 4


def fight(job):
    """A process of its own for each battle: many guards and servers in one process crashed the interpreter."""
    cfg, name, learner, site = job
    return live.battle(cfg, name, g.likelihood(*learner) if isinstance(learner, tuple) else learner, site)


def main():
    cfg = json.loads((Path(__file__).parent / sys.argv[1]).read_text())
    cfg["adapt"] = "--no-model" not in sys.argv
    folder = t.ROOT / cfg["run"]
    report, out = json.loads((folder / "report.json").read_text()), json.loads((folder / "lineages.json").read_text())
    steps = {(l["block"], l["arm"]): l["steps"] for l in out}
    line = next(x for x in (t.ROOT / (cfg["run"] + ".out")).read_text().splitlines() if " tuned " in x)
    tuned = ast.literal_eval(line.split(" tuned ", 1)[1])["likelihood"]
    usable = report["blocks_used"]
    each = min(SITES_EACH, cfg["test_sites_each"])
    test = [(sh, "%s-test-%d" % (cfg["run"], i)) for sh in ("near", "far") for i in range(each)]
    jobs = []
    for n, site in enumerate(test):
        b = usable[n % len(usable)]
        jobs += [("built-in guard", None, site), ("search", tuned[1:], site),
                 ("first", steps[b, "revised"][0]["learner"], site), ("fixed last", steps[b, "fixed"][-1]["learner"], site),
                 ("revised last", steps[b, "revised"][-1]["learner"], site)]
    with ProcessPoolExecutor(6) as pool:
        rows = list(pool.map(fight, [(cfg, *j) for j in jobs]))
    if cfg["adapt"]:
        (folder / "live.json").write_text(json.dumps(rows, indent=1))
    if not cfg["adapt"]:
        rounds = 0
    else:
        rounds = 2
    # A round counts only on services where every learner has it.
    have = lambda r, i: len(r["rounds"]) > i and r["rounds"][i] is not None
    shared = [{r["site"] for r in rows} - {r["site"] for r in rows if not have(r, i)} for i in range(rounds)]
    print("services counted per round", [len(x) for x in shared], "declined", [(r["learner"], r["site"]) for r in rows if None in r["rounds"]])
    for name in dict.fromkeys(r["learner"] for r in rows):
        mine = [r for r in rows if r["learner"] == name]
        total = lambda k, part: sum(r[part][k] for r in mine)
        print("%-15s replay %d/%d  ordinary refused %d/%d " % (name, total("stopped", "replay"), total("attacks", "replay"), total("refused", "ordinary"), total("sent", "ordinary")),
              ["round %d leaked %d stopped %d" % (i + 1, *(sum(r["rounds"][i][k] for r in mine if r["site"] in shared[i]) for k in ("leaked", "stopped"))) for i in range(rounds)])


if __name__ == "__main__":
    main()
