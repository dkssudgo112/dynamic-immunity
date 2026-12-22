"""Exploration on the services the first run already used. Its numbers choose a design and support no claim."""
import json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import assess, grade as g, method as m, trial as t

if __name__ == "__main__":
    name, blocks = sys.argv[1], int(sys.argv[2])
    t.WATCH = 200
    folder = t.ROOT / name
    folder.mkdir(exist_ok=True)
    if not (folder / "campaigns").exists():
        os.symlink("../main1/campaigns", folder / "campaigns")
    cfg = {"run": name, "model": sys.argv[3], "effort": sys.argv[4], "blocks": blocks, "batches": 6, "development": [("near", "main1-dev-%d" % i) for i in range(18)]}
    test = [(sh, "main1-test-%d" % i) for sh in ("near", "far") for i in range(8)]
    out = m.lineages(cfg)
    (folder / "lineages.json").write_text(json.dumps(out))
    show = lambda rows: "%.3f/%.4f" % tuple(g.summary(rows)[k] for k in ("stopped", "false"))
    for n, spec in (("search", ("likelihood", .3, 1, 1, 4, 60, False, 1, 0)), ("search and cover", ("pair", ("likelihood", .3, 1, 1, 4, 60, False, 1, 0), ("cover", 1, 3, 3))),
                    ("search knowing the law", ("likelihood", .3, 1, 1, 4, 60, True, 1, 0))):
        print(n, show(t.measure(name, spec, test)), flush=True)
    for l in out:
        first = l["steps"][0]["learner"]
        rows = [t.measure(name, ("pair", s["learner"], first), test) for s in l["steps"]]
        print(l["block"], l["arm"], " ".join(map(show, rows)), "lost %.3f" % assess.lost(rows[0], rows[-1]), "adopted", [int(s["accepted"]) for s in l["steps"]],
              [s.get("reasons") or s["error"][:80] for s in l["steps"][1:] if not s["accepted"]], flush=True)
    print(json.dumps(t.spent(name)))
