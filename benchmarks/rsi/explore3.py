"""Third exploration: experience covers small and large services. Used services only; supports no claim."""
import json, statistics as st, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import grade as g, method as m, trial as t

if __name__ == "__main__":
    t.WATCH, name = 200, "explore3"
    dev = [("near", "main1-dev-%d" % i) for i in range(10)] + [("far", "main1-test-%d" % i) for i in range(8)]
    test = {"near": [("near", "main1-test-%d" % i) for i in range(8)],
            "far": [("far", "pilot2-test-%d" % i) for i in range(3)] + [("far", "pilot3-test-%d" % i) for i in range(2)]}
    cfg = {"run": name, "model": "claude-sonnet-5-6", "effort": "medium", "blocks": 6, "batches": 6, "development": dev, "arms": ("revised", "fixed")}
    out = m.lineages(cfg)
    (t.ROOT / name / "lineages.json").write_text(json.dumps(out))
    for sh, panel in test.items():
        r = {}
        for l in out:
            r[l["block"], l["arm"]] = [g.summary(t.measure(name, ("pair", s["learner"], l["steps"][0]["learner"]), panel)) for s in l["steps"]]
        for a in cfg["arms"]:
            print(sh, a, [round(st.mean(r[b, a][i]["stopped"] for b in range(6)), 3) for i in range(6)], "false", round(st.mean(r[b, a][-1]["false"] for b in range(6)), 4))
        d = [r[b, "revised"][-1]["stopped"] - r[b, "fixed"][-1]["stopped"] for b in range(6)]
        print(sh, "difference", round(st.mean(d), 3), "sd", round(st.stdev(d), 3), [round(x, 3) for x in d], flush=True)
        both = ("pair", ("likelihood", .3, 1, 1, 4, 60, False, 1, 0), ("cover", 1, 3, 3))
        print(sh, "without AI", round(g.summary(t.measure(name, both, panel))["stopped"], 3), flush=True)
    print(json.dumps(t.spent(name)))
