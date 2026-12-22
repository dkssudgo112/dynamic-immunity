"""Asked after proof1, registered before any answer: does rewriting the study every generation beat writing it once?

Same 30 blocks, first answers, experience and test services as proof1; only the `frozen` lineages are new. proof1's
results for `revised` were known when this was written, so this is a follow-up comparison, not a second confirmation.
Supported if revised minus frozen is at least 1 point with p < .05 across blocks and, separately, across services.
Anything else is reported as: repeated revision of the learning method is not shown to help.

    python3 benchmarks/rsi/after.py
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import grade as g
import method as m
import proof
import trial as t

if __name__ == "__main__":
    cfg = json.loads((proof.HERE / "proof.json").read_text())
    t.WATCH, folder = cfg["watch"], t.ROOT / cfg["run"]
    if json.loads((folder / "freeze.json").read_text())["sha256"] != proof.fingerprint(cfg):
        raise SystemExit("code or settings changed since proof1")
    name = lambda kind, n: [(sh, "%s-%s-%d" % (cfg["run"], kind, i)) for sh in ("near", "far") for i in range(n)]
    out = m.lineages({**cfg, "development": name("dev", cfg["development_each"]), "arms": ("frozen",)})
    test = name("test", cfg["plain_each"]) + name("decepticon", cfg["decepticon_each"])
    frozen = [[t.measure(cfg["run"], ("pair", s["learner"], l["steps"][0]["learner"]), test) for s in l["steps"]] for l in out]
    known = json.loads((folder / "rows.json").read_text())["graded"]
    last = lambda blocks: [b[-1] for b in blocks]
    mean = lambda i, k: round(sum(g.summary(b[i])[k] for b in frozen) / len(frozen), 4)
    result = {"revised minus frozen": proof.contrast(last(known["revised"]), last(frozen), proof.EXISTS),
              "frozen minus fixed": proof.contrast(last(frozen), last(known["fixed"]), proof.EXISTS),
              "frozen curve": [[mean(i, k) for k in ("stopped", "false")] for i in range(cfg["batches"])]}
    (folder / "after.json").write_text(json.dumps(result, indent=1))
    (folder / "after_rows.json").write_text(json.dumps(frozen))
    print(json.dumps(result, indent=1))
