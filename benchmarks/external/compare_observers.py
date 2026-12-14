"""Freeze on GUIDE development alerts and measure prior, same-cut and chosen operating points."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from guide import ANCHORS, HASH, database, require
from observations import PANELS, load
from triage import records, scores

from dynamic_immunity import memory
from dynamic_immunity.control.long_cases import Triage
from dynamic_immunity.immune import observer_model as m

HERE = Path(__file__).resolve().parents[1] / "results"
OUT = HERE / "observations"


def previous(root):
    db = database(root)
    model = Triage()
    for keys, y, _ in records(db, "Train", "org%5 IN (1,2,3)"):
        model.learn(keys, y)
    columns = []
    for name in ANCHORS:
        mode = db.execute(
            f"SELECT {name} FROM evidence_Train WHERE org%5!=0 GROUP BY 1 ORDER BY count(*) DESC LIMIT 1"
        ).fetchone()[0]
        columns.append(f"list(DISTINCT {name} ORDER BY {name}) FILTER({name}!={int(mode)}) AS {name}")
    data = {}
    for part in ("test", "new"):
        if part == "new":
            # Session-local shadow. The previous test table remains unchanged.
            db.execute(f"""CREATE TEMP TABLE alerts_Test AS
                SELECT org,alert,min(t) t,min(inc) inc,min(detector) detector,min(cat) cat,
                       min(verdict) verdict,{",".join(columns)}
                FROM evidence_Test WHERE {PANELS[part][1]} GROUP BY org,alert
                HAVING count(DISTINCT inc)=1 AND count(DISTINCT verdict)=1 AND count(DISTINCT detector)=1
                      AND count(DISTINCT t)=1 AND count(DISTINCT cat)=1""")
        data[part] = [
            (scores(model, keys)["history"], y, first, keys[2] not in model.cells)
            for keys, y, first in records(db, "Test", "true")
        ]
    db.close()
    return data


def candidates(root, cache=False):
    proposals = json.loads((OUT / "proposals.json").read_bytes())
    options = [{"name": "priors", "code": m.ZERO}, *proposals]
    if not cache:
        from observer_fit import train

        fit = list(load(root, "fit"))
    for proposal in options:
        name = proposal["name"]
        if cache:
            record = json.loads((root / (name + ".model")).read_bytes())
            require(record["model"]["code"] == proposal["code"])
        else:
            print("fit", name, flush=True)
            model = m.fit(fit, proposal["code"], trainer=train)
            pairs = list(m.classify(load(root, "dev"), model))
            cut = m.choose_cut(pairs)
            record = {"model": model, "dev": m.panels(pairs, cut), "cut": cut}
        yield name, record


def freeze(root, cache=False):
    options = dict(candidates(root, cache))
    best = max(list(options)[1:], key=lambda k: m.rank(options[k]["dev"]))
    result = {
        "source": HASH,
        "selected": best,
        "proposals": memory.fingerprint(json.loads((OUT / "proposals.json").read_bytes())),
        "selection": {
            k: {
                "cut": v["cut"],
                "panels": v["dev"],
                "score": round(m.rank(v["dev"]), 7),
                "model": memory.fingerprint(v["model"]),
            }
            for k, v in options.items()
        },
    }
    return result, options


def evaluate(root, stamp, models):
    older = json.loads((HERE / "reasoning/triage.json").read_bytes())
    prior = previous(root)
    prior_cut = older["threshold_per_10000"]["history"]
    record = {"frozen": memory.fingerprint(stamp), "results": {}}
    for panel in ("test", "new"):
        reference = prior[panel]
        rows = list(load(root, panel))
        chosen = models[stamp["selected"]]
        measures = list(m.classify(rows, chosen["model"]))
        require(len(measures) == len(reference) and all(a[1:] == b[1:] for a, b in zip(reference, measures)))
        baseline = models["priors"]
        no_context = list(m.classify(rows, baseline["model"]))
        stats = {
            "alerts": len(rows),
            "orgs": len({r[0] for r in rows}),
            "old": m.panels(reference, prior_cut),
            "priors": m.panels(no_context, baseline["cut"]),
            "chosen": m.panels(measures, chosen["cut"]),
            "same_threshold": m.panels(measures, prior_cut),
            "paired": m.gate(reference, measures, prior_cut, chosen["cut"]),
        }
        if panel == "test":
            for name, key in (("all", "all"), ("first", "first_per_incident"), ("unseen", "unseen_detector")):
                r = stats["old"][name]
                require(all(r[k] == v for k, v in older["panels"][key]["history"].items()))
                require(r["auc"] == older["auc"][key]["history"])
        record["results"][panel] = stats
        print(panel, stats["paired"], flush=True)
    return record


if __name__ == "__main__":
    path = Path(sys.argv[1])
    baseline, options = freeze(path)
    require(baseline == json.loads((OUT / "selection.json").read_bytes()))
    require(evaluate(path, baseline, options) == json.loads((OUT / "report.json").read_bytes()))
    from observer_followup import run

    require(run(path, options[baseline["selected"]]) == json.loads((OUT / "followup.json").read_bytes()))
    print("Observation study reproduced.")
