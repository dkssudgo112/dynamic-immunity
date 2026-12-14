"""Exploratory follow-up. Use one fixed equal-weight score and the earlier history threshold."""

from __future__ import annotations

import json

from compare_observers import HERE, previous
from guide import ANCHORS, database, require
from observations import load, source, stream
from triage import records, scores

from dynamic_immunity.control.long_cases import Triage
from dynamic_immunity.immune import observer_model as m

# New alert IDs within organizations that contributed to development, never to fit.
# Exclude every ID present in the official training archive.
WHERE = """org%10=9 AND org IN (SELECT org FROM evidence_Train)
           AND (org,alert) NOT IN (SELECT (org,alert) FROM evidence_Train)"""


def followup(root):
    db = database(root)
    rows = list(stream(source(db, "Test", WHERE)))
    model = Triage()
    for keys, y, _ in records(db, "Train", "org%5 IN (1,2,3)"):
        model.learn(keys, y)
    cols = []
    for k in ANCHORS:
        value = db.execute(
            f"SELECT {k} FROM evidence_Train WHERE org%5!=0 GROUP BY 1 ORDER BY count(*) DESC LIMIT 1"
        ).fetchone()[0]
        cols.append(f"list(DISTINCT {k} ORDER BY {k}) FILTER({k}!={int(value)}) AS {k}")
    db.execute(f"""CREATE TEMP TABLE alerts_Test AS SELECT org,alert,min(t) t,min(inc) inc,min(detector) detector,
                min(cat) cat,min(verdict) verdict,{",".join(cols)}
                FROM evidence_Test WHERE {WHERE} GROUP BY org,alert
                HAVING count(DISTINCT inc)=1 AND count(DISTINCT verdict)=1 AND count(DISTINCT detector)=1
                AND count(DISTINCT t)=1 AND count(DISTINCT cat)=1""")
    old = [
        (scores(model, keys)["history"], y, first, keys[2] not in model.cells)
        for keys, y, first in records(db, "Test", "true")
    ]
    db.close()
    return rows, old


def compare(rows, old, chosen):
    new = list(m.classify(rows, chosen["model"]))
    require(len(new) == len(old) and all(a[1:] == b[1:] for a, b in zip(old, new)))
    cut = json.loads((HERE / "reasoning/triage.json").read_bytes())["threshold_per_10000"]["history"]
    blend = [(m.combine(a[0], b[0], preserve=False), *a[1:]) for a, b in zip(old, new)]
    # The review queue can add suggestions, but can never hide an alert from the incumbent.
    additive = [(m.combine(a[0], b[0], preserve=True), *a[1:]) for a, b in zip(old, new)]
    return {
        "alerts": len(rows),
        "orgs": len({r[0] for r in rows}),
        "cut": cut,
        "old": m.panels(old, cut),
        "mixed": m.panels(new, cut),
        "blend": m.panels(blend, cut),
        "paired": m.gate(old, blend, cut, cut),
        "additive": m.panels(additive, cut),
        "review_changes": m.gate(old, additive, cut, cut),
    }


def run(root, chosen):
    data = {"other_alerts": compare(*followup(root), chosen)}
    for name, old in previous(root).items():
        data[name] = compare(list(load(root, name)), old, chosen)
    return data
