"""Additional within-organization comparison, after the cross-organization experiment failed."""
from __future__ import annotations

from collections import defaultdict
from itertools import groupby
from pathlib import Path
import argparse

from dynamic_immunity.control.long_cases import Triage
from guide import database
from observations import source, stream
from prospective import alerts, digest, eligible, epoch, guide_fit, load, read_guide, require, save, winner
from prospective_audit import changes, paired_interval

ORGS = "org%10 IN (1,2,6,7)"
CUTOFF = epoch("2024-06-08")
START = epoch("2024-06-12")
END = epoch("2024-06-18")


def histories(cursor):
    """Count one unambiguous prior verdict per incident at each level, never one per evidence row."""
    tables = {}
    for org, items in groupby(cursor, key=lambda row: row[0]):
        votes = defaultdict(dict)
        for _, stamp, _, signal, cat, incident, verdict, *_ in items:
            if stamp >= CUTOFF:
                continue
            for key in Triage.keys(cat, signal):
                y = int(verdict == "TruePositive")
                prior = votes[key].setdefault(incident, y)
                if prior != y:
                    votes[key][incident] = None
        model = Triage()
        for key, labels in votes.items():
            for y in labels.values():
                if y is not None:
                    model.learn([key], y)
        tables[org] = model
    return tables


def panel(root):
    from observations import batches
    db = database(root / "data")
    try:
        tables = histories(batches(source(db, "Train", ORGS)))
        # Do not let a delayed copy of a training alert or incident enter the later panel.
        where = (f"{ORGS} AND (org,inc) NOT IN (SELECT org,inc FROM evidence_Train WHERE t < {CUTOFF}) "
                 f"AND (org,alert) NOT IN (SELECT org,alert FROM evidence_Train WHERE t < {CUTOFF})")
        target = stream(source(db, "Test", where), timestamped=True)
        rows = [(ts, row) for ts, *row in target if START <= ts < END]
        require(rows)
    finally:
        db.close()
    return tables, rows


def local_review(table, category, signal, score, cut):
    """Preserve the global decision at zero support. Use a local estimate only with direct support."""
    rate, n = table.rate(Triage.keys(category, signal))
    if n < 12:
        return score, False, False
    # Local score is on the historical triage scale. No score is an enforcement decision.
    # Keep the base score as 12 pseudo-observations after centering it at its chosen threshold.
    normalized = (score * (10000-cut)) / max(1, score * (10000-cut) + (10000-score) * cut)
    combined = (rate * n + 12 * normalized) / (n + 12)
    value = cut + round((combined - .5) * 2 * (10000 - cut if combined >= .5 else cut))
    return value, True, n >= 100 and rate >= .99


def audit(root):
    base = load(Path(__file__).parents[1] / "results/prospective/guide-frozen.json")
    fit, cal = [read_guide(root, s)[0] for s in ("fit", "cal")]
    selected = {"raw", "previous", winner(base)["name"]}
    models = {}
    for trial in eligible(base):
        if trial["name"] in selected:
            model, cut, _ = guide_fit(fit, cal, trial["code"])
            require(digest(model) == trial["fit"] and cut == trial["cut"])
            models[trial["name"]] = model, cut
    tables, stamped = panel(root)
    rows = [row for _, row in stamped]
    scores = {}
    default = Triage()
    for name, (model, cut) in models.items():
        raw = list(alerts.classify(rows, model))
        before, after, preserved, pairs = [], [], [], []
        supported = 0
        for (org, cat, signal, y, *_), (p, label, first, novel) in zip(rows, raw, strict=True):
            require(y == label)
            value, known, additional = local_review(tables.get(org, default), cat, signal, p, cut)
            supported += known
            before.append((p >= cut, y))
            after.append((value >= cut, y))
            preserved.append((p >= cut or additional, y))
            pairs.append((value, y, first, novel))
        scores[name] = {"prior": alerts.panels(raw, cut), "local": alerts.panels(pairs, cut),
                        "paired": changes(before, after), "conservative": changes(before, preserved),
                        "balanced_delta_interval": paired_interval(rows, before, after)}
    return {"study": digest(base), "panel": digest(stamped), "alerts": len(rows), "supported": supported,
            "organizations": len({r[0] for r in rows}), "scores": scores}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("report", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    result = audit(args.root)
    if args.verify:
        require(load(args.report) == result)
    else:
        save(args.report, result)
    print(digest(result))
