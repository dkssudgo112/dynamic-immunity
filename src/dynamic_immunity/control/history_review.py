"""Compare review scores with earlier local judgements. This module has no decision or write path."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
import re

from .long_cases import DAY, Triage
from .observation import owner
from .model import require

LAG = 4 * DAY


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


def comparison(rows):
    """One first observation per principal, no historical backfill of missing decisions."""
    counts = Counter()
    reviewed, subjects = [], set()
    for row in rows:
        counts["captured"] += 1
        if row["label"] not in ("normal", "incident"):
            counts["unreviewed"] += 1
            continue
        if row["reviewed_at"] is None or row["reviewed_at"] < row["ts"]:
            counts["undated"] += 1
            continue
        if row["actor"] in subjects:
            counts["repeats"] += 1
            continue
        subjects.add(row["actor"])
        reviewed.append(row)

    history = sorted(reviewed, key=lambda row: row["reviewed_at"])
    index, table = 0, Triage()
    models = {}
    for row in reviewed:
        while index < len(history) and history[index]["reviewed_at"] <= row["ts"] - LAG:
            past = history[index]
            fact = past["fact"]
            table.learn(Triage.keys(fact.partition(".")[0], fact), past["label"] == "incident")
            index += 1
        if not row["decision"]:
            counts["no_prediction"] += 1
            continue
        try:
            decision = json.loads(row["decision"])
            key, value, cut = (decision[k] for k in ("model", "score", "cut"))
            require(isinstance(key, str) and re.fullmatch("[a-f0-9]{64}", key))
            require(type(cut) is int and 0 < cut <= 10000 and type(value) is int and 0 <= value <= 10000)
            require(decision["review"] is (value >= cut))
        except (KeyError, TypeError, ValueError, RecursionError):
            counts["unusable_prediction"] += 1
            continue
        fact = row["fact"]
        corrected, supported, _ = local_review(table, fact.partition(".")[0], fact, value, cut)
        old, new, positive = value >= cut, corrected >= cut, row["label"] == "incident"
        record = models.setdefault(key, {"total": Counter(), "daily_utc": {}})
        day = datetime.fromtimestamp(row["ts"], timezone.utc).date().isoformat()
        for tally in (record["total"], record["daily_utc"].setdefault(day, Counter())):
            tally.update(compared=1, supported=int(supported), incidents=int(positive), normal=int(not positive),
                         prior_hits=int(old and positive), prior_false=int(old and not positive),
                         gained=int(not old and new and positive), lost=int(old and not new and positive),
                         restored=int(old and not new and not positive), new_false=int(not old and new and not positive))
        counts["compared"] += 1
    return {"mode": "offline_comparison", "lag_seconds": LAG, "coverage": dict(counts),
            "models": models, "status": "measured" if models else "insufficient_evidence"}


def report(store, now):
    tenant = owner(store)
    rows = store._all(
        "SELECT actor,ts,fact,label,reviewed_at,decision FROM sensor_cases WHERE tenant=? AND ts BETWEEN ? AND ? "
        "AND (reviewed_at IS NULL OR reviewed_at<=?) ORDER BY ts,id", (tenant, now - 90 * DAY, now, now)
    )
    return comparison(rows)
