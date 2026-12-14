"""Bounded, local memory consolidation for the background research worker.

Inputs are observations, never instructions. A lesson can request an extra
test or nominate one research candidate. It cannot supply a live rule, modify
a safety check, release an update, or initiate a model call.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import date, timedelta
from itertools import islice

from . import memory

VERSION = 1
KEY = "dreaming_snapshot"
DAY = 86400
WINDOW = 28                 # completed UTC days
FRESH = 7                   # maximum age of corroboration
PAGE = 128                  # per source per day, oldest days cannot starve recent ones
MONTHS = 60
LIBRARY_DAYS = 730
MAX_METHODS = 16
MONTHLY = "dreaming_months_v1"
TOPICS = ("precision", "coverage", "transfer", "collection", "recovery")
RESEARCH = TOPICS[:3]
SOURCES = ("sensor", "feed", "drill", "arena", "experiment", "research", "rule", "hypothesis")
OUTCOMES = {"normal": "precision", "false_positive": "precision", "restricted": "coverage",
            "update": "recovery", "recovery": "recovery"}
# Only local enums enter the hypotheses. Human-readable descriptions are fixed
# by the implementation, never assembled from advisory or incident text.
TASKS = {"precision": "retest_normal_workflows", "coverage": "retest_missed_cases",
         "transfer": "test_generalization", "collection": "review_source_continuity",
         "recovery": "review_recovery_evidence"}


def enabled(engine) -> bool:
    settings = engine.config.get("dreaming", {})
    return (isinstance(settings, dict) and settings.get("enabled", True) is True
            and engine.config.get("learning", {}).get("enabled", True) is True)


def _integer(value):
    return type(value) is int and 0 <= value <= 10**9


def _evidence(kind, row, data):
    """Project one record onto a fixed topic, independent channel, problem flag and dedupe key."""
    result, key = row["result"], row["subject"]
    if kind in ("operator", "runtime"):
        if key in OUTCOMES and result in ("failed", "ok"):
            return OUTCOMES[key], kind, result == "failed", row["ref"]
    elif kind == "sensor" and result in ("unavailable", "rotated", "historical", "ok"):
        return "collection", "sensor", result != "ok", None
    elif kind == "feed" and result in ("partial", "ok"):
        return "collection", "feed", result == "partial", None
    elif kind == "rule" and result in ("rejected", "active"):
        return "precision", "rule", result == "rejected", key
    elif kind == "drill" and result in ("gaps", "ok") and _integer(data.get("samples")) and data["samples"]:
        return "coverage", "drill", result == "gaps", None
    elif kind == "arena" and result in ("gaps", "ok") and _integer(data.get("seed")):
        return "coverage", "arena", result == "gaps", str(data["seed"])
    elif kind == "experiment" and result in ("failed_holdout", "ambiguous", "observing"):
        return "transfer", "experiment", result != "observing", data.get("dataset")
    elif kind == "hypothesis":
        # Same evidence channel as the original contest. Count fresh panels only,
        # never registration, gaps, sticky verdicts or multiple votes for the same panel.
        if (data.get("measured") is True and _integer(data.get("day")) and data["day"] > 0
                and type(data.get("passed")) is bool and isinstance(data.get("panel"), str)
                and re.fullmatch("[a-f0-9]{64}", data["panel"])):
            return "transfer", "learner", not data["passed"], data["panel"]
    elif kind == "research":
        if key == "search":
            scores = data.get("scores")
            if isinstance(scores, dict) and all(_integer(scores.get(k)) for k in ("positive", "finalist")):
                if 0 < scores["positive"] and scores["finalist"] <= scores["positive"]:
                    return "coverage", "classroom", scores["finalist"] < scores["positive"], data.get("audit")
        elif result in ("failed_audit", "regression", "valid"):
            return "transfer", "learner", result != "valid", data.get("audit_panel")
    return None


def _read(store, kind, start):
    # High-volume sources need only the presence of each outcome. Index
    # lookups keep a burst of successful events from hiding a failure.
    if kind in ("operator", "runtime"):
        rows = []
        for name in OUTCOMES:
            for verdict in ("failed", "ok"):
                rows.extend(store._all(
                    "SELECT identity AS ref,kind AS subject,verdict AS result,'{}' AS metrics FROM defense_outcomes "
                    "WHERE source=? AND kind=? AND verdict=? AND ts>=? AND ts<? LIMIT 1",
                    (kind, name, verdict, start, start + DAY)))
        return rows
    if kind in ("sensor", "feed"):
        states = ("unavailable", "rotated", "historical", "ok") if kind == "sensor" else ("partial", "ok")
        rows = []
        for state in states:
            rows.extend(store._all(
                "SELECT '' AS subject,result,'{}' AS metrics FROM memory_journal "
                "WHERE kind=? AND result=? AND ts>=? AND ts<? LIMIT 1", (kind, state, start, start + DAY)))
        return rows
    # Do not load arbitrary payloads, even if a local source has become malformed.
    return store._all(
        "SELECT seq AS ref,substr(subject,1,80) AS subject,substr(result,1,40) AS result,"
        "CASE WHEN length(metrics)<=16384 THEN metrics END AS metrics FROM memory_journal "
        "WHERE kind=? AND ts>=? AND ts<? ORDER BY ts DESC,seq DESC LIMIT ?",
        (kind, start, start + DAY, PAGE + 1))


def light(store, day):
    """Rehydrate a bounded window. At most one vote per channel per UTC day.

    Rereading the authoritative rows makes backfilled labels visible and
    expires deleted evidence without a second unbounded store of raw data.
    """
    from .immune import frontier
    votes = {topic: defaultdict(dict) for topic in TOPICS}
    components, promoted = defaultdict(set), {}
    counts, incomplete, seen = Counter(), Counter(), set()
    for date in range(day - 1, max(-1, day - WINDOW - 1), -1):
        for kind in (*SOURCES, "operator", "runtime"):
            rows = _read(store, kind, date * DAY)
            if len(rows) > PAGE:
                incomplete[kind] += 1
                # A truncated day cannot supply positive or negative evidence.
                continue
            counts[kind] += len(rows)
            for row in rows:
                try:
                    data = json.loads(row["metrics"])
                    if not isinstance(data, dict):
                        raise ValueError
                except (TypeError, ValueError, RecursionError):
                    incomplete[kind] += 1
                    continue
                signal = _evidence(kind, row, data)
                if signal is None:
                    continue
                topic, channel, problem, identity = signal
                if identity is not None:
                    if not isinstance(identity, str) or not 0 < len(identity) <= 80:
                        continue
                    distinct = (channel, identity)
                    if distinct in seen:
                        continue
                    seen.add(distinct)
                elif channel in ("experiment", "learner", "classroom"):
                    continue
                current = votes[topic][date]
                current[channel] = current.get(channel, False) or problem
                if channel == "classroom":
                    assessment = data.get("methods")
                    if isinstance(assessment, dict) and assessment.get("result") == "promoted":
                        name, previous = assessment.get("active"), assessment.get("previous")
                        audit = assessment.get("audit")
                        if (isinstance(name, str) and name != "off" and name in frontier.PROGRAMS
                                and isinstance(previous, str) and previous in frontier.PROGRAMS
                                and name == assessment.get("candidate") and isinstance(audit, str)
                                and re.fullmatch("[a-f0-9]{64}", audit)
                                and all(_integer(assessment.get(k)) for k in ("harm", "errors", "before", "after"))
                                and not assessment["harm"] and not assessment["errors"]
                                and assessment["after"] > assessment["before"]):
                            promoted.setdefault(name, (date, previous, audit))
                if channel == "classroom" and isinstance(data.get("probes"), list):
                    for probe in data["probes"][:3]:
                        if not isinstance(probe, dict):
                            continue
                        name = probe.get("program")
                        if (isinstance(name, str) and name in frontier.PROGRAMS
                                and probe.get("preserved") is True and probe.get("qualified") is True
                                and _integer(probe.get("extra")) and probe["extra"]):
                            for component in name.split("+"):
                                components[component].add(date)
    return {"scanned": dict(counts), "incomplete": dict(incomplete)}, votes, components, promoted


def reflect(votes, day, suppressed):
    """Separate earlier support from a later, independent confirmation day."""
    themes = {}
    for topic, days in votes.items():
        if not days:
            continue
        positive = sorted(t for t, rows in days.items() if any(rows.values()))
        clean = sorted(set(days) - set(positive))
        if not positive:
            continue
        last = positive[-1]
        evidence = Counter(channel for t in positive for channel, problem in days[t].items() if problem)
        prior = {channel for t in positive[:-1] for channel, problem in days[t].items() if problem}
        def weight(t):
            return 4 if day - t <= 7 else 2 if day - t <= 14 else 1

        score = sum(map(weight, positive)) - sum(map(weight, clean))
        if topic in suppressed:
            reason = "suppressed"
        elif day - last > FRESH:
            reason = "stale"
        elif clean and clean[-1] > last:
            reason = "counterevidence"
        elif len(positive) < 3 or len(prior) < 2 or sum(n >= 2 for n in evidence.values()) < 2:
            reason = "insufficient_support"
        elif not any(days[last].get(channel) for channel in prior) or score < 6:
            reason = "unconfirmed"
        else:
            reason = "confirmed"
        operational = sorted({"operator", "runtime"} & evidence.keys())
        themes[topic] = {"task": TASKS[topic], "days": positive, "clean_days": clean,
                         "channels": dict(evidence), "operational_sources": operational,
                         "score": score, "reason": reason, "expires_at": (last + FRESH + 1) * DAY}
    return themes

def _library(engine, day, prior, promoted):
    """Only an independently published local method can earn a longer memory.

    The transfer panel depends on the source audit, not today's date. Repeating
    the sweep cannot sample a more favorable panel or extend its expiry.
    """
    from .immune import methods
    blocked = engine.store.get("method_revoked", [])
    kept = {name: row for name, row in prior.get("library", {}).items()
            if row["expires_at"] > day * DAY and row["version"] == methods.VERSION
            and methods._eligible(name, blocked)}
    checked = {audit: stamp for audit, stamp in prior.get("checked", {}).items() if day - stamp <= WINDOW}
    pending = ((k, v) for k, v in promoted.items() if v[2] not in checked)
    for name, (stamp, previous, audit) in islice(pending, 2):
        checked[audit] = stamp
        if not methods._eligible(name, blocked) or not methods._eligible(previous, blocked):
            continue
        panel = methods._deck("memory-transfer", audit, "balanced")
        before = methods.evaluate(previous, panel)
        after = methods.evaluate(name, panel)
        if (methods._safe(before, panel, previous) and methods._safe(after, panel, name)
                and before["hits"] < after["hits"]):
            kept[name] = {"day": stamp, "version": methods.VERSION, "previous": previous, "audit": audit,
                          "panel": memory.fingerprint(after["keys"]), "gain": len(after["hits"] - before["hits"]),
                          "expires_at": (stamp + LIBRARY_DAYS) * DAY}
    ordered = sorted(kept, key=lambda k: (-kept[k]["day"], -kept[k]["gain"], k))
    return {k: kept[k] for k in ordered[:MAX_METHODS]}, checked


def _challenge(engine, day, components, topic, library):
    """Recombine past useful components, then challenge at most two in isolation."""
    from .immune import frontier, methods
    blocked = engine.store.get("method_revoked", [])
    active = methods.published(engine.store.get("evolution", {}).get("methods", {}), blocked)

    def supported(pool):
        return sorted((name for name in pool if len(components.get(name, ())) >= 2),
                      key=lambda name: (-len(components[name]), name))

    pairs, covers = supported(frontier.PAIRS), supported(frontier.COVERS)
    choices = [pair + "+" + cover for pair in pairs for cover in covers]
    choices = [name for name in choices if name != active and methods._eligible(name, blocked)]
    recall = [name for name in library if name != active]
    if recall:
        # At least one slot for a verified older method. Rotate when there
        # are several so a single recent candidate cannot monopolize review.
        choices.insert(0, recall[day % len(recall)])
        choices = list(dict.fromkeys(choices))
    if not choices:
        return {}
    panel = methods._deck("memory-validation", day, "precision" if topic == "precision" else "coverage")
    baseline = methods.evaluate(active, panel)
    if not methods._safe(baseline, panel, active):
        return {}
    result = {"baseline": active, "panel": memory.fingerprint(baseline["keys"]),
              "before": len(baseline["hits"]), "trials": []}
    best = len(baseline["hits"])
    for name in choices[:2]:
        score = methods.evaluate(name, panel)
        safe = methods._safe(score, panel, name) and baseline["hits"] <= score["hits"]
        result["trials"].append({"program": name, "hits": len(score["hits"]), "preserved": safe,
                                 "source": "library" if name in library else "combination"})
        if safe and len(score["hits"]) > best:
            result["candidate"] = name
            best = len(score["hits"])
    return result


def _snapshot(store):
    try:
        data = store.get(KEY, {})
    except (ValueError, RecursionError):
        return {}
    if (not isinstance(data, dict) or data.get("version") != VERSION
            or not _integer(data.get("day")) or not isinstance(data.get("deep"), dict)
            or data.get("digest") != memory.fingerprint({k: v for k, v in data.items() if k != "digest"})):
        return {}
    return data


def _suppressed(engine):
    entries = engine.config.get("dreaming", {}).get("suppress", [])
    if not isinstance(entries, list) or not all(name in TOPICS for name in entries):
        return set(TOPICS)
    return set(entries)


def active(engine, snapshot=None):
    """Only local, known topics survive read-time expiry and operator suppression."""
    if not enabled(engine):
        return []
    saved = _snapshot(engine.store) if snapshot is None else snapshot
    now = engine.clock()
    if not saved or now < saved["ts"] or not 0 <= now - saved["day"] * DAY < 2 * DAY:
        return []
    muted = _suppressed(engine)
    return [t for t in TOPICS if t not in muted and t in saved["deep"]
            and now < saved["deep"][t]["expires_at"]]


def advice(engine):
    """Read only bounded fields. A stale worker, corrupted snapshot or veto yields no recommendation."""
    if not enabled(engine):
        return {}
    from .immune import methods
    state = _snapshot(engine.store)
    topics = active(engine, state)
    topic = state.get("focus")
    if topic not in topics or topic not in RESEARCH:
        return {}
    hint = {"topic": topic, "day": state["day"]}
    trial = state.get("challenge", {})
    candidate = trial.get("candidate")
    blocked = engine.store.get("method_revoked", [])
    search = engine.store.get("evolution", {})
    if (candidate and search.get("nomination_day") != state["day"] and methods._eligible(candidate, blocked)
            and trial["baseline"] == methods.published(search.get("methods", {}), blocked)):
        hint.update(candidate=candidate, baseline=trial["baseline"])
    return hint


def health(engine):
    saved = _snapshot(engine.store)
    status = "disabled" if not enabled(engine) else "waiting"
    age = int(engine.clock() // DAY) - saved["day"] if saved else None
    if saved and enabled(engine):
        status = ("stale" if not 0 <= age < 2 or engine.clock() < saved["ts"] else
                  "partial" if saved["light"]["incomplete"] else "current")
    return {"status": status, "last_run": saved.get("ts"), "age_days": age, "active": active(engine, saved)}


def report(engine, topic=None):
    saved = _snapshot(engine.store)
    result = {"health": health(engine), "advice": advice(engine), "snapshot": saved}
    if topic and saved:
        result["snapshot"] = {k: saved[k] for k in ("day", "ts", "version")}
        result["snapshot"]["topic"] = topic
        result["snapshot"]["evidence"] = saved["rem"].get(topic)
        result["snapshot"]["lesson"] = saved["deep"].get(topic)
    return result


def _month(day):
    current = date(1970, 1, 1) + timedelta(days=day)
    return current.year * 12 + current.month - 1


def months(engine):
    """Read-only operational trends. These aggregate counters never inform selection."""
    now = _month(int(engine.clock() // DAY))
    return [row for row in engine.store.get(MONTHLY, []) if 0 <= now - row["number"] < MONTHS]


def _summarize(engine, snapshot):
    day = snapshot["day"]
    period = _month(day)
    rows = months(engine)
    if not rows or rows[-1]["number"] != period:
        rows.append({"number": period, "month": f"{period // 12:04}-{period % 12 + 1:02}",
                     "runs": 0, "partial": 0, "nominations": 0, "withdrawals": 0, "confirmed": {}})
    row = rows[-1]
    if row.get("last_day", -1) >= day:
        return
    row["last_day"] = day
    row["runs"] += 1
    row["partial"] += int(bool(snapshot["light"]["incomplete"]))
    row["nominations"] += int("candidate" in snapshot["challenge"])
    row["withdrawals"] += len(snapshot["withdrawn"])
    for topic in snapshot["deep"]:
        row["confirmed"][topic] = row["confirmed"].get(topic, 0) + 1
    engine.store.put(MONTHLY, rows[-MONTHS:])


def run(engine, *, preview=False):
    """Publish a single, verifiable receipt per UTC day, or leave the prior one intact."""
    if not enabled(engine):
        return {"skipped": "dreaming disabled"}
    store = engine.store
    now = engine.clock()
    day = int(now // DAY)
    revision = memory.source(store, "dream", "daily")
    prior = _snapshot(store)
    if not preview and (prior.get("day") == day or revision["cursor"].get("day") == day):
        return {"skipped": "already consolidated", "day": day}
    if prior and prior["ts"] > now:
        return {"skipped": "clock moved backwards", "day": day}
    counts, votes, components, promoted = light(store, day)
    themes = reflect(votes, day, _suppressed(engine))
    deep = {}
    for topic, facts in themes.items():
        if facts["reason"] != "confirmed":
            continue
        old = prior.get("deep", {}).get(topic, {})
        continuous = old.get("expires_at", 0) > now and prior.get("day", -2) >= day - 1
        deep[topic] = {"since_day": old["since_day"] if continuous else day,
                       "expires_at": facts["expires_at"], "task": facts["task"],
                       "scope": "research" if topic in RESEARCH else "review"}
    # Precision has priority. Continuity and recovery are review-only and
    # cannot steer the model or select an operation.
    focus = next((t for t in RESEARCH if t in deep), None)
    library, checked = _library(engine, day, prior, promoted)
    challenge = _challenge(engine, day, components, focus, library) if focus else {}
    snapshot = {"version": VERSION, "ts": now, "day": day, "light": counts, "rem": themes,
                "library": library, "checked": checked,
                "deep": deep, "focus": focus, "challenge": challenge,
                "withdrawn": sorted(set(prior.get("deep", {})) - set(deep))}
    snapshot["digest"] = memory.fingerprint(snapshot)
    if preview:
        return snapshot
    status = "partial" if counts["incomplete"] else "ok"
    with store.atomic():
        if not memory.advance(engine, "dream", "daily", revision, status,
                              {"version": VERSION, "day": day, "snapshot": snapshot["digest"]},
                              complete=status == "ok"):
            return {"skipped": "another worker published first", "day": day}
        store.put(KEY, snapshot)
        _summarize(engine, snapshot)
        memory.record(engine, "dream", "daily", status, **snapshot)
    return snapshot
