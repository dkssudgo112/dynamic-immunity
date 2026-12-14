"""Operator-only calibration, independent replay, approval and withdrawal of site web models."""
from __future__ import annotations

import json
import math
from pathlib import Path
import secrets

from .. import memory
from ..events import http_event
from ..innate import web_profile as web
from ..innate.web_profile import require
from . import discovery, web_research

MODELS = Path(web.__file__).with_name("web_models.json")
MAX_ROWS = 100_000
MAX_LINE = 128 * 1024
ACTIVE = "web_profile_active"
PENDING = "web_profile_pending"


def templates():
    data = json.loads(MODELS.read_bytes())
    require(data["version"] == web.VERSION)
    for row in (data["context"], data["patterns"]):
        require(row["origin"] == web_research.identifier(row["program"]))
    item = data["patterns"]
    require(memory.fingerprint([web.VERSION, item["program"], item["fragments"]]) == item["digest"])
    return data


def baseline():
    return memory.fingerprint([discovery.baseline("web"), templates()])


def _records(path, salt, *, labeled=False):
    """Never import a caller's precomputed feature, prior decision or score."""
    last = -1
    with Path(path).open("rb") as f:
        for index in range(MAX_ROWS + 1):
            line = f.readline(MAX_LINE + 1)
            if not line:
                return
            require(index < MAX_ROWS and len(line) <= MAX_LINE)
            raw = json.loads(line)
            require(type(raw) is dict and set(raw) <= {"method", "target", "body", "content_type",
                                                      "timestamp", "client", "positive"})
            require(all(isinstance(v, str) for k, v in raw.items() if k not in ("timestamp", "positive")))
            require(isinstance(raw.get("method"), str) and 1 <= len(raw["method"]) <= 32
                    and raw["method"].isalpha() and raw["method"].isascii() and raw.get("target", "").startswith("/"))
            require(("timestamp" in raw) == ("client" in raw))
            stamp = raw.get("timestamp", 0)
            require(type(stamp) in (int, float) and 0 <= stamp < 10**12 and math.isfinite(stamp) and last <= stamp)
            last = stamp
            if "client" in raw:
                require(1 <= len(raw["client"]) <= 128)
            label = raw.get("positive", False)
            require(type(label) is bool and (("positive" in raw) if labeled else not label))
            event = http_event(raw["method"], raw["target"], {"content-type": raw.get("content_type", "")},
                               raw.get("body", ""), "192.0.2.1", dry_run=True, ts=1700000000.0)
            view = event.view
            require(not view.get("unreadable"))
            key = memory.fingerprint([view[k] for k in ("method", "target", "body", "args")])
            client = web.digest(salt, raw["client"]) if "client" in raw else None
            yield web.sample(view, salt), client, stamp, event, label, key


def build(engine, kind, train, calibrate, salt, source=None):
    require(kind in ("contract", "context", "patterns"))
    model = {"kind": kind, "version": web.VERSION, "salt": salt.hex()}
    seen = set()
    if kind == "patterns":
        require(not train and not calibrate and not source)
        item = templates()["patterns"]
        model.update(program=item["program"], fragments=item["fragments"])
        return model, seen, {}
    require(train and calibrate)
    rows = []
    for row, _, _, _, _, ref in _records(train, salt):
        seen.add(ref)
        rows.append(row)
    require(len(rows) >= 1024 and len(seen) >= 20)
    total = len(rows)
    if kind == "context":
        item = templates()["context"]
        if source:
            state = web_research.report(engine, source[0])
            data = state["data"]
            require(state["phase"] == "assessed" and data["card"]["baseline"] == discovery.baseline("web"))
            require("supported" in data["findings"].get(source[1], {}).values())
            item = next(b["drafts"][source[1]] for b in data["rounds"] if source[1] in b["drafts"])
        program = web.Program(item["program"])
        profile = web.fit(program, rows)
        model.update(program=item["program"], profile=profile, threshold=1)
        history = web.History(program.window)
        timed = False
    else:
        require(not source)
    size = 0
    fresh = set()
    for row, client, now, event, _, ref in _records(calibrate, salt):
        size += 1
        if ref not in seen:
            fresh.add(ref)
        if kind == "contract":
            rows.append(row)
        else:
            metrics, shape = web.measure(program, profile, row)
            if size == 1:
                model["use_history"] = bool(client and program.timed)
            require(model["use_history"] == bool(client and program.timed))
            if client and program.timed:
                history.augment(metrics, client, row[0], shape, now)
                timed |= metrics["recent"] > 0
            if engine.evaluate(event).action not in ("deny", "decoy"):
                model["threshold"] = max(model["threshold"], web.risk(program, metrics)+1)
    require(size >= 256 and len(fresh) >= 20)
    if kind == "contract":
        model["schemas"] = web.schema_catalog(rows)
        require(model["schemas"])
    else:
        require(not model["use_history"] or timed)
    return model, seen | fresh, {"training": total, "calibration": size}


def eligible(evidence):
    return (evidence["clean_distinct"] >= 1000 and evidence["additional_clean"] == 0
            and evidence["additional_distinct"] >= 3)


def prepare(engine, kind, validate, train=None, calibrate=None, source=None):
    require(not engine.store.get(ACTIVE))
    stamp = baseline()
    model, seen, stats = build(engine, kind, train, calibrate, secrets.token_bytes(32), source)
    runtime = web.Runtime(model)
    stats.update(clean=0, positive=0, clean_distinct=0, additional_clean=0, additional=0,
                 additional_distinct=0, prior_clean=0, prior_positive=0)
    # Identical normalized inputs can carry conflicting labels. Neither label
    # earns independent credit. Every clean intervention still vetoes activation.
    labels, ambiguous = {}, set()
    clean, gains = set(), set()
    last = {}
    timed = False
    for row, client, now, event, pos, ref in _records(validate, runtime.salt, labeled=True):
        if kind == "context" and runtime.program.timed:
            require(runtime.use_history == bool(client))
            if client:
                timed |= 0 < now - last.get(client, now) <= runtime.program.window
                last[client] = now
        if labels.setdefault(ref, pos) != pos:
            ambiguous.add(ref)
        hit = runtime.evaluate(row, client, now)
        prior = engine.evaluate(event)
        require(not prior.shed)
        stats["positive" if pos else "clean"] += 1
        if prior.action in ("deny", "decoy"):
            stats["prior_positive" if pos else "prior_clean"] += 1
        else:
            if not pos and ref not in seen:
                clean.add(ref)
            if hit:
                stats["additional" if pos else "additional_clean"] += 1
                if pos and ref not in seen:
                    gains.add(ref)
    stats.update(clean_distinct=len(clean-ambiguous), additional_distinct=len(gains-ambiguous),
                 conflicting=len(ambiguous))
    require(stats["clean"] > 0 and (not model.get("use_history") or timed))
    record = {"model": model, "baseline": stamp, "evidence": stats}
    require(len(json.dumps(record)) <= 16_000_000)
    digest = memory.fingerprint(record)
    ok = eligible(stats)
    with engine.store.atomic():
        require(not engine.store.get(ACTIVE))
        engine.store.put(PENDING, {"proof": digest, "record": record} if ok else None)
        memory.record(engine, "signal", digest, "verified" if ok else "refuted", model=kind, **stats)
    return {"kind": kind, "evidence": stats, "proof": digest if ok else None, "active": False}


def verify(item):
    record = item["record"]
    require(item["proof"] == memory.fingerprint(record) and eligible(record["evidence"]))
    require(record["baseline"] == baseline())
    return web.Runtime(record["model"])


def installed(engine):
    try:
        item = engine.store.get(ACTIVE)
        if item and web.RULE_ID not in engine.config.get("disabled_rules", []):
            return verify(item)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError, AttributeError):
        pass
    return None


def change(engine, proof, *, withdraw=False):
    with engine.store.atomic():
        source = ACTIVE if withdraw else PENDING
        item = engine.store.get(source)
        require(item and item["proof"] == proof)
        if not withdraw:
            require(not engine.store.get(ACTIVE) and web.RULE_ID not in engine.config.get("disabled_rules", []))
            verify(item)
            engine.store.put(ACTIVE, item)
        engine.store.put(source, None)
        engine.store.put("rules_version", engine.clock())
        memory.record(engine, "signal", proof, "withdrawn" if withdraw else "approved", surface="web")
    engine.bump_rules()
    return status(engine)


def status(engine):
    out = {"loaded": bool(installed(engine)), "mode": engine.config["mode"]}
    for name in (ACTIVE, PENDING):
        item = engine.store.get(name)
        if item:
            record = item["record"]
            model = record["model"]
            out["approved" if name == ACTIVE else "pending"] = {
                "proof": item["proof"], "kind": model["kind"], "program": model.get("program"),
                "use_history": model.get("use_history", False),
                "threshold": model.get("threshold"), "schema_count": len(model.get("schemas", [])),
                "evidence": record["evidence"]}
    return out
