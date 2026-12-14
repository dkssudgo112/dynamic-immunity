"""Operator-only calibration, independent replay, approval and withdrawal of site web models."""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import secrets

from .. import memory
from ..events import http_event
from ..innate import web_profile as web, web_transfer as transfer
from ..innate.web_profile import require
from . import discovery, web_research

MODELS = Path(web.__file__).with_name("web_models.json")
MAX_ROWS = 100_000
MAX_LINE = 128 * 1024
ACTIVE = "web_profile_active"
PENDING = "web_profile_pending"
PREVIOUS = "web_profile_previous"
ADAPTIVE = MODELS.with_name("transfer.json")
ADAPTIVE_KINDS = ("crossfit", "transfer", "history", "guarded", "extension")
KINDS = ("contract", "context", "patterns", *ADAPTIVE_KINDS)
# Reviewed scoring expression from the frozen multi-generation study. Only
# the formula is portable. The profile and threshold must be learned locally.
GUARDED = {
    "study": "68b62dfe5aa9079f7716ba1719b29189acb669a339f69749cb10275845943159",
    "extension": (
        "min(uncommon,32) * rarity // 40 + min(min(uncommon,1) * marks, 10) "
        "+ 2 * min(min(uncommon,1) * depth, 4) + 2 * min(min(uncommon,1) * imbalance, 4)"
    ),
    "margin_percent": 50,
}


def templates():
    data = json.loads(MODELS.read_bytes())
    require(data["version"] == web.VERSION)
    for row in (data["context"], data["patterns"]):
        require(row["origin"] == web_research.identifier(row["program"]))
    item = data["patterns"]
    require(memory.fingerprint([web.VERSION, item["program"], item["fragments"]]) == item["digest"])
    return data


def baseline(kind=None):
    parts = [discovery.baseline("web"), templates()]
    if kind in ADAPTIVE_KINDS:
        parts.extend([transfer.VERSION, json.loads(ADAPTIVE.read_bytes())])
    if kind == "guarded":
        parts.append(GUARDED)
    elif kind == "extension":
        parts.extend([kind, GUARDED])
    return memory.fingerprint(parts)


def _records(path, salt, *, labeled=False, digest=None, with_group=False):
    """Never import a caller's precomputed feature, prior decision or score."""
    last = -1
    with Path(path).open("rb") as f:
        for index in range(MAX_ROWS + 1):
            line = f.readline(MAX_LINE + 1)
            if not line:
                return
            require(index < MAX_ROWS and len(line) <= MAX_LINE)
            raw = json.loads(line)
            if digest is not None:
                digest.update(memory.fingerprint(raw).encode("ascii"))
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
            if with_group:
                triple = b"\0".join(raw.get(k, "").encode("utf-8") for k in ("method", "target", "body"))
                key = key, hashlib.sha256(triple).hexdigest()
            client = web.digest(salt, raw["client"]) if "client" in raw else None
            yield web.sample(view, salt), client, stamp, event, label, key


def guarded_cut(peaks):
    """A safety margin over the worst clean fold. Never infer clearance from this alone."""
    web.require(len(peaks) == 4 and all(type(p) is int and 0 <= p <= web.LIMIT for p in peaks))
    margin = 100 + GUARDED["margin_percent"]
    return min(web.LIMIT, (max(peaks) * margin + 99) // 100) + 1


def guarded_profile(spec, rows):
    """Preserve the control channel's sensitivity if the new score has a different scale."""
    control = web.Program(spec)
    extra = web.Program(dict(spec, score=GUARDED["extension"]))
    profile, peaks = transfer.cross_fit_scores((control, extra), rows)
    left, right = map(guarded_cut, peaks)
    # The same bounded integer instructions run on both Python and Rust.
    score = f"max(({spec['score']})//{left}, ({extra.spec['score']})//{right})"
    return web.Program(dict(spec, score=score)), profile, peaks


def extension_profile(spec, rows):
    """Calibrate just the authored term, keeping all built-in policy decisions."""
    program = web.Program(dict(spec, score=GUARDED["extension"]))
    profile, peaks = transfer.cross_fit(program, rows)
    return program, profile, peaks


def _adaptive(engine, kind, model, train, calibrate, salt):
    require(calibrate)
    prior = json.loads(ADAPTIVE.read_bytes())
    require(prior["version"] == transfer.VERSION and prior["origin"] == web_research.identifier(prior["cross_fit"]))
    seen = set()
    rows = []
    counts = {"training": 0, "calibration": 0}
    if kind in ("crossfit", "guarded", "extension"):
        require(train)
        for part, path in (("training", train), ("calibration", calibrate)):
            for row, _, _, _, _, (ref, group) in _records(path, salt, with_group=True):
                seen.add(ref)
                rows.append((group, row))
                counts[part] += 1
        require(counts["training"] >= 1024 and counts["calibration"] >= 256 and len(seen) >= 100)
        spec = prior["cross_fit"]
        if kind == "guarded":
            program, profile, peaks = guarded_profile(spec, rows)
            threshold = 1
        elif kind == "extension":
            program, profile, peaks = extension_profile(spec, rows)
            threshold = guarded_cut(peaks)
        else:
            program = web.Program(spec)
            profile, peaks = transfer.cross_fit(program, rows)
            threshold = max(peaks) + 1
        model.update(kind="context", program=program.spec, profile=profile, threshold=threshold,
                     use_history=False, variant=kind, fold_peaks=peaks)
        return model, seen, counts
    patterns = set(map(tuple, prior["patterns"]))
    if kind == "history":
        require(train)
        positives, controls = [], []
        for _, _, _, event, positive, ref in _records(train, salt, labeled=True):
            seen.add(ref)
            counts["training"] += 1
            if positive and engine.evaluate(event).action in ("deny", "decoy"):
                continue
            (positives if positive else controls).append((ref, transfer.fields(event.view)))
        require(counts["training"] >= 1024 and len(positives) >= 6)
    else:
        require(not train)
    clean = set()
    for _, _, _, event, _, ref in _records(calibrate, salt):
        clean.add(ref)
        counts["calibration"] += 1
        sample = transfer.fields(event.view)
        if kind == "history":
            controls.append((ref, sample))
        else:
            patterns.difference_update(transfer.pieces(sample))
    require(counts["calibration"] >= 256 and len(clean-seen) >= 20)
    if kind == "history":
        # Prefer the conservative cover. A tiny or repetitive history may
        # otherwise select only one shape and never provide a second signal.
        dictionary, selection = transfer.history(positives, controls)
        model["selection"] = selection
    else:
        dictionary = [row for row in prior["patterns"] if tuple(row) in patterns]
    transfer.validate(dictionary)
    model.update(kind="transfer", patterns=dictionary, variant=kind)
    return model, seen | clean, counts


def build(engine, kind, train, calibrate, salt, source=None):
    require(kind in KINDS)
    model = {"kind": kind, "version": web.VERSION, "salt": salt.hex()}
    if kind in ADAPTIVE_KINDS:
        require(not source)
        return _adaptive(engine, kind, model, train, calibrate, salt)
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


def _correct(engine, parent, path):
    """Derive a minimal monotone relaxation from operator-confirmed false positives."""
    runtime = web.Runtime(parent)
    model = dict(parent)
    digest = hashlib.sha256()
    seen, changed = set(), set()
    if runtime.kind == "patterns":
        fragments = {f: web.Motifs(parent["program"], [f]) for f in parent["fragments"]}
    for row, client, now, event, positive, ref in _records(path, runtime.salt, labeled=True, digest=digest):
        require(not positive and ref not in seen and len(seen) < 256)
        require(engine.evaluate(event).action not in ("deny", "decoy"))
        seen.add(ref)
        if runtime.kind == "context":
            # A timed context requires all preceding observations. Use full retraining there.
            require(not runtime.use_history)
            stats, _ = web.measure(runtime.program, runtime.profile, row)
            score = web.risk(runtime.program, stats)
            require(runtime.threshold <= score < web.LIMIT)
            model["threshold"] = max(model["threshold"], score + 1)
        else:
            require(runtime.evaluate(row, client, now, view=event.view))
            if runtime.kind == "contract":
                require(row[2] and any(s.startswith(row[0] + "/") for s in runtime.catalog))
                changed.add(row[0] + "/" + web._schema(row[2]))
            elif runtime.kind == "patterns":
                changed.update(f for f, detector in fragments.items() if detector.hit(row))
            else:
                changed.update(set(map(tuple, parent["patterns"])) & transfer.pieces(transfer.fields(event.view)))
    require(seen)
    if runtime.kind == "contract":
        require(len(changed) == 1)
        model["schemas"] = sorted(runtime.catalog | changed)
    elif runtime.kind == "patterns":
        model["fragments"] = [f for f in parent["fragments"] if f not in changed]
    elif runtime.kind == "transfer":
        model["patterns"] = [p for p in parent["patterns"] if tuple(p) not in changed]
    require(model != parent)
    updated = web.Runtime(model)
    verify_digest = hashlib.sha256()
    for row, client, now, event, _, _ in _records(path, runtime.salt, labeled=True, digest=verify_digest):
        require(not updated.evaluate(row, client, now, view=event.view))
    require(digest.digest() == verify_digest.digest())
    return model, seen, {"reviewed": len(seen), "review_digest": digest.hexdigest()}


def _comparison(engine, model, path, seen, incumbent=None, *, correction=False):
    """Paired replay. Each cohort starts with new, separate temporal buffers."""
    runtime = web.Runtime(model)
    old = web.Runtime(incumbent) if incumbent else None
    stats = dict(clean=0, positive=0, additional_clean=0, additional=0, prior_clean=0, prior_positive=0)
    labels, ambiguous = {}, set()
    clean, gains, restored = set(), set(), set()
    changes = dict(lost=0, gained=0, restored=0, prior_extra=0, prior_extra_clean=0)
    last = {}
    timed = False
    digest = hashlib.sha256()
    for row, client, now, event, pos, ref in _records(path, runtime.salt, labeled=True, digest=digest):
        if runtime.kind == "context" and runtime.program.timed:
            require(runtime.use_history == bool(client))
            if client:
                timed |= 0 < now-last.get(client, now) <= runtime.program.window
                last[client] = now
        if labels.setdefault(ref, pos) != pos:
            ambiguous.add(ref)
        hit = runtime.evaluate(row, client, now, view=event.view)
        if old:
            previous = old.evaluate(web.sample(event.view, old.salt), client, now, view=event.view)
        prior = engine.evaluate(event)
        require(not prior.shed)
        stats["positive" if pos else "clean"] += 1
        if prior.action in ("deny", "decoy"):
            stats["prior_positive" if pos else "prior_clean"] += 1
            continue
        if old:
            if previous:
                changes["prior_extra" if pos else "prior_extra_clean"] += 1
            if pos:
                changes["lost"] += int(previous and not hit)
                changes["gained"] += int(not previous and hit)
            else:
                changes["restored"] += int(previous and not hit)
                if correction and previous and not hit and ref not in seen:
                    restored.add(ref)
        if not pos and ref not in seen:
            clean.add(ref)
        if hit:
            stats["additional" if pos else "additional_clean"] += 1
            if pos and ref not in seen:
                gains.add(ref)
    stats.update(clean_distinct=len(clean-ambiguous), additional_distinct=len(gains-ambiguous),
                 conflicting=len(ambiguous))
    require(stats["clean"] > 0 and (not model.get("use_history") or timed))
    if correction:
        stats["restored_distinct"] = len(restored - ambiguous)
    return stats, changes, digest.hexdigest(), labels.keys()


def _lock(store):
    # Serialize approval/withdrawal across separate CLI processes before reading either pointer.
    store._run("UPDATE kv SET value=value WHERE key=?", (ACTIVE,))


def _candidate(engine, kind, validate, train, calibrate, source, current, regression):
    prior_model = current["record"]["model"] if current else None
    correction = kind == "correction"
    if correction:
        require(prior_model and train and not calibrate and not source)
        model, seen, sizes = _correct(engine, prior_model, train)
        reviewed = seen.copy()
    else:
        model, seen, sizes = build(engine, kind, train, calibrate, secrets.token_bytes(32), source)
    stamp = baseline(model.get("variant"))
    ledger, earlier = [], []
    if current:
        parent = current["record"]
        expected = parent.get("cohorts", [None])
        require(len(regression) == len(expected))
        for path, required in zip(regression, expected):
            check, diff, digest, examples = _comparison(engine, model, path, seen, prior_model)
            if correction:
                require(reviewed.isdisjoint(examples))
            if required is None:
                # The first release had counts but no file digest. Require the same
                # denominators and all original outcomes before anchoring its archive.
                evidence = parent["evidence"]
                require(
                    all(check[k] == evidence[k] for k in ("positive", "clean", "prior_clean", "prior_positive"))
                )
                require(
                    diff["prior_extra"] == evidence["additional"]
                    and diff["prior_extra_clean"] == evidence["additional_clean"]
                )
            else:
                require(digest == required)
            earlier.append(dict(digest=digest, clean_hits=check["additional_clean"], **diff))
            ledger.append(digest)
            seen.update(examples)
    stats, changes, digest, fresh = _comparison(engine, model, validate, seen, prior_model, correction=correction)
    if correction:
        require(reviewed.isdisjoint(fresh))
    stats.update(sizes)
    require(digest not in ledger)
    record = {"model": model, "baseline": stamp, "evidence": stats, "cohorts": [*ledger, digest]}
    if correction:
        record["correction"] = True
    if current:
        record.update(parent=current["proof"], regression=earlier, changes=changes)
    return record


def _qualifies(record):
    if not eligible(record["evidence"]):
        return False
    if record.get("correction"):
        evidence = record["evidence"]
        if not record.get("parent") or evidence["conflicting"] or evidence["restored_distinct"] < web.SUPPORT:
            return False
    if not record.get("parent"):
        return True
    changes = record["changes"]
    return (
        bool(record["regression"])
        and not any(r["lost"] or r["clean_hits"] for r in record["regression"])
        and not changes["lost"]
        and (changes["gained"] > 0 or changes["restored"] > 0)
    )


def prepare(engine, kind, validate, train=None, calibrate=None, source=None, *, regression=(), ticket=None):
    current = engine.store.get(ACTIVE)
    require(bool(current) == bool(regression))
    judge = engine
    if current:
        from ..engine import Engine
        verify(current)
        require(web.RULE_ID not in engine.config.get("disabled_rules", []))
        # A separate dry evaluator retains the installation's other rules. The
        # active model stays live throughout fitting and is evaluated explicitly.
        config = dict(engine.config, disabled_rules=[*engine.config.get("disabled_rules", []), web.RULE_ID])
        judge = Engine(engine.home, config=config, store=engine.store, clock=engine.clock)
    version = engine.store.get("rules_version", 0)
    record = _candidate(judge, kind, validate, train, calibrate, source, current, regression)
    record["rules_version"] = version
    require(len(json.dumps(record)) <= 16_000_000)
    digest = memory.fingerprint(record)
    ok = _qualifies(record)
    with engine.store.atomic():
        _lock(engine.store)
        require(engine.store.get(ACTIVE) == current and engine.store.get("rules_version", 0) == version)
        if ticket:
            from . import web_watch
            web_watch.commit(engine, ticket, current, ok)
        if kind=="correction":
            require(not engine.store.get(PENDING))
        engine.store.put(PENDING, {"proof": digest, "record": record} if ok else None)
        memory.record(engine, "signal", digest, "verified" if ok else "refuted", model=kind,
                      parent=record.get("parent"), changes=record.get("changes"), **record["evidence"])
    if ticket:
        from .. import notify
        notify.emit(engine.home, "web-retraining", {"outcome": "review" if ok else "refused"})
    return {"kind": kind, "evidence": record["evidence"], "proof": digest if ok else None, "active": False,
            **{k: record[k] for k in ("parent", "regression", "changes") if k in record}}


def verify(item):
    record = item["record"]
    require(item["proof"] == memory.fingerprint(record) and _qualifies(record))
    require(record["baseline"] == baseline(record["model"].get("variant")))
    return web.Runtime(record["model"])


def installed(engine):
    try:
        item = engine.store.get(ACTIVE)
        if item and web.RULE_ID not in engine.config.get("disabled_rules", []):
            return verify(item)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError, AttributeError):
        pass
    return None


def change(engine, proof, *, withdraw=False, rollback=False):
    require(not (withdraw and rollback))
    with engine.store.atomic():
        _lock(engine.store)
        live = engine.store.get(ACTIVE)
        if withdraw or rollback:
            require(live and live["proof"] == proof)
            restored = None
            if rollback:
                restored = engine.store.get(PREVIOUS)
                require(restored and restored["proof"] == live["record"].get("parent"))
                verify(restored)
            engine.store.put(ACTIVE, restored)
            engine.store.put(PREVIOUS, None)
            result = "rolled-back" if rollback else "withdrawn"
        else:
            item = engine.store.get(PENDING)
            require(item and item["proof"] == proof and web.RULE_ID not in engine.config.get("disabled_rules", []))
            require(item["record"].get("rules_version") == engine.store.get("rules_version", 0))
            verify(item)
            require(item["record"].get("parent") == (live["proof"] if live else None))
            if live:
                verify(live)
            engine.store.put(PREVIOUS, live)
            engine.store.put(ACTIVE, item)
            result = "retrained" if live else "approved"
        engine.store.put(PENDING, None)
        engine.store.put("rules_version", engine.clock())
        memory.record(engine, "signal", proof, result, surface="web")
    engine.bump_rules()
    return status(engine)


def discard(engine, proof):
    with engine.store.atomic():
        _lock(engine.store)
        pending = engine.store.get(PENDING)
        require(pending and pending["proof"] == proof)
        engine.store.put(PENDING, None)
        memory.record(engine, "signal", proof, "discarded", surface="web")
    return status(engine)


def status(engine):
    out = {"loaded": bool(installed(engine)), "mode": engine.config["mode"]}
    previous = engine.store.get(PREVIOUS)
    if previous:
        out["rollback_to"] = previous["proof"]
    for name in (ACTIVE, PENDING):
        item = engine.store.get(name)
        if item:
            record = item["record"]
            model = record["model"]
            out["approved" if name == ACTIVE else "pending"] = {
                "proof": item["proof"], "kind": model.get("variant", model["kind"]), "program": model.get("program"),
                "use_history": model.get("use_history", False), "patterns": len(model.get("patterns", [])),
                "threshold": model.get("threshold"), "schema_count": len(model.get("schemas", [])),
                "selection": model.get("selection"), "fold_peaks": model.get("fold_peaks"),
                "evidence": record["evidence"], "cohorts": record.get("cohorts"), "parent": record.get("parent"),
                "changes": record.get("changes"), "regression": record.get("regression")}
    return out
