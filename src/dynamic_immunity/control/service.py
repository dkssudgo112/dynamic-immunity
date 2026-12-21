"""Asynchronous, opt-in evidence consumer and site loop. Separate homes and credentials per role."""
from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

from .. import outcomes
from . import adapters, gates, persistence, policy, stream
from .model import MAX_BODY, canonical, digest, exact, parse, require

FILE_LIMIT = 2 * 1024 * 1024


def read(path):
    with Path(path).open("rb") as data:
        return parse(data.read(FILE_LIMIT + 1), FILE_LIMIT)


def _prefix(file, position):
    file.seek(max(0, position - 128))
    return hashlib.sha256(file.read(min(128, position))).hexdigest()


def spool(store, config, now):
    """One bounded read. The cursor and valid rows commit together. Skip poison records, never log their text."""
    result = {"accepted": 0, "duplicates": 0, "rejected": 0}
    path = config.get("spool")
    if not path:
        return result
    adapters.validate_ingress(config)
    stream.bind(store, config)
    with Path(path).open("rb") as file, store.atomic():
        stat = os.fstat(file.fileno())
        token = digest([str(Path(path).resolve()), stat.st_dev, stat.st_ino])
        cursor = store.get("control_cursor", {})
        offset, skipping = cursor.get("offset", 0), cursor.get("skip", False)
        if (cursor.get("file") != token or stat.st_size < offset
                or _prefix(file, offset) != cursor.get("prefix")):
            offset, skipping = 0, False
        file.seek(offset)
        batch = []
        for _ in range(256):
            start = file.tell()
            if start - offset >= FILE_LIMIT:
                break
            line = file.readline(MAX_BODY + 1)
            if not line:
                break
            if skipping or len(line) > MAX_BODY:
                if not skipping:
                    result["rejected"] += 1
                skipping = not line.endswith(b"\n")
                continue
            if not line.endswith(b"\n"):
                file.seek(start)
                break
            try:
                frame = parse(line)
                adapters.verify(config, frame, now)
                batch.append(frame)
            except (KeyError, ValueError, TypeError, RecursionError, OverflowError):
                result["rejected"] += 1
        if batch:
            result.update(stream.accept(store, config, batch, now))
        position = file.tell()
        new = {"file": token, "offset": position, "skip": skipping, "prefix": _prefix(file, position)}
        if new != cursor:
            store.put("control_cursor", new)
    return result


def central(engine, config, outbox=None):
    require(config["audience"] == "central" and not config.get("node"), "central worker only")
    store, now = engine.store, engine.clock()
    stream.bind(store, config)
    result = spool(store, config, now)
    with store.atomic():
        if "inventory" in config:
            report, signals, new = persistence.refresh(store, config, now)
            result["inventory"] = report
            # Publish the transition once. A polling loop must not fill the timeline.
            for actor in sorted(new):
                event = signals[actor]
                store._run("INSERT OR IGNORE INTO control_events(id,tenant,ts,actor,session,asset,data) "
                           "VALUES(?,?,?,?,'','',?)", (event["id"], event["tenant"], event["time"],
                                                     actor, canonical(event).decode()))
            if outbox and (report["state"] == "unavailable" or report["added"] or new):
                outbox.notify("control", "Inventory needs review",
                              f"Status {report['state']}. Inspect locally with immunity control inventory.",
                              severity="warning", dedupe="inventory-" + digest(report))
        result.update(stream.process(store, config["tenant"], now, history_days=config.get("history_days", 14)))
        for identifier in result["cases"]:
            if outbox:
                outbox.notify("control", "Cross-domain activity needs review",
                              "Review the linked evidence and normal workflow context locally. Case " + identifier,
                              severity="warning", dedupe="case-" + identifier)
        if outbox and result.get("long_cases"):
            outbox.notify("control", "Long-term associations ready for review",
                          "Review identity-linked timelines locally. These hypotheses cannot issue actions.",
                          dedupe="historical-review-" + str(int(now//86400)))
        if outbox and (result["rejected"] or store.get("control_overflow") == int(now)):
            outbox.notify("control", "Evidence rejected or correlation limit reached",
                          "Check collector health, trust bindings, clocks and volume locally.",
                          severity="warning", dedupe="control-overflow")
    if config.get("learn", True) and engine.config["learning"]["enabled"]:
        result["research"] = policy.investigate(engine, store, config)
        if result["research"]["result"] in ("failed_holdout", "normal_conflict"):
            outcomes.record(engine, "runtime", "rule", store.get("control_research")["attempt"],
                            "failed", family="enterprise")
        every = config.get("exercise_seconds", 21600)
        if every and now >= store.get("control_next_exercise", 0):
            from .arena import exercise
            result["exercise"] = exercise(engine, int(now // max(every, 300)))
            store.put("control_next_exercise", now + max(every, 300))
        if outbox and result["research"]["result"] == "candidate":
            outbox.notify("control", "New candidate ready for independent validation",
                          "Retrieve the local candidate and verify it on a separate labelled panel.",
                          dedupe="candidate-" + result["research"]["digest"])
    store.put("control_last", {**result, "at": int(now)})
    return result


def adjudicate(engine, config, identifier, verdict):
    require(config["audience"] == "central", "label cases at the central worker")
    stream.bind(engine.store, config)
    with engine.store.atomic():
        stream.label(engine.store, config["tenant"], identifier, verdict)
        row, = engine.store._all("SELECT opened,data FROM control_cases WHERE id=?", (identifier,))
        details = parse(row["data"].encode())
        if verdict == "incident":
            outcomes.record(engine, "operator", "incident", "control-" + identifier, "ok",
                            seconds=max(0, details["detected"] - row["opened"]), family="enterprise")
    return {"labelled": identifier, "verdict": verdict}


def monitor(site):
    """Optional site-owned health feed. No messages from the bus can set service_ok or authorize a rollout."""
    slot = site.sync()
    cfg, now = site.cfg, int(site.clock())
    if not site.active or slot.get("rolled_back") or not cfg.get("probe_path"):
        return {}
    if slot.get("end", 0) and now - slot["end"] < 5:
        return {}
    try:
        rows = policy.samples(read(cfg["probe_path"]))
    except (OSError, ValueError, KeyError, TypeError):
        return site.probe(None, service_ok=False)
    healthy = True
    if cfg.get("health_path"):
        try:
            health = read(cfg["health_path"])
            exact(health, ("at", "node", "ok", "revision"))
            healthy = (health["node"] == cfg["node"] and health["revision"] == site.active["revision"]
                       and type(health["at"]) is int and slot["start"] <= health["at"] <= now
                       and now - health["at"] <= 30 and health["ok"] is True)
            if healthy and health["at"] <= slot.get("end", -1):
                return {}
        except (ValueError, OSError, KeyError, TypeError):
            healthy = False
        if not healthy and now - slot["start"] < 10 and "end" not in slot:
            return {}
    return site.probe(rows, service_ok=healthy)


def local_tick(site):
    """Bad upstream feeds or releases never disable polling, local rollback or lease expiry."""
    cfg, now = site.cfg, site.clock()
    status = {"errors": []}

    def attempt(name, task):
        try:
            status[name] = task()
        except (OSError, ValueError, KeyError, OverflowError, TypeError, subprocess.SubprocessError):
            status["errors"].append(name)

    def update():
        require(cfg.get("probe_path"), "automatic installation requires local regression probes")
        artifact = read(cfg["release_path"])
        slot = site.sync()
        if digest(artifact) != digest(slot.get("current")):
            rows = policy.samples(read(cfg["probe_path"]))
            proposed = site._check(artifact)
            grade = policy.assess(proposed, rows)
            require(not grade["false_positive"] and not grade["missed"] and grade["normal"] >= 2 and
                    grade["detected"] >= 2 and all(sum(set(c) <= set(r["facts"]) for r in rows
                        if r["label"] == "incident") >= 2 for c in proposed["clauses"]), "site preflight failed")
            return site.install(artifact)
        return "unchanged"

    if cfg.get("release_path"):
        attempt("install", update)
    attempt("input", lambda: spool(site.store, cfg, now))
    attempt("drain", site.drain)
    if status.get("drain", {}).get("inventory", {}).get("state") == "unavailable":
        status["errors"].append("inventory")
    if status.get("drain", {}).get("over_budget"):
        status["errors"].append("budget")
    attempt("probe", lambda: monitor(site))
    if cfg.get("opa_path"):
        attempt("opa", lambda: gates.opa(site, cfg["opa_path"]))
    if cfg.get("bridge_path"):
        attempt("bridge", lambda: gates.export_actions(site, cfg["bridge_path"]))
    status.update(site.status(), at=int(now))
    site.store.put("control_last", status)
    return status
