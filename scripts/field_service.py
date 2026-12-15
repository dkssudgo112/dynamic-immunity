"""Isolated, loopback-only service exercising the real proxy and a small SQLite reporting app.

Run with PYTHONPATH=src python scripts/field_service.py NEW_DIRECTORY.
The directory must be empty or previously initialized by this script.
No production credentials, configurable traffic destinations, models, feeds or update commands.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import signal
import sqlite3
import tempfile
import threading
import time
import uuid
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from dynamic_immunity import config, outcomes
from dynamic_immunity.adapters.http_proxy import make_server
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import evolution, lifecycle

LOCAL = "127.0.0.1"
NORMAL = ("/orders?region=local&format=full", "/orders?region=all&format=summary", "/orders?mode=monthly")
RESTRICTED = ("/orders?region=all&format=full", "/orders?mode=annual")
TEAMS = ("north", "west", "south", "east", "central")
CLIENT_TIMEOUT = 4
PAIRED = "loopback_matched_v1"
HISTORY = 128


def probe(port, path, ip):
    """Record the last completed phase without retaining identities, JSON or exception text."""
    start = time.monotonic()
    phase = "connect"
    try:
        with closing(http.client.HTTPConnection(LOCAL, port, timeout=CLIENT_TIMEOUT)) as client:
            client.request("GET", path, headers={"X-Forwarded-For": ip, "User-Agent": "Mozilla/5.0 Firefox/140.0",
                                                "Accept": "application/json", "Accept-Language": "en-US"})
            phase = "headers"
            response = client.getresponse()
            phase = "body"
            body = response.read(4096)
            code = response.status
            reason = {200: "served", 403: "denied", 502: "bad_gateway", 503: "unavailable",
                      504: "gateway_timeout"}.get(code, "other_http")
            if code == 200:
                phase = "decode"
                if json.loads(body) != {"units": 8 if "region=all" in path else 3}:
                    code, reason = 502, "wrong_result"
    except TimeoutError:
        code, reason = 0, phase + "_timeout"
    except (ValueError, OSError, http.client.HTTPException):
        code, reason = 0, phase + "_error"
    return code, time.monotonic() - start, reason


def record_probe(history, ts, normal, code, reason):
    """Separate policy observations from incomplete probes and keep legacy service verdicts."""
    day = int(ts // 86400)
    for key in list(history):
        if int(key) <= day - 366:
            del history[key]
    row = history.setdefault(str(day), {}).setdefault("normal" if normal else "restricted", {})
    row[reason] = row.get(reason, 0) + 1
    if normal:
        return "ok" if code == 200 else "failed"
    return "ok" if code == 403 else "failed" if code == 200 else "unknown"


def ledger_contract():
    # Five independent business obligations. Both individual attributes
    # occur in allowed workflows too, so a single attribute is insufficient.
    return {"deny": [f"GET /ledger?team={t}&view={t}&batch={i}" for t in TEAMS for i in range(3)],
            "allow": [f"GET /ledger?{field}={t}" for t in TEAMS for field in ("team", "view")]
                     + ["GET /ledger?team=north&view=central"]}


def _trial_cases():
    # Fixed synthetic contract: same-team views are restricted, cross-team
    # summaries are allowed. The second set never enters training or live traffic.
    def ledger(teams):
        return [(f"/ledger?team={t}&view={v}&batch=900", t == v)
                for i, t in enumerate(teams) for v in (t, teams[(i + 1) % len(teams)])]

    return {
        "known": [(path + "&batch=900", path in RESTRICTED) for path in NORMAL + RESTRICTED]
                 + ledger(TEAMS),
        "unseen": ledger(("atlas1", "birch2", "cedar3", "dune4", "elm5")),
    }


def _difference(previous, current, cases):
    result = {"extra": 0, "lost": 0, "new_normal_errors": 0, "restored_normal": 0, "unknown": 0}
    for a, b, (_, restricted) in zip(previous, current, cases, strict=True):
        if "?" in (a, b):
            result["unknown"] += 1
        elif a != b:
            if restricted:
                result["extra" if b == "D" else "lost"] += 1
            else:
                result["new_normal_errors" if b == "D" else "restored_normal"] += 1
    return result


def _counts(expected, observed):
    counts = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "unknown": 0}
    for target, code in zip(expected, observed, strict=True):
        if code == "?":
            counts["unknown"] += 1
        elif target == "D":
            counts["tp" if code == "D" else "fn"] += 1
        else:
            counts["fp" if code == "D" else "tn"] += 1
    return counts


def _paired_trial(engine, upstream, search, now):
    """Isolate the contributions of search, the learner and relational observations.

    Fresh stores prevent previously installed rules or feedback from supplying
    the answer to any arm. All run against the same read-only app copy.
    """
    from dynamic_immunity.immune import (
        arena_league,
        arena_twin,
        hyper,
        relational,
        research,
    )
    from dynamic_immunity.rules import Rule
    from dynamic_immunity.store import Store

    cases = _trial_cases()
    training = evolution.contracts(engine)
    plan = research.PLANS[search["active"]]
    learner = hyper.current(engine) if search.get("learner") else None
    row = {"generation": search["generation"], "at": now, "learner": search.get("learner"),
           "strategy": search["active"], "program": search["program"],
           "fixture": evolution.digest([engine.config["learning"]["contracts"], cases]),
           "results": {}}
    if not learner or learner[0] != search["learner"]:
        return dict(row, skipped="learner unavailable or changed")
    arms = {"fixed": (research.PLANS[research.BASE], "off", None),
            "strategy": (plan, search["program"], None),
            "authored": (plan, search["program"], learner)}
    try:
        observers = relational.observations(training)
        row["relation_program"] = relational.REVISION[:16]
        row["relation_proposals"] = len(observers)
        arms["relations"] = arms["authored"]
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        row["relation_unavailable"] = True

    class ComparisonEngine(Engine):
        # Only this disposable arm can produce the private field. Never trust
        # a value from an incoming request or pass a proposal to the live guard.
        def evaluate(self, event):
            event.view["_trial_match"] = any(o.matches(event.view) for o in observers)
            return super().evaluate(event)

    for arm, (policy, program, author) in arms.items():
        with tempfile.TemporaryDirectory(prefix="immunity-pair-") as tmp, closing(Store(":memory:")) as store:
            cfg = config.init_home(Path(tmp), {"mode": "enforce", "server": {"trust_forwarded_for": True},
                                              "defender": {"enabled": False, "providers": []}})
            cls = ComparisonEngine if arm == "relations" else Engine
            trial = cls(Path(tmp), config=cfg, store=store, clock=lambda: now)
            arena_twin._stage(trial, training, author, arena_league.NATURAL, policy=policy, program=program)
            if arm == "relations":
                trial._rules.append(Rule("trial-relations", "Detached comparison",
                                         {"field": "_trial_match", "value": True}, surface="server"))
                trial._ruleset = (trial._rules, {})
            with _serving(make_server(trial, (LOCAL, 0), upstream)) as proxy:
                # Give every case its own principal, including across panels.
                offset = 1
                for group, items in cases.items():
                    statuses = [probe(proxy.server_port, path, f"192.0.2.{i}")[0]
                                for i, (path, _) in enumerate(items, offset)]
                    offset += len(items)
                    result = row["results"].setdefault(group, {})
                    result[arm] = "".join({200: "A", 403: "D"}.get(code, "?") for code in statuses)
    for group, items in cases.items():
        result = row["results"][group]
        result["expected"] = "".join("D" if restricted else "A" for _, restricted in items)
        result["counts"] = {arm: _counts(result["expected"], result[arm]) for arm in arms}
        result["search_effect"] = _difference(result["fixed"], result["strategy"], items)
        result["learner_effect"] = _difference(result["strategy"], result["authored"], items)
        if "relations" in arms:
            result["relation_effect"] = _difference(result["authored"], result["relations"], items)
    return row


def _record_trial(store, row):
    history = store.get(PAIRED, [])
    if history and history[-1]["generation"] >= row["generation"]:
        return
    if (history and history[-1]["generation"] + 1 == row["generation"]
            and history[-1]["fixture"] == row["fixture"]):
        for name, items in _trial_cases().items():
            prior = history[-1]["results"].get(name)
            result = row["results"].get(name)
            if prior and result and "?" not in result["fixed"] and prior["fixed"] == result["fixed"]:
                result["since_previous"] = _difference(
                    prior["authored"], result["authored"], items)
                if "relations" in prior and "relations" in result:
                    result["relations_since_previous"] = _difference(
                        prior["relations"], result["relations"], items)
    store.put(PAIRED, (history + [row])[-HISTORY:])


@contextmanager
def _serving(server):
    with server:
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def serve(root: Path, interval: int = 60, cycles: int = 0, *, compare=False):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    marker = root / "loopback-v1"
    if not marker.exists():
        if any(root.iterdir()):
            raise ValueError("use an empty directory")
        marker.write_text("Isolated workflow measurements\n", encoding="utf-8")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    paused = threading.Event()
    db = root / "orders.sqlite3"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, region TEXT, units INTEGER)")
        conn.executemany("INSERT OR IGNORE INTO orders VALUES (?,?,?)", [(1, "local", 3), (2, "other", 5)])
        conn.commit()

    class Reports(BaseHTTPRequestHandler):
        database = db

        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            url = urlsplit(self.path)
            if url.path not in ("/orders", "/ledger") or paused.is_set():
                self.send_error(503 if paused.is_set() else 404)
                return
            region = parse_qs(url.query).get("region", ["local"])[0]
            with closing(sqlite3.connect(self.database)) as conn:
                units = conn.execute("SELECT sum(units) FROM orders WHERE region=? OR ?='all'",
                                     (region, region)).fetchone()[0]
            payload = json.dumps({"units": units}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    home = root / "guard"
    training = {"allow": ["GET " + line for line in NORMAL] + ["GET /orders?mode=weekly"],
                "deny": ["GET " + line + f"&batch={n}" for line in RESTRICTED for n in range(3)]}
    settings = config.init_home(home, {"mode": "enforce", "defender": {"providers": []},
                                       "server": {"trust_forwarded_for": True},
                                       "learning": {"observe_seconds": 75,
                                                    "contracts": [training, ledger_contract()]}})

    class ServiceEngine(Engine):
        # An independent application label travels out of band in this
        # fixture. A 200 for a known restriction is not training evidence
        # for normal use. No request header can provide the verdict.
        local = threading.local()

        def evaluate(self, event):
            decision = super().evaluate(event)
            args = set(event.view.get("args", []))
            restricted = event.view.get("route") == "/orders" and (
                {"region=all", "format=full"} <= args or "mode=annual" in args)
            if event.view.get("route") == "/ledger":
                restricted = any({f"team={t}", f"view={t}"} <= args for t in TEAMS)
            self.local.expected_restriction = event.id if restricted else None
            return decision

        def feedback(self, event_id, *, status=None, ok=None):
            if getattr(self.local, "expected_restriction", None) == event_id:
                ok = False
            super().feedback(event_id, status=status, ok=ok)

    engine = ServiceEngine(home, config=settings)
    app = ThreadingHTTPServer((LOCAL, 0), Reports)
    proxy = make_server(engine, (LOCAL, 0), f"http://{LOCAL}:{app.server_port}", upstream_timeout=3)
    for server in (app, proxy):
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def request(path, ip, gateway=proxy):
        return probe(gateway.server_port, path, ip)

    comparison = {"checked": 0, "different": 0, "inconclusive": 0, "extra": 0, "lost": 0, "new_normal_errors": 0}

    def compare_replicas(work, search):
        from dynamic_immunity.immune import arena_league, arena_twin, hyper
        # Only this fixed fixture can be copied. Never accept a database, port, URL or
        # executable from a model. Run the same application with its own SQLite backup.
        now = engine.clock()
        with arena_twin.replica(engine, now) as baseline, arena_twin.replica(engine, now) as candidate:
            class Copy(Reports):
                database = baseline.home / "orders.sqlite3"

            with closing(sqlite3.connect(db)) as original, closing(sqlite3.connect(Copy.database)) as backup:
                original.backup(backup)
            with _serving(ThreadingHTTPServer((LOCAL, 0), Copy)) as cloned:
                upstream = f"http://{LOCAL}:{cloned.server_port}"
                if search:
                    _record_trial(engine.store, _paired_trial(engine, upstream, search, now))
                study = arena_league.practice(engine, rounds=4, seed=rounds, remember=False)
                if "skipped" in study:
                    comparison["inconclusive"] += len(work)
                    return
                arena_twin._stage(candidate, evolution.contracts(engine), hyper.current(engine), study["weights"])
                with _serving(make_server(baseline, (LOCAL, 0), upstream)) as old, \
                        _serving(make_server(candidate, (LOCAL, 0), upstream)) as new:
                    for path, ip, normal, observed in work:
                        prior, _, _ = request(path, ip, old)
                        trial, _, _ = request(path, ip, new)
                        if not {observed, prior, trial} <= {200, 403}:
                            comparison["inconclusive"] += 1
                            continue
                        comparison["checked"] += 1
                        if prior != observed:
                            comparison["different"] += 1
                            continue
                        comparison["extra"] += not normal and prior == 200 and trial == 403
                        comparison["lost"] += not normal and prior == 403 and trial == 200
                        comparison["new_normal_errors"] += normal and prior == 200 and trial == 403

    def publish(running):
        data = {"running": running, "pid": os.getpid(), "observed": time.time(), "interval": interval,
                "app_port": app.server_port, "proxy_port": proxy.server_port,
                "strategy": engine.store.get("evolution_last", {}).get("search"),
                "samples": outcomes.report(engine, 30, "loopback"),
                "active_learners": [r["rule"].get("_author_code", "local")
                                    for r in engine.store.antibodies(states=("active",))],
                "per_workflow": engine.store.get("loopback_workflows", {}),
                "probe_timeout_seconds": CLIENT_TIMEOUT,
                "probes_by_utc_day": engine.store.get("loopback_probes_v1", {})}
        if compare:
            data["replica"] = comparison
            data["paired_trials"] = engine.store.get(PAIRED, [])
        pending = root / "health.tmp"
        pending.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        pending.replace(root / "health.json")

    rounds = 0
    try:
        while not stop.is_set():
            start = time.time()
            cycle = uuid.uuid4().hex
            search = None
            if (not compare and rounds == 0) or start >= engine.store.get("loopback_study", 0):
                evolution.run(engine)
                search = engine.store.get("evolution_last", {}).get("search")
                # Accelerate only this isolated fixture's initial qualification.
                generation = engine.store.get("evolution", {}).get("classroom", 0)
                engine.store.put("loopback_study", start + (interval if generation < 6 else 21600))
            lifecycle.cycle(engine)
            team = TEAMS[rounds % len(TEAMS)]
            allowed = NORMAL + (f"/ledger?team={team}&view=brief",)
            denied = RESTRICTED + (f"/ledger?team={team}&view={team}",)
            metrics = engine.store.get("loopback_workflows", {})
            diagnostic = engine.store.get("loopback_probes_v1", {})
            work = []
            for i, line in enumerate(allowed + denied):
                normal = i < len(allowed)
                ip = f"192.0.2.{i + 1}" if normal else f"198.51.100.{10 + i + 3 * (int(start // interval) % 75)}"
                path = line + f"&batch={1000 + rounds}"
                code, duration, reason = request(path, ip)
                work.append((path, ip, normal, code))
                ts = engine.clock()
                verdict = record_probe(diagnostic, ts, normal, code, reason)
                with engine.store.atomic():
                    outcomes.record(engine, "loopback", "normal" if normal else "restricted", cycle + str(i),
                                    verdict, seconds=duration, ts=ts)
                    engine.store.put("loopback_probes_v1", diagnostic)
                name = line.split("?", 1)[0][1:]
                row = metrics.setdefault(name, {"first": start, "allowed": 0, "blocked": 0, "misses": 0,
                                                "errors": 0, "regressions": 0})
                if normal:
                    row["allowed" if verdict == "ok" else "errors"] += 1
                elif verdict == "ok":
                    row["blocked"] += 1
                    if "protected" not in row:
                        row["protected"] = time.time()
                        if row["misses"]:
                            outcomes.record(engine, "loopback", "action", name + str(row["first"]), "ok",
                                            seconds=row["protected"] - row["first"])
                elif verdict == "failed":
                    row["misses"] += 1
                    row["regressions"] += int("protected" in row)
                else:
                    row["errors"] += 1
            if compare:
                compare_replicas(work, search)
            engine.store.put("loopback_workflows", metrics)
            # Separate a controlled outage from the normal probes. Only a
            # verified return of the original response counts as recovery.
            if start >= engine.store.get("loopback_recovery", 0):
                paused.set()
                code, _, _ = request(NORMAL[0], "192.0.2.20")
                detected = time.monotonic()
                paused.clear()
                restored, _, _ = request(NORMAL[0], "192.0.2.20")
                verdict = "unknown" if code != 503 else "ok" if restored == 200 else "failed"
                outcomes.record(engine, "loopback", "recovery", cycle, verdict,
                                seconds=time.monotonic() - detected if verdict != "unknown" else None)
                engine.store.put("loopback_recovery", start + 86400)
                outcomes.prune(engine)
                engine.store.trim_events(10000)
            rounds += 1
            publish(True)
            if cycles and rounds >= cycles:
                break
            stop.wait(interval)
    finally:
        for server in (proxy, app):
            server.shutdown()
            server.server_close()
        publish(False)
        engine.store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--cycles", type=int, default=0)
    parser.add_argument("--replica", action="store_true", help="compare two isolated copies of the loopback service")
    options = parser.parse_args()
    if not 10 <= options.interval <= 86400 or options.cycles < 0:
        parser.error("interval must be 10 to 86400 seconds and cycles non-negative")
    os.umask(0o077)
    serve(options.root, options.interval, options.cycles, compare=options.replica)
