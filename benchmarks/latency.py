#!/usr/bin/env python3
"""What the reflex layer costs a request, and how much traffic one process can judge.

Every other benchmark here asks whether the guard decides well. This one asks how long it takes:

  a request          The time from "a request arrived" to "it may pass", split into building the event,
                     the decision and the report afterwards. For visitors the guard already knows, for
                     addresses it has never seen, and for the rules alone.
  learned rules      The same, with more and more learned rules in force: rules that name a route, as
                     the built-in synthesizer writes them, and rules that can match anywhere.
  threads            One engine shared by many threads that each send the next request as soon as the
                     last is answered, for two seconds. A request that would wait longer than
                     ``server.max_wait_ms`` is not judged; the table shows how many, and how many the
                     engine went on judging.
  under attack       A new attacking address on every request, and a few blocked addresses that keep
                     sending.
  authz endpoint     The endpoint that nginx ``auth_request`` asks, over loopback, with and without
                     connection reuse, next to the same HTTP server answering without the engine.
  the edge           The same checks sent to the edge (``edge/``, built with cargo) in front of that
                     endpoint. It settles what needs no judgement and asks the engine about the rest.

The traffic is made up. In-process cases run on a simulated clock (200 requests a second from 2,000
visitors) so that nobody trips the rate reflex however fast the loop runs; the timings are real. The
endpoint cases open sockets on 127.0.0.1 and nowhere else. Latency is in microseconds.

    PYTHONPATH=src python benchmarks/latency.py
    PYTHONPATH=src python benchmarks/latency.py --requests 20000 --json out.json --markdown out.md
    PYTHONPATH=src python benchmarks/latency.py --skip-authz        # no sockets at all
    PYTHONPATH=src python benchmarks/latency.py --edge edge/target/release/immunity-edge

To measure an earlier version, point ``PYTHONPATH`` at its ``src``; what it does not have is left out.
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import multiprocessing as mp
import os
import platform
import random
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

from dynamic_immunity import __version__
from dynamic_immunity import config as cfg
from dynamic_immunity.adapters import authz
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.rules import lint, signature

now_ns = time.perf_counter_ns
VISITORS = 2000
STEP = 0.0025          # the simulated clock moves this far per reading; a request reads it twice
AGENTS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:144.0) Gecko/20100101 Firefox/144.0",
    "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36",
]
WORDS = ["red", "shoes", "running", "winter", "jacket", "kids", "sale", "blue", "bag", "leather", "watch", "desk"]
Request = tuple[str, str, dict[str, str], bytes, str]


class Clock:
    def __init__(self, start: float = 1_800_000_000.0, step: float = STEP) -> None:
        self.now, self.step = start, step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


def addresses(count: int, seed: int = 7) -> list[str]:
    rng = random.Random(seed)
    return [f"{rng.randrange(11, 200)}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"
            for _ in range(count)]


def visit(rng: random.Random, ip: str) -> Request:
    """One request of an ordinary visitor to a shop: pages, a search, static files, a small JSON post."""
    headers = {
        "Host": "shop.example", "User-Agent": rng.choice(AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-GB,en;q=0.9,de;q=0.8", "Accept-Encoding": "gzip, deflate, br",
        "Cookie": f"session={rng.getrandbits(128):032x}; theme=dark; cart={rng.randrange(9)}",
        "Referer": "https://shop.example/products",
    }
    roll = rng.random()
    if roll < 0.20:
        return "GET", "/", headers, b"", ip
    if roll < 0.45:
        return "GET", f"/products/{rng.randrange(1, 50000)}", headers, b"", ip
    if roll < 0.60:
        return "GET", f"/api/search?q={rng.choice(WORDS)}+{rng.choice(WORDS)}&page={rng.randrange(1, 9)}&sort=price", \
            headers, b"", ip
    if roll < 0.72:
        return "GET", f"/category/{rng.choice(WORDS)}?page={rng.randrange(1, 20)}", headers, b"", ip
    if roll < 0.82:
        return "GET", f"/static/app.{rng.getrandbits(32):08x}.js", headers, b"", ip
    if roll < 0.90:
        return "GET", f"/api/orders/{rng.getrandbits(48):012x}", headers, b"", ip
    headers["Content-Type"] = "application/json"
    body = json.dumps({"product": rng.randrange(1, 50000), "quantity": rng.randrange(1, 4), "color": rng.choice(WORDS),
                       "note": " ".join(rng.choice(WORDS) for _ in range(12))}).encode()
    return "POST", "/api/cart", headers, body, ip


def attack(rng: random.Random, ip: str) -> Request:
    headers = visit(rng, ip)[2]
    return "GET", f"/api/search?q=1%27+union+select+username,password+from+users--&page={rng.randrange(9)}", \
        headers, b"", ip


def spread(values: list[int]) -> dict[str, float]:
    ordered = sorted(values) or [0]
    at = lambda q: round(ordered[min(len(ordered) - 1, int(q * len(ordered)))] / 1000.0, 1)
    return {"p50": at(0.50), "p95": at(0.95), "p99": at(0.99)}


def new_engine(work: Path, name: str, overrides: dict[str, Any] | None = None, clock: Any = None) -> Engine:
    home = work / name
    config = cfg.init_home(home, {"defender": {"enabled": False}, **(overrides or {})})
    return Engine(home, config=config, clock=clock or Clock())


def acquaint(engine: Engine, pool: list[str], seed: int = 1) -> None:
    """Let every visitor become a client with a history: six requests each, over eleven minutes."""
    rng = random.Random(seed)
    for _ in range(6):
        for ip in pool:
            method, target, headers, body, _ = visit(rng, ip)
            event = http_event(method, target, headers, body, ip)
            if not engine.evaluate(event).blocked:
                engine.feedback(event.id, status=200)
        engine.clock.now += 110.0


def shed(decision: Any) -> bool:
    return bool(getattr(decision, "shed", False))


def timed(engine: Engine, requests: list[Request], *, dry: bool = False, budget: float = 0.0) -> dict[str, Any]:
    """Send the requests one after another. With ``budget``, stop after that many seconds."""
    build, decide, report, whole = [], [], [], []
    refused = 0
    started = now_ns()
    for method, target, headers, body, ip in requests:
        t0 = now_ns()
        event = http_event(method, target, headers, body, ip, dry_run=dry)
        t1 = now_ns()
        decision = engine.evaluate(event)
        t2 = now_ns()
        if not dry and not decision.blocked and not shed(decision):
            engine.feedback(event.id, status=200)
        t3 = now_ns()
        build.append(t1 - t0), decide.append(t2 - t1), report.append(t3 - t2), whole.append(t3 - t0)
        refused += decision.blocked
        if budget and (t3 - started) / 1e9 > budget:
            break
    seconds = (now_ns() - started) / 1e9
    return {"requests": len(whole), "per_second": round(len(whole) / seconds), "refused": refused,
            "event": spread(build), "decision": spread(decide), "feedback": spread(report), "total": spread(whole)}


def db_bytes(engine: Engine) -> int:
    base = Path(engine.store.path)
    return sum(p.stat().st_size for p in base.parent.glob(base.name + "*"))


# ── in-process cases ──────────────────────────────────────
def a_request(work: Path, count: int) -> dict[str, Any]:
    rng = random.Random(42)
    pool = addresses(VISITORS)
    out: dict[str, Any] = {}
    engine = new_engine(work, "known")
    acquaint(engine, pool)
    out["visitors the guard knows"] = timed(engine, [visit(rng, rng.choice(pool)) for _ in range(count)])
    engine.store.close()
    engine = new_engine(work, "new")
    fresh = [f"{a}.{b}.{c}.9" for a in range(11, 200) for b in range(0, 256, 5) for c in range(0, 256, 17)][:count]
    out["addresses never seen before"] = timed(engine, [visit(rng, ip) for ip in fresh])
    engine.store.close()
    engine = new_engine(work, "dry")
    out["the rules alone, nothing recorded"] = timed(engine, [visit(rng, rng.choice(pool)) for _ in range(count)], dry=True)
    engine.store.close()
    return out


def add_rules(engine: Engine, count: int, tied: bool) -> None:
    before = len(engine.rules)
    for i in range(count):
        if tied:        # a route and one parameter: what the built-in synthesizer writes
            origin = "learned"
            match = {"all": [{"field": "route", "op": "eq", "value": f"/api/v{i % 40}/export{i}"},
                             {"field": "args", "op": "has", "value": f"fmt=raw{i}"}]}
        else:           # two regular expressions that are tried on every request
            origin = "defender"
            match = {"any": [{"field": "target", "op": "regex", "value": rf"(?:fmt|format|output)=(?:raw|dump){i}\b"},
                             {"field": "body", "op": "regex", "value": rf"\"(?:role|is_admin)\"\s*:\s*\"?(?:admin|true){i}"}]}
        rule = {"id": f"bench_{i}", "title": f"benchmark rule {i}", "surface": "server", "action": "deny",
                "danger": 30, "match": match, "origin": origin}
        assert not lint(rule), lint(rule)
        engine.store.save_antibody({"id": rule["id"], "state": "active", "origin": origin, "surface": "server",
                                    "rule": rule, "signature": signature(rule), "evidence": ["benchmark"]})
    engine.bump_rules()
    assert len(engine.rules) == before + count


def learned_rules(work: Path, count: int) -> list[dict[str, Any]]:
    rng = random.Random(43)
    pool = addresses(VISITORS)
    requests = [visit(rng, rng.choice(pool)) for _ in range(count)]
    rows = []
    for tied in (True, False):
        for rules in (0, 100, 500, 2000):
            if not rules and not tied:
                continue
            engine = new_engine(work, f"rules-{int(tied)}-{rules}")
            acquaint(engine, pool)
            with getattr(engine.store, "batch", contextlib.nullcontext)():
                add_rules(engine, rules, tied)
            result = timed(engine, requests, budget=15.0)
            rows.append({"learned_rules": rules, "kind": "name a route" if tied else "can match anywhere",
                         "decision": result["decision"], "per_second": result["per_second"],
                         "requests": result["requests"]})
            engine.store.close()
    return rows


def threads(work: Path, seconds: float = 2.0) -> list[dict[str, Any]]:
    rng = random.Random(44)
    pool = addresses(VISITORS)
    rows = []
    for workers in (1, 8, 64, 256, 1024):
        engine = new_engine(work, f"threads-{workers}")
        acquaint(engine, pool)
        shares = [[visit(rng, rng.choice(pool)) for _ in range(max(40, 6000 // workers))] for _ in range(workers)]
        taken: list[list[int]] = [[] for _ in range(workers)]
        unjudged = [0] * workers
        gate = threading.Barrier(workers + 1)
        stop = [0.0]

        def work_through(slot: int) -> None:
            mine, times, at = shares[slot], taken[slot], 0
            gate.wait()
            while time.perf_counter() < stop[0]:
                method, target, headers, body, ip = mine[at % len(mine)]
                at += 1
                started = now_ns()
                event = http_event(method, target, headers, body, ip)
                decision = engine.evaluate(event)
                if shed(decision):
                    unjudged[slot] += 1
                elif not decision.blocked:
                    engine.feedback(event.id, status=200)
                times.append(now_ns() - started)

        running = [threading.Thread(target=work_through, args=(slot,)) for slot in range(workers)]
        for thread in running:
            thread.start()
        stop[0] = time.perf_counter() + seconds + 0.5
        gate.wait()
        started = time.perf_counter()
        stop[0] = started + seconds
        for thread in running:
            thread.join()
        lasted = time.perf_counter() - started
        merged = [value for part in taken for value in part]
        rows.append({"threads": workers, "per_second": round(len(merged) / lasted),
                     "judged_per_second": round((len(merged) - sum(unjudged)) / lasted), "total": spread(merged),
                     "not_judged": sum(unjudged), "requests": len(merged)})
        engine.store.close()
    return rows


def under_attack(work: Path, count: int) -> dict[str, Any]:
    rng = random.Random(45)
    out = {}
    engine = new_engine(work, "spray")
    result = timed(engine, [attack(rng, ip) for ip in addresses(count, seed=99)])
    result["stored_bytes_per_request"] = round(db_bytes(engine) / count)
    out["a new attacking address on every request"] = result
    engine.store.close()
    engine = new_engine(work, "hammer", clock=Clock(step=0.00005))       # 10,000 requests a second
    few = addresses(20, seed=5)
    for ip in few:
        engine.escalate(f"ip:{ip}", stage="blocked", seconds=3600, reason="benchmark")
    empty = db_bytes(engine)
    result = timed(engine, [attack(rng, rng.choice(few)) for _ in range(count)])
    result["stored_bytes_per_request"] = round((db_bytes(engine) - empty) / count)
    result["answered_from_memory"] = getattr(engine, "counters", {}).get("refused_from_memory", 0)
    out["twenty blocked addresses that keep sending"] = result
    engine.store.close()
    return out


# ── the authz endpoint over loopback ──────────────────────
class Unguarded(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        self.send_response(204)
        self.send_header("X-Immunity-Action", "allow")
        self.send_header("Content-Length", "0")
        self.end_headers()


def serve(home: str, guarded: bool, ready: Any, for_edge: bool = False) -> None:
    # An edge compares the times in the policy with the real time, so its engine runs on the real clock.
    engine = new_engine(Path(home), "authz", clock=time.time if for_edge else None)
    if guarded and not for_edge:
        acquaint(engine, addresses(VISITORS))
    if for_edge:
        from dynamic_immunity import edge
        companion = edge.Companion(engine)          # its files are in <data directory>/edge
        companion.step()
        companion.start()
    server = authz.make_server(engine, ("127.0.0.1", 0))
    if not guarded:
        server.RequestHandlerClass = Unguarded
    ready.put(server.server_address[1])
    server.serve_forever(poll_interval=0.2)


def ask(job: tuple[int, int, bool, int]) -> list[int]:
    port, count, keep, seed = job
    rng = random.Random(seed)
    pool = addresses(VISITORS)
    prepared = []
    for _ in range(count):
        method, target, headers, _, ip = visit(rng, rng.choice(pool))
        headers.update({"X-Original-URI": target, "X-Original-Method": method, "X-Real-IP": ip})
        if not keep:
            headers["Connection"] = "close"
        prepared.append(headers)
    taken: list[int] = []
    connection = None
    for headers in prepared:
        started = now_ns()
        try:
            if connection is None:
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            connection.request("GET", "/check", headers=headers)
            response = connection.getresponse()
            response.read()
            answered = response.status == 204
        except (OSError, http.client.HTTPException):
            answered = False
            connection = None
        if not keep and connection is not None:
            connection.close()
            connection = None
        taken.append((now_ns() - started) * (1 if answered else -1))
    return taken


def callers_at(port: int, name: str, plans: list[tuple[int, int, bool]]) -> list[dict[str, Any]]:
    spawn = mp.get_context("spawn")
    rows = []
    for clients, total, keep in plans:
        with spawn.Pool(clients) as callers:
            callers.map(ask, [(port, 20, keep, 900 + i) for i in range(clients)])     # start the callers
            started = time.perf_counter()
            parts = callers.map(ask, [(port, total // clients, keep, 50 + i) for i in range(clients)])
            seconds = time.perf_counter() - started
        merged = [value for part in parts for value in part]
        rows.append({"server": name, "connections": clients, "reused": keep, "requests": len(merged),
                     "failed": sum(value < 0 for value in merged), "per_second": round(len(merged) / seconds),
                     "total": spread([value for value in merged if value > 0])})
    return rows


def endpoint(work: Path, count: int) -> list[dict[str, Any]]:
    spawn = mp.get_context("spawn")
    rows = []
    for guarded in (True, False):
        ready = spawn.Queue()
        server = spawn.Process(target=serve, args=(str(work / f"endpoint-{int(guarded)}"), guarded, ready), daemon=True)
        server.start()
        port = ready.get(timeout=120)
        plans = [(1, count // 4, True), (8, count, True), (32, count, True), (8, min(count, 2400), False),
                 (32, min(count, 2400), False)]
        try:
            rows += callers_at(port, "the authz endpoint" if guarded else "the same HTTP server, no engine",
                               plans if guarded else plans[:3])
        finally:
            server.terminate()
            server.join(timeout=10)
    return rows


def with_edge(work: Path, count: int, binary: str) -> dict[str, Any]:
    """The edge in front of the endpoint. Every request of this benchmark's visitors is one the edge can
    settle, so this is the best case; the share it asks the engine about is in the result."""
    spawn = mp.get_context("spawn")
    home = work / "behind-the-edge"
    ready = spawn.Queue()
    server = spawn.Process(target=serve, args=(str(home), True, ready, True), daemon=True)
    server.start()
    engine_port = ready.get(timeout=120)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    front = subprocess.Popen([binary, "serve", "--listen", f"127.0.0.1:{port}", "--engine", f"127.0.0.1:{engine_port}",
                              "--dir", str(home / "authz" / "edge")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def counters() -> dict[str, Any]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/immunity/edge")
        return json.loads(connection.getresponse().read())

    try:
        for _ in range(100):                    # until it listens and has read a policy
            try:
                if counters().get("policy_generated"):
                    break
            except (OSError, ValueError):
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("the edge did not read a policy")
        rows = callers_at(port, "the edge in front of the endpoint",
                          [(1, count // 4, True), (8, count, True), (32, count, True), (32, min(count, 2400), False)])
        seen = counters()
    finally:
        front.terminate()
        front.wait(timeout=10)
        server.terminate()
        server.join(timeout=10)
    return {"rows": rows, "passed": seen.get("passed", 0), "asked": seen.get("asked", 0), "refused": seen.get("refused", 0),
            "engine_unreachable": seen.get("engine_unreachable", 0)}


def run(requests: int = 20000, skip_authz: bool = False, edge_binary: str = "") -> dict[str, Any]:
    result: dict[str, Any] = {
        "version": __version__, "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
        "machine": f"{platform.system()} {platform.machine()}, {os.cpu_count()} cores", "requests": requests,
    }
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        result["a_request"] = a_request(work, requests)
        result["learned_rules"] = learned_rules(work, max(2000, requests // 4))
        result["threads"] = threads(work)
        result["under_attack"] = under_attack(work, max(2000, requests // 2))
        if not skip_authz:
            result["authz"] = endpoint(work, requests)
        if edge_binary and not skip_authz:
            result["edge"] = with_edge(work, requests, edge_binary)
    return result


def markdown(result: dict[str, Any]) -> str:
    cell = lambda s: f"{s['p50']:g} / {s['p95']:g} / {s['p99']:g}"
    first = lambda text: text[:1].upper() + text[1:]
    lines = [f"Dynamic Immunity {result['version']}, Python {result['python']}, SQLite {result['sqlite']}, "
             f"{result['machine']}. Microseconds, as p50 / p95 / p99.", "",
             "| One request | Event | Decision | Feedback | Total | Requests a second, one thread |", "|---|---|---|---|---|---|"]
    for name, row in result["a_request"].items():
        lines.append(f"| {first(name)} | {cell(row['event'])} | {cell(row['decision'])} | {cell(row['feedback'])} | "
                     f"{cell(row['total'])} | {row['per_second']:,} |")
    lines += ["", "| Learned rules in force | Kind | Decision | Requests a second, one thread |", "|---|---|---|---|"]
    for row in result["learned_rules"]:
        lines.append(f"| {row['learned_rules']:,} | {row['kind']} | {cell(row['decision'])} | {row['per_second']:,} |")
    lines += ["", "| Threads on one engine | Answered a second | Judged a second | Total | Not judged |",
              "|---|---|---|---|---|"]
    for row in result["threads"]:
        lines.append(f"| {row['threads']:,} | {row['per_second']:,} | {row.get('judged_per_second', row['per_second']):,} | "
                     f"{cell(row['total'])} | {row['not_judged']:,} of {row['requests']:,} |")
    lines += ["", "| Under attack | Total | Requests a second, one thread | Bytes stored per request |", "|---|---|---|---|"]
    for name, row in result["under_attack"].items():
        lines.append(f"| {first(name)} | {cell(row['total'])} | {row['per_second']:,} | {row['stored_bytes_per_request']:,} |")
    if "authz" in result:
        lines += ["", "| Over loopback | Connections | Reused | Requests a second | Round trip | Failed |",
                  "|---|---|---|---|---|---|"]
        for row in result["authz"]:
            lines.append(f"| {first(row['server'])} | {row['connections']} | {'yes' if row['reused'] else 'no'} | "
                         f"{row['per_second']:,} | {cell(row['total'])} | {row['failed']} |")
    if "edge" in result:
        data = result["edge"]
        settled = data["passed"] + data["refused"]
        lines += ["", f"With the edge in front: it settled {settled:,} checks itself and asked the engine about "
                      f"{data['asked']:,}.", "",
                  "| Over loopback | Connections | Reused | Requests a second | Round trip | Failed |", "|---|---|---|---|---|---|"]
        for row in data["rows"]:
            lines.append(f"| {first(row['server'])} | {row['connections']} | {'yes' if row['reused'] else 'no'} | "
                         f"{row['per_second']:,} | {cell(row['total'])} | {row['failed']} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--requests", type=int, default=20000, help="requests per case (default 20000)")
    parser.add_argument("--skip-authz", action="store_true", help="leave out the cases that open loopback sockets")
    parser.add_argument("--edge", default="", metavar="BINARY", help="also measure with this immunity-edge in front")
    parser.add_argument("--json", help="write the result as JSON")
    parser.add_argument("--markdown", help="write the tables as Markdown")
    args = parser.parse_args(argv)
    result = run(args.requests, args.skip_authz, args.edge)
    sys.stdout.write(markdown(result))
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.markdown:
        Path(args.markdown).write_text(markdown(result), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
