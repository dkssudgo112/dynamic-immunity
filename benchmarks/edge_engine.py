"""What the edge's own engine answers a second, beside the Python endpoint, under the same load.

    cargo build --release --manifest-path edge/Cargo.toml
    cargo build --release --manifest-path benchmarks/loadgen/Cargo.toml
    PYTHONPATH=src python benchmarks/edge_engine.py [--json FILE] [--markdown FILE] [--seconds 5]

Starts `immunity-edge check` and `immunity authz`, each on a home of its own, and puts the load of
benchmarks/loadgen on them: check requests in the shape nginx's `auth_request` gives them, over
connections that stay open. The load generator runs on the same machine and takes its share of the
processors, so the figures are a floor for the endpoint under test, and they are figures for one
machine with made-up traffic.

The scenarios:

  known clients       ordinary requests from clients the engine has a history of; nothing is written
  new addresses       every request from an address nobody has seen: every one is written down
  attacks             every request an attack from a new address: refused, and recorded
  ... many connections  the same with 1,024 connections, more than the engine judges at a time
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EDGE = ROOT / "edge" / "target" / "release" / "immunity-edge"
LOADGEN = ROOT / "benchmarks" / "loadgen" / "target" / "release" / "immunity-loadgen"

sys.path.insert(0, str(ROOT / "src"))
from dynamic_immunity import config as cfg  # noqa: E402
from dynamic_immunity import edge  # noqa: E402
from dynamic_immunity.engine import Engine  # noqa: E402

# name, loadgen options for the edge, loadgen options for the Python endpoint. The pool of clients is
# sized so that no client sends faster than a person does (60 requests in 10 seconds) at the rate
# the endpoint reaches; the warm-up is long enough for every client to become known.
SCENARIOS = [
    ("known clients, 8 connections", ["--connections", "8", "--clients", "50000", "--warmup", "20"],
     ["--connections", "8", "--clients", "2000", "--warmup", "8"]),
    ("known clients, 64 connections", ["--connections", "64", "--clients", "50000", "--warmup", "12"],
     ["--connections", "64", "--clients", "2000", "--warmup", "8"]),
    ("new addresses, 64 connections", ["--connections", "64"], ["--connections", "64"]),
    ("new addresses, 1,024 connections", ["--connections", "1024"], ["--connections", "1024"]),
    ("attacks from new addresses, 64 connections", ["--connections", "64", "--hostile", "100"],
     ["--connections", "64", "--hostile", "100"]),
    ("attacks from new addresses, 1,024 connections", ["--connections", "1024", "--hostile", "100"],
     ["--connections", "1024", "--hostile", "100"]),
]


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_for(port: int) -> None:
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    raise SystemExit(f"nothing listens on port {port}")


def run(which: str, options: list[str], seconds: int) -> dict:
    """One scenario against one endpoint, on a fresh home."""
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        cfg.init_home(home, {"server": {"tarpit_ms": 0}})
        port = free_port()
        if which == "edge":
            engine = Engine(home)
            edge.write(edge.snapshot(engine), home / "edge" / "policy.json")
            engine.store.close()
            command = [str(EDGE), "check", "--home", str(home), "--listen", f"127.0.0.1:{port}", "--max-connections", "4096"]
        else:
            command = [sys.executable, "-m", "dynamic_immunity", "--home", str(home), "authz", "--listen",
                       f"127.0.0.1:{port}", "--no-defender", "--engine", "python"]
        process = subprocess.Popen(command, env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_for(port)
            done = subprocess.run([str(LOADGEN), "--to", f"127.0.0.1:{port}", "--seconds", str(seconds), *options],
                                  capture_output=True, text=True, check=True)
            result = json.loads(done.stdout)
            if which == "edge":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
                    connection.sendall(b"GET /immunity/edge HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    reply = b""
                    while chunk := connection.recv(65536):
                        reply += chunk
                result["engine"] = json.loads(reply.partition(b"\r\n\r\n")[2])
            else:
                time.sleep(0.2)
                seen = Engine(home)
                result["engine"] = dict(seen.counters)      # this process's own; the endpoint's are not exposed
                result["engine"]["recorded_events"] = seen.store.count_events()
                seen.store.close()
            return result
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


def table(results: dict) -> str:
    lines = ["| Load | Endpoint | Answered a second | p50 | p99 | Passed | Refused | Not judged | Judged, not recorded |",
             "|---|---|---|---|---|---|---|---|---|"]
    for name, pair in results["scenarios"].items():
        for which, label in (("edge", "`immunity-edge check`"), ("python", "`immunity authz`")):
            row = pair.get(which)
            if not row:
                continue
            engine = row.get("engine", {})
            lines.append(f"| {name} | {label} | {row['per_second']:,.0f} | {row['p50_us'] / 1000:.2f} ms | "
                         f"{row['p99_us'] / 1000:.1f} ms | {row['passed']:,} | {row['refused']:,} | "
                         f"{engine.get('not_judged', '') if which == 'edge' else ''} | "
                         f"{engine.get('not_recorded', '') if which == 'edge' else ''} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seconds", type=int, default=5)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--markdown", type=Path)
    parser.add_argument("--only", help="run only the scenarios whose name contains this")
    parser.add_argument("--no-python", action="store_true", help="leave the Python endpoint out")
    args = parser.parse_args()
    for needed in (EDGE, LOADGEN):
        if not needed.exists():
            raise SystemExit(f"{needed} is not built")
    results = {"machine": f"{platform.system()} {platform.machine()}, {os.cpu_count()} cores",
               "python": platform.python_version(), "seconds": args.seconds, "scenarios": {}}
    for name, for_edge, for_python in SCENARIOS:
        if args.only and args.only not in name:
            continue
        pair = {"edge": run("edge", for_edge, args.seconds)}
        if not args.no_python:
            pair["python"] = run("python", for_python, args.seconds)
        results["scenarios"][name] = pair
        print(f"{name}: edge {pair['edge']['per_second']:,.0f}/s"
              + (f", python {pair['python']['per_second']:,.0f}/s" if "python" in pair else ""), flush=True)
    text = table(results)
    print()
    print(text)
    if args.json:
        args.json.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
