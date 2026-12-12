"""What the edge's reverse proxy passes a second, beside the Python proxy, under the same load.

    cargo build --release --manifest-path edge/Cargo.toml
    cargo build --release --manifest-path benchmarks/loadgen/Cargo.toml
    PYTHONPATH=src python benchmarks/edge_proxy.py [--json FILE] [--markdown FILE] [--seconds 5]

Starts an application that answers every request with 200 and sixteen bytes (`immunity-loadgen
--serve`), puts `immunity-edge proxy` or `immunity proxy` in front of it, each on a home of its own,
and sends requests through the proxy over connections that stay open: a GET, or a POST with a JSON
body of 1,024 bytes. Every request names its client in `X-Forwarded-For`, which both homes trust;
the clients are known to the engine by the time counting starts, and there are enough of them that
none sends faster than a person does.

Three proxies:

  edge                    `immunity-edge proxy` as it starts: connections to the application are kept
  edge, new connections   the same with `--idle-upstream 0`, in front of an application that ends the
                          connection with each answer: a connection for every request, as the Python
                          proxy makes them
  python                  `immunity proxy` (`http_proxy.serve`), in front of that same application

The load generator and the application run on the same machine and take their share of the
processors, so the figures are a floor for the proxy under test, and they are figures for one
machine with made-up traffic.

On macOS a connection keeps its port for thirty seconds on the side that closes it first, and
there are 16,384 ports: a proxy that opens a connection for every request and is the first to
close it runs out of them after that many requests. That is why the application ends the
connection where there is one for every request, and why such a run is followed by a rest
(`--rest`): the connections of one run would otherwise be in the way of the next.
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

SETTINGS = {"server": {"tarpit_ms": 0, "trust_forwarded_for": True}}
PROXIES = {"edge": "`immunity-edge proxy`", "edge, new connections": "`immunity-edge proxy --idle-upstream 0`", "python": "`immunity proxy`"}
# The pool of clients and the warm-up, as in edge_engine.py: no client faster than 60 requests in 10
# seconds at the rate the proxy reaches, and long enough for every client to become known.
LOAD = {"edge": ["--clients", "50000", "--warmup", "12"], "edge, new connections": ["--clients", "50000", "--warmup", "12"],
        "python": ["--clients", "2000", "--warmup", "8"]}
PYTHON_PROXY = ("import sys; from pathlib import Path; from dynamic_immunity.engine import Engine; from dynamic_immunity.adapters import http_proxy; "
                "http_proxy.serve(Engine(Path(sys.argv[1])), ('127.0.0.1', int(sys.argv[2])), sys.argv[3])")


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


def stop(process: subprocess.Popen) -> None:
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()


def run(which: str, body: int, connections: int, seconds: int, new_addresses: bool = False) -> dict:
    """One load against one proxy, on a fresh home."""
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        cfg.init_home(home, SETTINGS)
        port, behind = free_port(), free_port()
        ending = which != "edge"
        application = subprocess.Popen([str(LOADGEN), "--serve", f"127.0.0.1:{behind}", *(["--close"] if ending else [])])
        if which == "python":
            command = [sys.executable, "-c", PYTHON_PROXY, str(home), str(port), f"http://127.0.0.1:{behind}"]
        else:
            engine = Engine(home)
            edge.write(edge.snapshot(engine), home / "edge" / "policy.json")
            engine.store.close()
            command = [str(EDGE), "proxy", "--home", str(home), "--listen", f"127.0.0.1:{port}", "--upstream", f"http://127.0.0.1:{behind}",
                       *(["--idle-upstream", "0"] if ending else [])]
        process = subprocess.Popen(command, env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_for(behind)
            wait_for(port)
            load = [] if new_addresses else LOAD[which]
            done = subprocess.run([str(LOADGEN), "--to", f"127.0.0.1:{port}", "--proxied", "--seconds", str(seconds), "--connections", str(connections),
                                   *(["--body", str(body)] if body else []), *load], capture_output=True, text=True, check=True)
            result = json.loads(done.stdout)
            if which != "python":
                with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
                    connection.sendall(b"GET immunity:edge HTTP/1.1\r\nConnection: close\r\n\r\n")
                    reply = b""
                    while chunk := connection.recv(65536):
                        reply += chunk
                result["counters"] = json.loads(reply.partition(b"\r\n\r\n")[2])
            return result
        finally:
            stop(process)
            stop(application)


def table(results: dict) -> str:
    lines = ["| Request | Connections | Proxy | Passed a second | p50 | p99 | Answered | Not 2xx | Failed |", "|---|---|---|---|---|---|---|---|---|"]
    for row in results["runs"]:
        lines.append(f"| {row['request']} | {row['connections']} | {PROXIES[row['proxy']]} | {row['per_second']:,.0f} | {row['p50_us'] / 1000:.2f} ms | "
                     f"{row['p99_us'] / 1000:.2f} ms | {row['answered']:,} | {row['refused'] + row['other']:,} | {row['failed']:,} |")
    if any(row["other"] for row in results["runs"]):
        lines += ["", "Not 2xx: 502 from the proxy where it found no port of this machine free for one more connection to the application. "
                      "A run with a connection for every request is bounded by that, not by the proxy; see the head of `benchmarks/edge_proxy.py`."]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seconds", type=int, default=5)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--markdown", type=Path)
    parser.add_argument("--only", help="run only this proxy: " + ", ".join(PROXIES))
    parser.add_argument("--connections", default="1,16,64")
    parser.add_argument("--rest", type=int, default=32, help="seconds of rest after a run with a connection for every request")
    args = parser.parse_args()
    for needed in (EDGE, LOADGEN):
        if not needed.exists():
            raise SystemExit(f"{needed} is not built")
    results = {"machine": f"{platform.system()} {platform.machine()}, {os.cpu_count()} cores", "python": platform.python_version(),
               "seconds": args.seconds, "runs": []}
    loads = [(request, body, int(connections), False) for request, body in (("GET", 0), ("POST, 1,024 bytes of JSON", 1024))
             for connections in args.connections.split(",")]
    loads += [("GET, every client new", 0, 64, True), ("POST, 1,024 bytes of JSON, every client new", 1024, 64, True)]
    for request, body, connections, new_addresses in loads:
        for which in PROXIES:
            if args.only and args.only != which:
                continue
            row = run(which, body, connections, args.seconds, new_addresses)
            row.update({"request": request, "proxy": which})
            results["runs"].append(row)
            print(f"{request}, {connections} connections, {which}: {row['per_second']:,.0f}/s, p50 {row['p50_us']} us, p99 {row['p99_us']} us, "
                  f"not 2xx {row['refused'] + row['other']}, failed {row['failed']}", flush=True)
            if which != "edge":
                time.sleep(args.rest)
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
