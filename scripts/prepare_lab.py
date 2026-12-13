"""Compare two fresh installed HTTP proxies with the same approved local contracts and no live model calls."""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from field_service import NORMAL, RESTRICTED, TEAMS, ledger_contract
from vendor_lab import available_port

from dynamic_immunity import config
from dynamic_immunity.control.model import require


class App(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if urlsplit(self.path).path not in ("/orders", "/ledger"):
            self.send_error(404)
            return
        self.server.completed += 1
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


def trial(home, backend, seconds, prepared):
    rules = {"allow": ["GET " + path for path in NORMAL] + ["GET /orders?mode=weekly"],
             "deny": ["GET " + path + f"&batch={i}" for path in RESTRICTED for i in range(3)]}
    config.init_home(home, {"mode": "enforce", "learning": {"contracts": [rules, ledger_contract()],
                                                            "observe_seconds": seconds}})
    runtime = {"HOME": str(home), "TMPDIR": str(home), "PATH": os.path.dirname(sys.executable),
               "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": os.environ.get("PYTHONPATH", "")}
    cli = [sys.executable, "-m", "dynamic_immunity", "--home", str(home)]
    port = available_port()
    cmd = [*cli, "proxy", "--engine", "python", "--no-defender", "--listen", f"127.0.0.1:{port}",
           "--upstream", f"http://127.0.0.1:{backend.server_port}"]
    first = subprocess.run([*cmd, "--prepare", "0"], env=runtime, capture_output=True, check=False, timeout=15)
    require(first.returncode == 2 and json.loads(first.stdout)["stage"] == "observing")
    with socket.socket() as sock:
        require(sock.connect_ex(("127.0.0.1", port)) != 0)
    if prepared:
        cmd += ["--prepare", str(seconds + 70)]
    start = time.monotonic()
    with subprocess.Popen(cmd, env=runtime, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as proc:
        try:
            while True:
                require(proc.poll() is None and time.monotonic() - start < seconds + 90,
                        "proxy did not reach readiness")
                with socket.socket() as ready:
                    if ready.connect_ex(("127.0.0.1", port)) == 0:
                        break
                time.sleep(.2)
            elapsed = time.monotonic() - start
            before = backend.completed
            normal = denied = 0
            for index, team in enumerate(TEAMS[:4]):
                allowed = (*NORMAL, f"/ledger?team={team}&view=brief")
                restricted = (*RESTRICTED, f"/ledger?team={team}&view={team}")
                for i, path in enumerate(allowed + restricted):
                    with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as conn:
                        conn.request("GET", path + f"&batch={1000 + index}")
                        with conn.getresponse() as resp:
                            body = resp.read(8192)
                            if i < len(allowed):
                                require(resp.status == 200 and body == b"ok")
                                normal += 1
                            else:
                                require(resp.status in (200, 403))
                                denied += int(resp.status == 403)
            delivered = backend.completed - before
            require(delivered == 28 - denied)
            return {"normal_allowed": normal, "restricted_denied": denied, "restricted_total": 12,
                    "backend_deliveries": delivered, "startup_seconds": round(elapsed, 2)}
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


def exercise(root, seconds):
    with ThreadingHTTPServer(("127.0.0.1", 0), App) as server:
        server.completed = 0
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cold = trial(root / "initial", server, seconds, False)
            warm = trial(root / "prepared", server, seconds, True)
            require(not cold["restricted_denied"] and warm["restricted_denied"] == 12)
            return {"scope": "loopback Python HTTP proxy and service, synthetic contracts, fresh state per arm",
                    "observation_seconds": seconds, "unready_listener_refused": True,
                    "start_during_observation": cold, "wait_for_checks": warm}
        finally:
            server.shutdown()
            thread.join(timeout=3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observe", type=int, default=75)
    args = parser.parse_args()
    require(1 <= args.observe <= 600)
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(exercise(Path(directory), args.observe), indent=2, sort_keys=True))
