"""Exercise the real loopback proxy with one new connection per ordinary report.

On macOS or Linux run inside a subshell with a small soft descriptor limit:
    (ulimit -n 256 && PYTHONPATH=src python benchmarks/service_connections.py)
"""
from __future__ import annotations

import gc
import http.client
import json
import os
import tempfile
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from dynamic_immunity import config
from dynamic_immunity.adapters.http_proxy import make_server
from dynamic_immunity.engine import Engine


def descriptors():
    if os.name != "posix":
        return None
    total = 0
    for fd in range(256):
        try:
            os.fstat(fd)
        except OSError:
            continue
        total += 1
    return total


def main():
    class App(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config.init_home(home, {"server": {"trust_forwarded_for": True}})
        engine = Engine(home)
        backend = ThreadingHTTPServer(("127.0.0.1", 0), App)
        proxy = make_server(engine, ("127.0.0.1", 0), f"http://127.0.0.1:{backend.server_port}")
        for server in (backend, proxy):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        count = 0
        samples = [descriptors()]
        enabled = gc.isenabled()
        gc.disable()
        try:
            for i in range(2048):
                with closing(http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=5)) as conn:
                    conn.request("GET", "/orders?view=weekly", headers={
                        "Connection": "close", "User-Agent": "Mozilla/5.0 Firefox/140.0",
                        "X-Forwarded-For": f"192.0.2.{i % 200 + 1}"})
                    response = conn.getresponse()
                    if response.status != 200 or response.read() != b"ok":
                        raise RuntimeError(f"incorrect delivery after {count} successes, HTTP {response.status}, "
                                           f"{descriptors()} descriptors open below 256")
                    count += 1
                if count % 256 == 0:
                    time.sleep(0.05)
                    samples.append(descriptors())
            if samples[0] is not None and samples[-1] > samples[0] + 5:
                raise RuntimeError("descriptor growth after request completion")
            print(json.dumps({"deliveries": count, "gc_enabled": gc.isenabled(),
                              "sample_interval": 256, "open_descriptors_below_256": samples}))
        finally:
            if enabled:
                gc.enable()
            for server in (backend, proxy):
                server.shutdown()
                server.server_close()
            engine.store.close()


if __name__ == "__main__":
    main()
