"""``immunity proxy`` with the edge as the proxy: one command, the same port, and the edge goes when the command goes."""

import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import edge_shim  # noqa: E402
import test_proxy_strict as strict  # noqa: E402

from dynamic_immunity import config as cfg  # noqa: E402
from dynamic_immunity import edge  # noqa: E402
from dynamic_immunity.engine import Engine  # noqa: E402

BINARY = edge_shim.BINARY
SOURCE = str(Path(__file__).resolve().parent.parent / "src")


class Application(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list = []

    def log_message(self, *args):
        pass

    def _serve(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        type(self).seen.append((self.command, self.path, body))
        payload = json.dumps({"path": self.path}).encode()
        self.send_response(200 if self.path.startswith(("/products", "/api")) else 404)     # it serves no decoy path
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = _serve


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_for(port, seconds=15.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def ask(port, method, target, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request(method, target, body=body, headers={"User-Agent": "Mozilla/5.0", "Host": "shop.test", **(headers or {})})
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, data


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheProxyCommand(unittest.TestCase):
    def setUp(self):
        Application.seen = []
        self.application = ThreadingHTTPServer(("127.0.0.1", 0), Application)
        self.application.daemon_threads = True
        threading.Thread(target=self.application.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.upstream = f"http://127.0.0.1:{self.application.server_address[1]}"
        self.directory = tempfile.TemporaryDirectory()
        self.home = Path(self.directory.name)
        self.config = cfg.init_home(self.home, {"server": {"tarpit_ms": 0}})
        self.env = {**os.environ, "PYTHONPATH": SOURCE, "IMMUNITY_EDGE": str(BINARY)}

    def tearDown(self):
        self.application.shutdown()
        self.application.server_close()
        self.directory.cleanup()

    def command(self, *options):
        return [sys.executable, "-m", "dynamic_immunity", "--home", str(self.home), "proxy", "--upstream", self.upstream,
                "--no-defender", *options]

    def test_the_edge_is_the_proxy_and_goes_when_the_command_goes(self):
        port = free_port()
        process = subprocess.Popen(self.command("--listen", f"127.0.0.1:{port}", "--engine", "edge"), env=self.env,
                                   stdout=subprocess.DEVNULL)
        try:
            self.assertTrue(wait_for(port))
            self.assertEqual(ask(port, "GET", "/products/42")[0], 200)
            status, _ = ask(port, "POST", "/api/notes", body=b'{"text": "hello"}', headers={"Content-Type": "application/json"})
            self.assertEqual(status, 200)
            self.assertEqual(ask(port, "GET", "/search?q=1%27%20union%20select%20password%20from%20users--")[0], 403)
            status, bait = ask(port, "GET", "/.env")
            self.assertIn(self.config["honeytokens"][0].encode(), bait)       # a decoy path the application does not serve
            # Before it starts, the command asks the application which decoy paths it really serves; then these two.
            reached = [seen for seen in Application.seen if seen[1].startswith(("/products", "/api"))]
            self.assertEqual(reached, [("GET", "/products/42", b""), ("POST", "/api/notes", b'{"text": "hello"}')])
            self.assertTrue((self.home / "edge" / "policy.json").is_file())
        finally:
            process.terminate()
            process.wait(timeout=10)
        time.sleep(0.3)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()

    def test_with_tls_on_either_side_this_process_is_the_proxy(self):
        refused = subprocess.run(self.command("--engine", "edge", "--cert", "x.pem", "--key", "x.key"), env=self.env,
                                 capture_output=True, text=True, timeout=60)
        self.assertEqual(refused.returncode, 2)
        self.assertIn("TLS", refused.stderr)
        self.upstream = "https://127.0.0.1:1"
        refused = subprocess.run(self.command("--engine", "edge"), env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(refused.returncode, 2)

    def test_the_python_proxy_when_asked_for(self):
        port = free_port()
        process = subprocess.Popen(self.command("--listen", f"127.0.0.1:{port}", "--engine", "python"), env=self.env,
                                   stdout=subprocess.PIPE, text=True)
        try:
            self.assertTrue(wait_for(port))
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            connection.request("GET", "/products/42", headers={"User-Agent": "Mozilla/5.0", "Host": "shop.test"})
            response = connection.getresponse()
            response.read()
            self.assertEqual(response.status, 200)
            connection.close()
        finally:
            process.terminate()
            said, _ = process.communicate(timeout=10)
        self.assertIn("Guarding", said)
        self.assertNotIn("edge", said)


class EdgeCase(strict.Case):
    """The cases of test_proxy_strict.py, with ``immunity-edge proxy`` where the Python proxy stood."""

    def setUp(self):
        strict.Application.seen = []
        self.application = strict.Quiet(("127.0.0.1", 0), strict.Application)
        behind = strict.start(self.application)
        self.directory = tempfile.TemporaryDirectory()
        home = Path(self.directory.name)
        cfg.init_home(home, {"server": {"tarpit_ms": 0, **self.overrides.get("server", {})}})
        self.engine = Engine(home)          # to read what the edge wrote down
        edge.write(edge.snapshot(self.engine), home / edge.DIR_NAME / edge.POLICY_NAME)
        self.port = free_port()
        self.process = subprocess.Popen([str(BINARY), "proxy", "--home", str(home), "--listen", f"127.0.0.1:{self.port}",
                                         "--upstream", f"http://127.0.0.1:{behind}"],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertTrue(wait_for(self.port))

    def tearDown(self):
        self.process.terminate()
        self.process.wait(timeout=10)
        self.engine.store.close()
        self.application.shutdown()
        self.application.server_close()
        self.directory.cleanup()


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeReadsARequestInOneWay(EdgeCase, strict.OneReading):
    pass


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeAfterAnUpgrade(EdgeCase, strict.AfterAnUpgrade):
    pass


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeAndAHeaderThatComesTwice(EdgeCase, strict.AHeaderThatComesTwice):
    pass


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeBehindAnotherProxy(EdgeCase, strict.BehindAnotherProxy):
    pass


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeAndAnAnswerCutShort(EdgeCase, strict.AnAnswerCutShort):
    pass


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeWithNobodyInFront(EdgeCase, strict.NobodyInFront):
    pass


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeAndWhatTheApplicationAnswers(EdgeCase, strict.WhatTheApplicationAnswers):
    pass


if __name__ == "__main__":
    unittest.main()
