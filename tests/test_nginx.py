"""The authorization endpoint behind a real nginx, with the configuration the documentation gives.

Needs an nginx with the ``auth_request`` module: the one on the path, or the one ``IMMUNITY_NGINX``
names. Skipped without it. The only change to the documented snippet is where the client's address
comes from: a header of the test's, so that one machine can stand for many clients.
"""

import http.server
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from dynamic_immunity import config as cfg
from dynamic_immunity.adapters import authz

NGINX = os.environ.get("IMMUNITY_NGINX") or shutil.which("nginx")
EDGE = Path(__file__).resolve().parent.parent / "edge" / "target" / "release" / "immunity-edge"
SOURCE = Path(__file__).resolve().parent.parent / "src"
ATTACK = "/search?q=1%27%20union%20select%20password%20from%20users--"


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_for(port, seconds=10.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"nothing listens on port {port}")


class Application(http.server.BaseHTTPRequestHandler):
    """The server behind the guard. It remembers what reached it."""
    protocol_version = "HTTP/1.1"
    seen = []

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        Application.seen.append(self.path)
        body = b"the application\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


@unittest.skipUnless(NGINX, "needs nginx with auth_request (IMMUNITY_NGINX names it)")
class BehindNginx(unittest.TestCase):
    """``immunity authz`` behind nginx."""

    @classmethod
    def guard(cls, home, port):
        """The command that starts the endpoint under test."""
        return [sys.executable, "-m", "dynamic_immunity", "--home", str(home), "authz", "--listen",
                f"127.0.0.1:{port}", "--no-defender", "--engine", "python"]

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        root = Path(cls.directory.name)
        cls.home = root / "home"
        cls.config = cfg.init_home(cls.home)
        cls.prepare()
        cls.application = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Application)
        threading.Thread(target=cls.application.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        cls.addClassCleanup(cls.application.server_close)
        cls.addClassCleanup(cls.application.shutdown)
        cls.guard_port, cls.port = free_port(), free_port()
        environment = {**os.environ, "PYTHONPATH": str(SOURCE)}
        cls.guard_process = subprocess.Popen(cls.guard(cls.home, cls.guard_port), env=environment,
                                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.addClassCleanup(cls.stop, cls.guard_process)
        wait_for(cls.guard_port)

        snippet = authz.NGINX_SNIPPET.replace("127.0.0.1:9191", f"127.0.0.1:{cls.guard_port}")
        http_part, _, server_part = snippet.partition("# Inside the server block")
        server_part = "# Inside the server block" + server_part
        application = f"127.0.0.1:{cls.application.server_address[1]}"
        for name in ("logs", "tmp"):
            (root / name).mkdir()
        (root / "nginx.conf").write_text(
            "worker_processes 1;\nerror_log logs/error.log;\npid nginx.pid;\nevents { worker_connections 256; }\n"
            "http {\n    access_log off;\n    client_body_temp_path tmp/body;\n    proxy_temp_path tmp/proxy;\n"
            "    fastcgi_temp_path tmp/fastcgi;\n    uwsgi_temp_path tmp/uwsgi;\n    scgi_temp_path tmp/scgi;\n"
            + http_part
            + f"    server {{\n        listen 127.0.0.1:{cls.port};\n"
            + server_part.replace("your_upstream", application).replace("$remote_addr", "$http_x_test_client")
            + "    }\n}\n", encoding="utf-8")
        cls.nginx = subprocess.Popen([NGINX, "-p", str(root), "-c", "nginx.conf", "-g", "daemon off;"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        cls.addClassCleanup(cls.stop, cls.nginx)
        try:
            wait_for(cls.port)
        except RuntimeError:
            cls.nginx.terminate()
            raise unittest.SkipTest("this nginx does not take the documented configuration: "
                                    + cls.nginx.stderr.read().decode("utf-8", "replace")[:400])

    @classmethod
    def prepare(cls):
        """What the endpoint needs before it starts, beyond the home directory."""

    @staticmethod
    def stop(process):
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()

    def setUp(self):
        Application.seen.clear()
        BehindNginx.clients = getattr(BehindNginx, "clients", 0) + 1
        self.client = f"198.51.100.{BehindNginx.clients}"       # nothing an earlier test did is held against it

    def send(self, target, client=None, extra=(), method="GET"):
        """One request through nginx. Returns (status, body)."""
        lines = [f"{method} {target} HTTP/1.1", "Host: shop.test", f"X-Test-Client: {client or self.client}",
                 "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", "Accept: text/html", "Connection: close",
                 *extra]
        with socket.create_connection(("127.0.0.1", self.port), timeout=15) as connection:
            connection.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            data = b""
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        return int(head.split(b" ", 2)[1]), body

    def test_an_ordinary_request_reaches_the_application(self):
        status, body = self.send("/products/42?page=2")
        self.assertEqual((status, body), (200, b"the application\n"))
        self.assertEqual(Application.seen, ["/products/42?page=2"])

    def test_an_attack_is_refused_and_never_reaches_the_application(self):
        self.assertEqual(self.send(ATTACK)[0], 403)
        self.assertEqual(Application.seen, [])

    def test_a_decoy_path_is_answered_with_bait(self):
        status, body = self.send("/.env")
        self.assertEqual(status, 200)
        self.assertIn(f"DB_PASSWORD={self.config['honeytokens'][0]}".encode(), body)
        self.assertEqual(Application.seen, [])

    def test_a_client_that_was_blocked_stays_out(self):
        for _ in range(4):
            self.send(ATTACK)
        self.assertEqual(self.send("/products/42")[0], 403)
        self.assertEqual(Application.seen, [])
        self.assertEqual(self.send("/products/42", client="198.51.100.250")[0], 200)

    def test_a_character_reference_too_long_for_python_does_not_open_the_door(self):
        self.assertEqual(self.send(ATTACK + "&y=%26%23" + "9" * 4301 + ";")[0], 403)
        self.assertEqual(Application.seen, [])

    def test_a_hundred_headers_do_not_open_the_door(self):
        extra = [f"X-Padding-{n}: {n}" for n in range(110)]
        self.assertEqual(self.send(ATTACK, extra=extra)[0], 403)
        self.assertEqual(Application.seen, [])

    def test_an_absolute_address_that_cannot_be_split_does_not_open_the_door(self):
        status, _ = self.send("http://[" + ATTACK)
        self.assertIn(status, (400, 403))
        self.assertEqual(Application.seen, [])

    def test_many_requests_in_a_row(self):
        for n in range(200):
            self.assertEqual(self.send(f"/products/{n}", client=f"203.0.{n % 200}.9")[0], 200)
        self.assertEqual(len(Application.seen), 200)


@unittest.skipUnless(NGINX and EDGE.exists(), "needs nginx and the built edge")
class EdgeBehindNginx(BehindNginx):
    """``immunity-edge check``, the edge that judges by itself, in the same place."""

    @classmethod
    def prepare(cls):
        from dynamic_immunity import edge
        from dynamic_immunity.engine import Engine
        engine = Engine(cls.home)
        try:
            edge.write(edge.snapshot(engine), cls.home / "edge" / "policy.json")
        finally:
            engine.store.close()

    @classmethod
    def guard(cls, home, port):
        return [str(EDGE), "check", "--home", str(home), "--listen", f"127.0.0.1:{port}"]


if __name__ == "__main__":
    unittest.main()
