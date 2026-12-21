"""Local conformance at the reader and authorization transport boundaries."""
import json
import socket
import subprocess
from tempfile import TemporaryDirectory
import time
import unittest

from dynamic_immunity.events import http_event
from test_edge_reader import BINARY, tools, view


@unittest.skipUnless(BINARY.is_file(), "build the release edge first")
class EdgeBoundaries(unittest.TestCase):
    def test_value_and_comment_boundaries_are_identical(self):
        corpus = tools()
        requests = [dict(method="POST", target="/example?" + text, body=text.encode(), ip="fixture",
                         headers=[["Content-Type", "Application/X-Www-Form-Urlencoded"]])
                    for text in ("left=/*&item=marker&right=*/", "item=/*!marker*/",
                                 "item=/*M!100500 marker*/", "item=/**/marker", "item=" + "a"*16384)]
        rows = view([corpus.rust_input(r) for r in requests])
        self.assertEqual(rows, [corpus.python_line(r, http_event) for r in requests])
        for line in rows[:-1]:
            value = json.loads(line)["view"]
            self.assertTrue(all("marker" in value[key] for key in ("query", "target", "body")))

    def test_over_budget_authorization_head_gets_an_explicit_refusal(self):
        with TemporaryDirectory() as folder:
            with socket.socket() as reserve:
                reserve.bind(("localhost", 0))
                address = reserve.getsockname()
            endpoint = "%s:%d" % address
            child = subprocess.Popen([str(BINARY), "serve", "--dir", folder, "--listen", endpoint,
                                      "--engine", address[0] + ":1"], stderr=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    try:
                        client = socket.create_connection(address, timeout=2)
                        break
                    except OSError:
                        time.sleep(.03)
                else:
                    self.fail("local edge did not start")
                with client:
                    head = b"GET /check HTTP/1.1\r\nX-Test: "
                    client.sendall(head.ljust(65533, b"a") + b"\r\n\r\n")
                    with client.makefile("rb") as stream:
                        self.assertTrue(stream.readline().startswith(b"HTTP/1.1 403 "))
            finally:
                child.terminate()
                child.wait(timeout=5)
