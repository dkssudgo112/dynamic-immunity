"""Security review of ``immunity-edge proxy`` and ``immunity-edge check``.

Each test asserts the behaviour that *should* hold, so a test that fails marks a live defect. The
reproductions were confirmed on the wire against the built binary; where a reference is needed it is
the Python endpoint the edge is meant to stand in for (``adapters/authz.py``), which is the contract
``docs/edge.md`` says the edge is held to.

Findings exercised here:

1. ``check`` reads only one value of a header that comes more than once (the last), while the
   Python authz endpoint joins every line (``adapters/common.combined``). A judged value placed in
   any line but the last of a duplicated header -- a scanner ``User-Agent``, a decoy credential in a
   duplicated ``Authorization`` or ``Cookie`` -- is invisible to the edge and allowed (204), though
   the engine refuses it (403). nginx's ``auth_request`` forwards the client's duplicated header
   lines to the endpoint, so this is reachable from a client of the front proxy. Root cause:
   ``front.rs::original`` does not apply ``combined`` before the reader, and the reader
   (``reader.rs::lowered_headers``) keeps a name's last value.

The proxy's own request path combines duplicate headers (``proxy.rs::fields``) and is not affected;
``tests/test_proxy_strict.py`` already covers it for the Python proxy and the edge proxy.
"""

import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from dynamic_immunity import config as cfg  # noqa: E402
from dynamic_immunity import edge  # noqa: E402
from dynamic_immunity.engine import Engine  # noqa: E402
from dynamic_immunity.adapters import authz  # noqa: E402

BINARY = Path(os.environ.get("IMMUNITY_EDGE") or
              Path(__file__).resolve().parent.parent / "edge" / "target" / "release" / "immunity-edge")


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


def talk(port, sent, wait=4.0):
    with socket.create_connection(("127.0.0.1", port), timeout=wait) as client:
        client.sendall(sent.encode("latin-1") if isinstance(sent, str) else sent)
        got = b""
        try:
            while True:
                data = client.recv(65536)
                if not data:
                    break
                got += data
        except (socket.timeout, OSError):
            pass
    return got


def status_of(answer):
    line = answer.split(b"\r\n", 1)[0]
    parts = line.split(b" ")
    return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class CheckReadsEveryLineOfADuplicatedHeader(unittest.TestCase):
    """A payload in any but the last line of a duplicated judged header must not slip through check.

    The Python authz endpoint joins the lines (``combined``) and refuses these; the edge must answer
    the same. Each case uses a fresh client address so one refusal's reputation cannot mask the next.
    """

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        root = Path(cls.directory.name)
        # Two homes prepared alike, with the same decoy credentials: the Python reference on one,
        # the edge on the other, so neither escalates the other's store.
        cls.config = cfg.init_home(root / "ref", {"server": {"tarpit_ms": 0}})
        tokens = cls.config["honeytokens"]
        cfg.init_home(root / "edge", {"server": {"tarpit_ms": 0}, "honeytokens": tokens})
        cls.token = tokens[0]

        cls.ref_engine = Engine(root / "ref")
        cls.addClassCleanup(cls.ref_engine.store.close)
        cls.ref = authz.make_server(cls.ref_engine, ("127.0.0.1", 0))
        cls.ref_port = cls.ref.server_address[1]
        threading.Thread(target=cls.ref.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        cls.addClassCleanup(cls.ref.server_close)
        cls.addClassCleanup(cls.ref.shutdown)

        beside = Engine(root / "edge")
        edge.write(edge.snapshot(beside), root / "edge" / "edge" / "policy.json")
        beside.store.close()
        cls.port = free_port()
        cls.process = subprocess.Popen(
            [str(BINARY), "check", "--home", str(root / "edge"), "--listen", f"127.0.0.1:{cls.port}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.addClassCleanup(cls.stop)
        if not wait_for(cls.port):
            raise unittest.SkipTest("the edge did not start")

    @classmethod
    def stop(cls):
        cls.process.terminate()
        try:
            cls.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            cls.process.kill()

    _n = iter(range(1, 250))

    def _check(self, port, header_lines):
        n = next(self._n)
        head = (f"GET /check HTTP/1.1\r\nHost: guard\r\n"
                f"X-Original-URI: /api/me\r\nX-Original-Method: GET\r\nX-Real-IP: 198.51.100.{n}\r\n"
                + "".join(header_lines) + "Connection: close\r\n\r\n")
        return status_of(talk(port, head))

    def test_reference_refuses_each_payload(self):
        # The contract: the Python authz endpoint refuses all of these.
        self.assertEqual(self._check(self.ref_port, ["User-Agent: sqlmap/1.8\r\n"]), 403)
        self.assertEqual(self._check(self.ref_port, ["User-Agent: sqlmap/1.8\r\n", "User-Agent: Mozilla/5.0\r\n"]), 403)
        self.assertEqual(self._check(self.ref_port, [f"Authorization: Bearer {self.token}\r\n", "authorization: Bearer x\r\n"]), 403)
        self.assertEqual(self._check(self.ref_port, [f"Cookie: s={self.token}\r\n", "cookie: s=x\r\n"]), 403)

    def test_single_scanner_user_agent_is_refused(self):
        # Control: one line, no duplication -- the edge already refuses this today.
        self.assertEqual(self._check(self.port, ["User-Agent: sqlmap/1.8\r\n"]), 403)

    def test_scanner_in_a_non_last_user_agent_is_refused(self):
        self.assertEqual(self._check(self.port, ["User-Agent: sqlmap/1.8\r\n", "User-Agent: Mozilla/5.0\r\n"]), 403)

    def test_decoy_credential_in_a_non_last_authorization_is_refused(self):
        self.assertEqual(self._check(self.port, [f"Authorization: Bearer {self.token}\r\n", "authorization: Bearer x\r\n"]), 403)

    def test_decoy_credential_in_a_non_last_cookie_is_refused(self):
        self.assertEqual(self._check(self.port, [f"Cookie: s={self.token}\r\n", "cookie: s=x\r\n"]), 403)


if __name__ == "__main__":
    unittest.main()
