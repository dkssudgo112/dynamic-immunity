"""`immunity-edge check` beside `immunity authz`: the same checks, one after another, to both.

Each endpoint has a home of its own, prepared alike. The checks are the requests of
test_edge_conformance (ordinary traffic, attacks and their respellings, decoy paths, odd clients) in
the shape nginx's ``auth_request`` gives them, sent in the same order to both over one connection
each. Every answer must be the same, and afterwards the two stores must tell the same story: the
same clients blocked, the same number of recorded events and incidents.

The two run by the clock, a few microseconds apart, so danger is compared to within what it loses
in a second, not to the last digit; tests/test_edge_engine.py compares the engines to the digit,
with a scripted clock.
"""

import http.client
import os
import json
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_edge_conformance as conformance  # noqa: E402

from dynamic_immunity import config as cfg  # noqa: E402
from dynamic_immunity import edge, notify  # noqa: E402
from dynamic_immunity.adapters import authz  # noqa: E402
from dynamic_immunity.engine import Engine  # noqa: E402

BINARY = conformance.BINARY
SETTINGS = {"server": {"tarpit_ms": 0}}        # a quarantined client is answered at once: the test is not about waiting


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeAnswersAsTheEngineDoes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        root = Path(cls.directory.name)
        cls.homes = {"python": root / "python", "edge": root / "edge"}
        tokens = None
        for home in cls.homes.values():
            config = cfg.init_home(home, {**SETTINGS, **({"honeytokens": tokens} if tokens else {})})
            tokens = config["honeytokens"]         # the same decoy credentials in both
        cls.engine = Engine(cls.homes["python"])
        cls.addClassCleanup(cls.engine.store.close)
        cls.server = authz.make_server(cls.engine, ("127.0.0.1", 0))
        threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)

        cls.beside = Engine(cls.homes["edge"])      # the control plane of the edge's home: publishes, and checks it
        cls.addClassCleanup(cls.beside.store.close)
        edge.write(edge.snapshot(cls.beside), cls.homes["edge"] / "edge" / "policy.json")
        cls.port = free_port()
        cls.process = subprocess.Popen([str(BINARY), "check", "--home", str(cls.homes["edge"]), "--listen",
                                        f"127.0.0.1:{cls.port}", "--shadow", "1"], stderr=subprocess.DEVNULL)
        cls.addClassCleanup(cls.stop)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.05)
        cls.requests, cls.kinds = conformance.requests()
        cls.answers = {"python": cls.ask(cls.server.server_address[1]), "edge": cls.ask(cls.port)}

    @classmethod
    def stop(cls):
        cls.process.terminate()
        try:
            cls.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.process.kill()

    @classmethod
    def ask(cls, port):
        """Send every check, in order, and return (status, action) for each."""
        answers = []
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        for request in cls.requests:
            headers = {"X-Original-URI": request["target"], "X-Original-Method": request["method"], "X-Real-IP": request["ip"]}
            for name, value in request["headers"]:
                headers[name] = value
            try:
                connection.putrequest("GET", "/check", skip_host=True, skip_accept_encoding=True)
                for name, value in headers.items():
                    connection.putheader(name, value.encode("latin-1"))
                connection.endheaders()
                response = connection.getresponse()
                response.read()
                answers.append((response.status, response.getheader("X-Immunity-Action")))
            except (OSError, http.client.HTTPException, ValueError) as exc:
                answers.append((type(exc).__name__, None))
                connection.close()
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        connection.close()
        return answers

    def test_every_check_gets_the_same_answer(self):
        different = [(index, self.kinds[index], self.requests[index]["target"][:80], ours, theirs)
                     for index, (ours, theirs) in enumerate(zip(self.answers["python"], self.answers["edge"])) if ours != theirs]
        self.assertEqual(different[:5], [])
        self.assertEqual(len(self.answers["python"]), len(self.requests))

    def test_the_checks_were_of_every_kind(self):
        answers = self.answers["edge"]
        self.assertGreater(sum(1 for answer in answers if answer == (204, "allow")), 2000)
        self.assertGreater(sum(1 for answer in answers if answer == (403, "deny")), 1000)
        self.assertGreater(sum(1 for answer in answers if answer == (403, "decoy")), 0)

    def test_the_two_stores_tell_the_same_story(self):
        time.sleep(0.2)
        there = Engine(self.homes["edge"])
        try:
            now = time.time()
            for store in (self.engine.store, there.store):
                self.assertGreater(store.count_events(), 1000)
            self.assertEqual(self.engine.store.count_events(), there.store.count_events())
            self.assertEqual(self.engine.store.count_events(flagged=1), there.store.count_events(flagged=1))
            self.assertEqual(len(self.engine.store.incidents(limit=100000)), len(there.store.incidents(limit=100000)))
            ours = {state["key"]: state for state in self.engine.store.principals(limit=100000)}
            theirs = {state["key"]: state for state in there.store.principals(limit=100000)}
            self.assertEqual(sorted(ours), sorted(theirs))
            for key, state in ours.items():
                other = theirs[key]
                self.assertEqual((state["blocked_until"] > now, state["offenses"]), (other["blocked_until"] > now, other["offenses"]), key)
                self.assertAlmostEqual(state["danger"], other["danger"], delta=0.5, msg=key)
        finally:
            there.store.close()

    def test_the_engine_reads_what_the_edge_wrote_down_and_agrees(self):
        """Every judged request went to shadow.jsonl; the Python engine reads each and compares."""
        time.sleep(0.2)
        result = edge.verify(self.beside, self.homes["edge"] / "edge" / "shadow.jsonl")
        self.assertGreater(result["checked"], 40)
        self.assertEqual((result["view"], result["rules"]), (0, 0), notify.recent(self.homes["edge"])[-1:])
        self.assertEqual(result["lines"], result["checked"])


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class OneCommand(unittest.TestCase):
    """``immunity authz --engine edge``: the same command, the same port, the edge judging."""

    def test_the_edge_judges_and_goes_when_the_command_goes(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            cfg.init_home(home, SETTINGS)
            port = free_port()
            source = str(Path(__file__).resolve().parent.parent / "src")
            process = subprocess.Popen(
                [sys.executable, "-m", "dynamic_immunity", "--home", str(home), "authz", "--listen", f"127.0.0.1:{port}",
                 "--engine", "edge", "--no-defender"],
                env={**os.environ, "PYTHONPATH": source, "IMMUNITY_EDGE": str(BINARY)}, stdout=subprocess.DEVNULL)
            try:
                deadline = time.time() + 15
                while time.time() < deadline:
                    try:
                        socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                        break
                    except OSError:
                        time.sleep(0.05)
                answers = []
                for target in ("/products/42", "/search?q=1%27%20union%20select%20password%20from%20users--"):
                    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    connection.request("GET", "/check", headers={"X-Original-URI": target, "X-Original-Method": "GET",
                                                                 "X-Real-IP": "203.0.113.77", "User-Agent": "Mozilla/5.0"})
                    response = connection.getresponse()
                    response.read()
                    answers.append((response.status, response.getheader("X-Immunity-Action")))
                    connection.close()
                self.assertEqual(answers, [(204, "allow"), (403, "deny")])
                self.assertTrue((home / "edge" / "policy.json").is_file())
            finally:
                process.terminate()
                process.wait(timeout=10)
            time.sleep(0.3)
            with self.assertRaises(OSError):        # the edge went with the command that started it
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()


if __name__ == "__main__":
    unittest.main()
