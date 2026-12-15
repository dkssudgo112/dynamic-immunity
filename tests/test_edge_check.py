"""`immunity-edge check` beside `immunity authz`: the same checks, one after another, to both.

Each endpoint has a home of its own, prepared alike. The checks are the requests of
test_edge_conformance (ordinary traffic, attacks and their respellings, decoy paths, odd clients) in
the shape nginx's ``auth_request`` gives them, sent in the same order to both over one connection
each. Every answer must be the same, and afterwards the two stores must tell the same story: the
same clients blocked, the same number of recorded events and incidents.

After them come checks those requests do not have: a header that comes twice, in one spelling and
in two, and the client's address in every shape a front proxy sends it in (``X-Real-IP``, one
``X-Forwarded-For`` or several, with addresses before the proxy's own that the client wrote). A
second pair of homes says that two proxies stand in front (``server.forwarded_hops``).

The two run by the clock, a few microseconds apart, so danger is compared to within what it loses
in a second, not to the last digit; tests/test_edge_engine.py compares the engines to the digit,
with a scripted clock.
"""

import http.client
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import ClassVar

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_edge_conformance as conformance

from dynamic_immunity import config as cfg
from dynamic_immunity import edge, notify
from dynamic_immunity.adapters import authz
from dynamic_immunity.engine import Engine

BINARY = conformance.BINARY
# A quarantined client is answered at once, and a record is waited for however slow the machine: the
# test is about what the two decide and write down, not about what either leaves out for want of time.
SETTINGS = {"server": {"tarpit_ms": 0, "max_wait_ms": 5000}}
AGENT = ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0")
ATTACK = "/search?q=1'+union+select+username,password+from+users--"


def as_nginx(target, ip, *more):
    """A check as nginx's ``auth_request`` sends it, with every header line as it is given here."""
    return {"target": target, "method": "GET", "ip": ip, "headers": [],
            "lines": [("X-Original-URI", target), ("X-Original-Method", "GET"), ("X-Real-IP", ip), AGENT, *more]}


def as_traefik(target, *forwarded, more=()):
    """A check as Traefik's forwardAuth sends it: the address is what ``X-Forwarded-For`` says."""
    return {"target": target, "method": "GET", "ip": "", "headers": [],
            "lines": [("X-Forwarded-Uri", target), ("X-Forwarded-Method", "GET"), *(("X-Forwarded-For", line) for line in forwarded), AGENT, *more]}


def more_checks(tokens):
    """A header that comes twice, and the address of the client in every shape."""
    return [
        # A decoy credential is found in whichever line it stands.
        as_nginx("/api/me", "192.0.2.201", ("Authorization", f"Bearer {tokens[0]}"), ("Authorization", "Bearer nothing")),
        as_nginx("/api/me", "192.0.2.202", ("Authorization", "Bearer nothing"), ("authorization", f"Bearer {tokens[0]}")),
        as_nginx("/products/1", "192.0.2.203", ("Cookie", "a=1"), ("Cookie", "b=2"), ("X-Tag", "one"), ("x-tag", "two"), ("Accept", "a"), ("Accept", "")),
        # The host the proxy forwards, whatever spellings the check's own has; and two spellings of it without one.
        as_nginx("/products/2", "192.0.2.204", ("Host", "shop.test"), ("host", "other.test"), ("X-Forwarded-Host", "real.test")),
        as_nginx("/products/3", "192.0.2.205", ("Host", "shop.test"), ("HOST", "other.test")),
        # The last address of X-Forwarded-For is the one the proxy added. What stands before it came with the request.
        as_traefik("/products/4", "192.0.2.206"),
        as_traefik("/products/5", "198.18.0.1, 192.0.2.207"),
        as_traefik("/products/6", "198.18.0.2", "192.0.2.208"),
        as_traefik("/products/7", "  198.18.0.3 ,192.0.2.209  "),
        as_traefik("/products/8", "192.0.2.210, "),          # nothing where it should stand: whoever sent the check
        as_traefik("/products/9", ","),
        as_traefik("/products/10", ""),
        as_traefik("/products/11"),
        as_traefik(ATTACK, "192.0.2.211, 192.0.2.212"),       # held against the last, not against the one it names
        as_nginx("/products/12", "", ("X-Forwarded-For", "198.18.0.4, 192.0.2.213")),      # an empty X-Real-IP counts as none
        as_nginx("/products/13", "192.0.2.214", ("X-Forwarded-For", "198.18.0.5")),        # the address the proxy set comes first
    ]


def behind_two(tokens):
    """Checks to a guard with two proxies in front that each add an address: the client's is the second from the end."""
    return [
        as_traefik("/a/1", "198.18.0.1, 192.0.2.231, 10.0.0.2"),
        as_traefik("/a/2", "192.0.2.232, 10.0.0.2"),
        as_traefik("/a/3", "192.0.2.233"),                    # fewer than there should be: the first there is
        as_traefik("/a/4", "192.0.2.234", "10.0.0.2"),        # in two lines
        as_traefik("/a/5", ", 10.0.0.2"),                     # nothing where it should stand: whoever sent the check
        as_traefik("/a/6"),
        *(as_traefik(f"{ATTACK}&n={index}", f"198.18.0.{index}, 192.0.2.235, 10.0.0.2") for index in range(4)),
        as_traefik("/a/7", "198.18.0.9, 192.0.2.235, 10.0.0.2"),          # blocked by then, whatever it says came before it
        as_traefik("/a/8", "192.0.2.235, 10.0.0.3, 10.0.0.2"),            # another client, which named the blocked one
        as_nginx("/a/9", "192.0.2.236", ("X-Forwarded-For", "198.18.0.7, 198.18.0.8, 10.0.0.2")),        # the address the proxy set comes first
        as_traefik("/api/me", "192.0.2.237, 10.0.0.2", more=[("Authorization", f"Bearer {tokens[0]}"), ("authorization", "Bearer x")]),
    ]


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def settle(ours, theirs, seconds=10.0):
    """Give both stores a moment: what is recorded about a request may be written just after it was
    answered, and on a slow machine a fixed wait is too short. Returns when the two hold as many
    events, or when the time is up and the comparison is left to say what differs."""
    deadline = time.time() + seconds
    while time.time() < deadline and ours.count_events() != theirs.count_events():
        time.sleep(0.05)


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeAnswersAsTheEngineDoes(unittest.TestCase):
    # The HTTP runs are sequential and do not share a clock. A slower run
    # can cross more blocked-client recheck intervals than a faster run.
    # Compare all records here. test_edge_engine covers timed sampling
    # with a shared, scripted clock.
    settings: ClassVar[dict] = {"server": {**SETTINGS["server"], "blocked_recheck_seconds": 0}}
    events_at_least, shadow_lines_at_least = 1000, 40

    @classmethod
    def checks(cls, tokens):
        """The checks, in order, and what each is there for."""
        requests, kinds = conformance.requests()
        more = more_checks(tokens)
        return requests + more, kinds + ["more"] * len(more)

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        root = Path(cls.directory.name)
        cls.homes = {"python": root / "python", "edge": root / "edge"}
        tokens = None
        for home in cls.homes.values():
            config = cfg.init_home(home, {**cls.settings, **({"honeytokens": tokens} if tokens else {})})
            tokens = config["honeytokens"]         # the same decoy credentials in both
        cls.tokens = tokens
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
        cls.requests, cls.kinds = cls.checks(tokens)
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
                # Every line as it is given, where a check says which lines it has: a name may come twice.
                for name, value in request.get("lines") or headers.items():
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

    def test_a_header_that_comes_twice_and_the_address_in_every_shape(self):
        """What the edge made of the checks that came after the others, by itself."""
        answers = [answer for answer, kind in zip(self.answers["edge"], self.kinds) if kind == "more"]
        allowed, denied = (204, "allow"), (403, "deny")
        self.assertEqual(answers, [denied, denied, allowed, allowed, allowed] + [allowed] * 8 + [denied, allowed, allowed])
        time.sleep(0.2)
        there = Engine(self.homes["edge"])
        try:
            for engine in (self.engine, there):
                # The client is the last address of X-Forwarded-For, or the one the proxy set.
                for known in ("192.0.2.206", "192.0.2.207", "192.0.2.208", "192.0.2.209", "192.0.2.212", "192.0.2.213", "192.0.2.214", "127.0.0.1"):
                    self.assertGreater(engine.store.principal(f"ip:{known}")["hits"], 0, known)
                # What the client wrote before it is nobody, and so is nothing at all.
                for nobody in ("198.18.0.1", "198.18.0.2", "198.18.0.3", "198.18.0.4", "198.18.0.5", "192.0.2.210", "192.0.2.211", ""):
                    self.assertEqual(engine.store.principal(f"ip:{nobody}")["hits"], 0, nobody)
                self.assertEqual(engine.store.principal("ip:127.0.0.1")["hits"], 4)        # the four checks that named no address
                self.assertGreater(engine.store.principal("ip:192.0.2.212")["danger"], 0)
                self.assertEqual(engine.stage_of(engine.store.principal("ip:192.0.2.201")), "blocked")
                self.assertEqual(engine.stage_of(engine.store.principal("ip:192.0.2.202")), "blocked")
        finally:
            there.store.close()

    def test_the_two_stores_tell_the_same_story(self):
        time.sleep(0.2)
        there = Engine(self.homes["edge"])
        try:
            settle(self.engine.store, there.store)
            now = time.time()
            self.assertEqual(self.engine.counters["refused_from_memory"], 0)
            self.assertEqual(self.engine.counters["not_judged"], 0)
            for store in (self.engine.store, there.store):
                self.assertGreater(store.count_events(), self.events_at_least)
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
        self.assertGreater(result["checked"], self.shadow_lines_at_least)
        self.assertEqual((result["view"], result["rules"]), (0, 0), notify.recent(self.homes["edge"])[-1:])
        self.assertEqual(result["lines"], result["checked"])


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class BehindTwoProxies(TheEdgeAnswersAsTheEngineDoes):
    """Two proxies stand in front of the guard and each adds an address: the client's is the second from the end."""

    settings: ClassVar[dict] = {"server": {**TheEdgeAnswersAsTheEngineDoes.settings["server"], "forwarded_hops": 2}}
    events_at_least, shadow_lines_at_least = 3, 5

    @classmethod
    def checks(cls, tokens):
        checks = behind_two(tokens)
        return checks, ["behind two"] * len(checks)

    def test_the_checks_were_of_every_kind(self):
        allowed, denied = (204, "allow"), (403, "deny")
        self.assertEqual(self.answers["edge"], [allowed] * 6 + [denied] * 5 + [allowed, allowed, denied])

    def test_a_header_that_comes_twice_and_the_address_in_every_shape(self):
        time.sleep(0.2)
        there = Engine(self.homes["edge"])
        try:
            for engine in (self.engine, there):
                known = {state["key"] for state in engine.store.principals(limit=1000) if state["key"].startswith("ip:")}
                self.assertEqual(known, {"ip:192.0.2.231", "ip:192.0.2.232", "ip:192.0.2.233", "ip:192.0.2.234", "ip:127.0.0.1", "ip:192.0.2.235",
                                         "ip:10.0.0.3", "ip:192.0.2.236", "ip:192.0.2.237"})
                self.assertEqual(engine.stage_of(engine.store.principal("ip:192.0.2.235")), "blocked")
                self.assertEqual(engine.store.principal("ip:127.0.0.1")["hits"], 2)
        finally:
            there.store.close()


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class OneCommand(unittest.TestCase):
    """``immunity authz --engine edge``: the same command, the same port, the edge judging."""

    def test_owned_listeners_exit_when_the_writer_disappears(self):
        for command in (["check"], ["proxy", "--upstream", "http://127.0.0.1:1"]):
            with self.subTest(mode=command[0]), tempfile.TemporaryDirectory() as directory:
                home = Path(directory)
                cfg.init_home(home, SETTINGS)
                engine = Engine(home)
                try:
                    edge.write(edge.snapshot(engine), home / "edge" / "policy.json")
                finally:
                    engine.store.close()
                port = free_port()
                child = subprocess.Popen([str(BINARY), command[0], "--parent-stdin", *command[1:],
                                          "--home", str(home), "--listen", f"127.0.0.1:{port}"],
                                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
                try:
                    deadline = time.monotonic() + 15
                    while True:
                        self.assertIsNone(child.poll())
                        try:
                            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                            break
                        except OSError:
                            self.assertLess(time.monotonic(), deadline)
                            time.sleep(0.05)
                    child.stdin.close()
                    self.assertEqual(child.wait(timeout=10), 0)
                finally:
                    child.stdin.close()
                    if child.poll() is None:
                        child.kill()
                        child.wait()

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
