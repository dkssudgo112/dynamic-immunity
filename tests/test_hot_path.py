"""What the engine keeps in memory so that the common request stays cheap, and what it does when it cannot keep up."""

import contextlib
import io
import random
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from dynamic_immunity import config as cfg
from dynamic_immunity import notify
from dynamic_immunity.adapters import authz, wsgi
from dynamic_immunity.engine import Engine
from dynamic_immunity.store import Store

from test_engine import BROWSER, Clock, get, make_engine

ATTACK = "/search?q=1%27+union+select+password+from+users--"
WHO = "ip:203.0.113.7"


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


def writes(engine):
    return mock.patch.object(engine.store, "save_principal", wraps=engine.store.save_principal)


@contextlib.contextmanager
def busy(engine):
    """A decision in progress on another thread, for as long as the block lasts."""
    held, done = threading.Event(), threading.Event()

    def hold():
        with engine._lock:
            held.set()
            done.wait(10)

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    held.wait(10)
    try:
        yield
    finally:
        done.set()
        thread.join(10)


IMPATIENT = {"max_wait_ms": 5}


class QuietRequests(unittest.TestCase):
    def test_an_established_clients_record_is_not_rewritten_for_every_request(self):
        engine, clock = make_engine()
        with writes(engine) as saved:
            for index in range(5):
                get(engine, f"/projects/{index}")
            self.assertEqual(saved.call_count, 10)          # the address and the fingerprint, five times
            for index in range(20):
                self.assertEqual(get(engine, f"/projects/{index}")[1].action, "allow")
            self.assertEqual(saved.call_count, 10)
            self.assertEqual(engine.store.principal(WHO)["hits"], 5)
            clock.now += 61
            get(engine, "/projects/1")
            self.assertEqual(saved.call_count, 12)
        # The requests in between were counted, and the client's standing is what it would have been.
        self.assertEqual(engine.store.principal(WHO)["hits"], 26)
        clock.now += 600
        self.assertEqual(engine.standing(engine.store.principal(WHO), clock.now, "server"), "clean")

    def test_requests_counted_in_memory_are_written_even_if_the_client_never_returns(self):
        engine, clock = make_engine()
        for index in range(25):
            get(engine, f"/projects/{index}")
        self.assertEqual(engine.store.principal(WHO)["hits"], 5)
        clock.now += 61
        get(engine, "/projects/1", ip="198.51.100.50")       # somebody else's request
        self.assertEqual(engine.store.principal(WHO)["hits"], 25)

    def test_a_request_something_is_noted_about_is_always_written(self):
        engine, clock = make_engine()
        for index in range(8):
            get(engine, f"/projects/{index}")
        with writes(engine) as saved:
            self.assertEqual(get(engine, ATTACK)[1].action, "deny")
            self.assertEqual(saved.call_count, 2)
        state = engine.store.principal(WHO)
        self.assertGreater(state["danger"], 0)
        self.assertEqual(state["hits"], 9)
        with writes(engine) as saved:           # and so is everything it sends while it is under suspicion
            clock.now += 1
            get(engine, "/projects/1")
            self.assertEqual(saved.call_count, 2)

    def test_danger_decays_the_same_whether_or_not_the_record_was_rewritten(self):
        outcomes = []
        for touch in (0, 60):
            engine, clock = make_engine(server={"touch_seconds": touch})
            for index in range(6):
                get(engine, f"/projects/{index}")
            engine.add_danger(WHO, 20.0)        # below the first threshold: nothing is held against it yet
            for _ in range(30):
                clock.now += 30
                get(engine, "/projects/1")
            outcomes.append(round(engine._load(WHO, clock.now)["danger"], 6))
        self.assertEqual(outcomes[0], outcomes[1])
        self.assertGreater(outcomes[0], 0)

    def test_zero_writes_every_request(self):
        engine, _ = make_engine(server={"touch_seconds": 0})
        with writes(engine) as saved:
            for index in range(12):
                get(engine, f"/projects/{index}")
            self.assertEqual(saved.call_count, 24)


class BlockedClients(unittest.TestCase):
    def test_a_blocked_client_that_keeps_sending_is_refused_from_memory(self):
        engine, clock = make_engine()
        engine.escalate(WHO, stage="blocked", seconds=600)
        for _ in range(29):                     # what it sends first is recorded: rules are written from it
            self.assertTrue(get(engine, ATTACK)[1].blocked)
        self.assertEqual(engine.store.count_events(), 29)
        self.assertEqual(engine.counters["refused_from_memory"], 0)
        with mock.patch.object(engine.store, "principal", wraps=engine.store.principal) as read:
            for _ in range(200):
                decision = get(engine, ATTACK)[1]
                self.assertTrue(decision.blocked)
                self.assertEqual((decision.stage, decision.reasons[0].rule), ("blocked", "stage.blocked"))
            self.assertEqual(read.call_count, 0)
        self.assertEqual(engine.store.count_events(), 29)
        self.assertEqual(engine.counters["refused_from_memory"], 200)
        # Its record is read again after a moment, one request is recorded, and the others are counted.
        clock.now += 3
        self.assertTrue(get(engine, ATTACK)[1].blocked)
        self.assertTrue(get(engine, ATTACK)[1].blocked)
        self.assertEqual(engine.store.count_events(), 30)
        self.assertEqual(engine.store.principal(WHO)["hits"], 230)
        clock.now += 60                         # and the next minute starts with the same allowance
        for _ in range(40):
            get(engine, ATTACK)
        self.assertEqual(engine.store.count_events(), 60)

    def test_every_request_is_recorded_when_the_recheck_is_zero(self):
        engine, _ = make_engine(server={"blocked_recheck_seconds": 0})
        engine.escalate(WHO, stage="blocked", seconds=600)
        for _ in range(80):
            self.assertTrue(get(engine, ATTACK)[1].blocked)
        self.assertEqual(engine.store.count_events(), 80)

    def test_a_block_ends_when_it_ends(self):
        engine, clock = make_engine()
        engine.escalate(WHO, stage="blocked", seconds=600)
        self.assertTrue(get(engine, "/")[1].blocked)
        clock.now += 601
        self.assertNotEqual(get(engine, "/")[1].stage, "blocked")

    def test_a_release_takes_effect_at_once_here_and_soon_everywhere_else(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".immunity"
            config = cfg.init_home(home)
            clock = Clock()
            here, there = Engine(home, config=config, clock=clock), Engine(home, config=config, clock=clock)
            try:
                here.escalate(WHO, stage="blocked", seconds=600)
                for _ in range(40):                               # more than is judged in full in a minute
                    self.assertTrue(get(here, "/")[1].blocked)
                    self.assertTrue(get(there, "/")[1].blocked)   # read from the record they share
                self.assertTrue(here.release(WHO))
                self.assertFalse(get(here, "/")[1].blocked)
                self.assertTrue(get(there, "/")[1].blocked)       # still going by what it read a moment ago
                clock.now += float(config["server"]["blocked_recheck_seconds"])
                self.assertFalse(get(there, "/")[1].blocked)
            finally:
                here.store.close()
                there.store.close()

    def test_observe_mode_still_records_every_request(self):
        engine, _ = make_engine(mode="observe")
        engine.escalate(WHO, stage="blocked", seconds=600)
        for _ in range(4):
            self.assertFalse(get(engine, "/")[1].blocked)
        self.assertEqual(engine.store.count_events(), 4)

    def test_a_fingerprint_that_was_escalated_is_refused_from_memory_too(self):
        engine, _ = make_engine()
        first = get(engine, "/")[0]
        engine.escalate(first.principals[1], stage="blocked", seconds=600)
        self.assertTrue(get(engine, "/", ip="198.51.100.20")[1].blocked)
        self.assertTrue(get(engine, "/", ip="198.51.100.21")[1].blocked)
        self.assertFalse(get(engine, "/", ip="198.51.100.22", headers={**BROWSER, "User-Agent": "other"})[1].blocked)


class Overload(unittest.TestCase):
    def test_a_request_that_would_wait_too_long_is_not_judged(self):
        engine, _ = make_engine(server=IMPATIENT)
        with busy(engine):
            for _ in range(3):
                event, decision = get(engine, ATTACK)
                self.assertTrue(decision.shed)
                self.assertEqual((decision.action, decision.blocked, decision.reasons), ("allow", False, []))
                engine.feedback(event.id, status=200)       # harmless: there is nothing to report on
        self.assertEqual(engine.store.count_events(), 0)
        self.assertEqual(engine.store.principal(WHO)["hits"], 0)
        self.assertEqual(engine.counters["not_judged"], 3)
        alerts = [a for a in notify.recent(engine.home) if a["kind"] == "guard-overload"]
        self.assertEqual(len(alerts), 1)        # once a minute, however many requests
        self.assertEqual(alerts[0]["action"], "allow")
        decision = get(engine, ATTACK)[1]
        self.assertFalse(decision.shed)
        self.assertTrue(decision.blocked)

    def test_it_can_be_set_to_refuse_instead(self):
        engine, _ = make_engine(server={**IMPATIENT, "overload": "deny"})
        with busy(engine):
            decision = get(engine, "/projects/1")[1]
        self.assertTrue(decision.shed and decision.blocked)
        self.assertEqual(decision.reasons[0].rule, "guard.overload")

    def test_whoever_floods_the_guard_is_the_one_turned_away(self):
        engine, _ = make_engine(server=IMPATIENT)
        limit = engine.config["server"]["burst"]["requests"]
        with busy(engine):
            answers = [get(engine, "/projects/1")[1] for _ in range(limit + 5)]
            other = get(engine, "/projects/1", ip="198.51.100.40")[1]
        self.assertTrue(all(decision.shed for decision in answers))
        self.assertEqual([decision.blocked for decision in answers], [False] * limit + [True] * 5)
        self.assertFalse(other.blocked)
        # And the requests of his that are judged see how many he sent.
        self.assertIn("reflex.burst", [reason.rule for reason in get(engine, "/projects/1")[1].reasons])

    def test_a_blocked_client_is_refused_even_then(self):
        engine, clock = make_engine(server=IMPATIENT)
        engine.escalate(WHO, stage="blocked", seconds=600)
        clock.now += 30                         # long past the moment its record would be read again
        with busy(engine):
            decision = get(engine, "/projects/1")[1]
        self.assertTrue(decision.blocked)
        self.assertFalse(decision.shed)
        self.assertEqual(engine.counters["refused_from_memory"], 1)

    def test_so_is_a_client_that_another_process_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".immunity"
            config = cfg.init_home(home, {"server": IMPATIENT})
            clock = Clock()
            here, there = Engine(home, config=config, clock=clock), Engine(home, config=config, clock=clock)
            try:
                self.assertFalse(get(here, "/")[1].blocked)
                there.escalate(WHO, stage="blocked", seconds=600)       # the defender, an operator, a sensor
                clock.now += 2.5
                with busy(here):
                    decision = get(here, "/")[1]
                self.assertTrue(decision.blocked)
                self.assertFalse(decision.shed)
                there.release(WHO)
                clock.now += 2.5
                with busy(here):
                    self.assertFalse(get(here, "/")[1].blocked)
            finally:
                here.store.close()
                there.store.close()

    def test_a_fingerprint_nobody_escalated_blocks_no_one(self):
        engine, clock = make_engine(server=IMPATIENT)
        fingerprint = get(engine, "/")[0].principals[1]
        engine.add_danger(fingerprint, 500.0)
        clock.now += 2.5
        self.assertNotIn(fingerprint, engine._blocked)
        with busy(engine):
            self.assertFalse(get(engine, "/", ip="198.51.100.41")[1].blocked)

    def test_agent_calls_wait_and_zero_means_wait_as_long_as_it_takes(self):
        from dynamic_immunity.events import tool_event
        for engine, send in (
                (make_engine(server=IMPATIENT)[0],
                 lambda e: e.evaluate(tool_event("s1", "Bash", {"command": "rm -rf /"}, agent_config=e.config["agent"]))),
                (make_engine(server={"max_wait_ms": 0})[0], lambda e: get(e, ATTACK)[1])):
            answer = []
            with busy(engine):
                thread = threading.Thread(target=lambda: answer.append(send(engine)), daemon=True)
                thread.start()
                thread.join(0.2)
                self.assertTrue(thread.is_alive())          # still waiting for the decision in progress
            thread.join(10)
            self.assertFalse(answer[0].shed)
            self.assertNotEqual(answer[0].action, "allow")

    def test_slowed_responses_do_not_take_every_worker(self):
        engine, _ = make_engine()
        engine.escalate(WHO, stage="quarantine")
        app = wsgi.ImmunityMiddleware(lambda environ, start: (start("200 OK", []), [b"ok"])[1], engine=engine)
        environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/projects/1", "REMOTE_ADDR": "203.0.113.7",
                   "HTTP_USER_AGENT": BROWSER["User-Agent"], "wsgi.input": io.BytesIO(b"")}
        with mock.patch.object(wsgi.time, "sleep") as sleep:
            app(dict(environ), lambda *args: None)
            self.assertEqual(sleep.call_count, 1)
            for _ in range(wsgi.MAX_TARPITS):
                app._tarpits.acquire()
            app(dict(environ), lambda *args: None)
            self.assertEqual(sleep.call_count, 1)


class NormalSample(unittest.TestCase):
    def test_a_full_window_is_not_asked_about_every_request(self):
        random.seed(3)
        engine, _ = make_engine(learning={"corpus_size": 120, "corpus_windows": 12})     # ten samples a window
        with mock.patch.object(engine.store, "add_corpus", wraps=engine.store.add_corpus) as asked:
            for index in range(600):
                event, _ = get(engine, f"/projects/{index}", ip=f"198.51.100.{index % 200 + 1}")
                engine.feedback(event.id, status=200)
            self.assertLess(asked.call_count, 150)
        self.assertEqual(len(engine.store.corpus("server")), 10)
        seen = engine.store._all("SELECT seen FROM corpus_seen")[0]["seen"]
        self.assertTrue(600 - 256 <= seen <= 600, seen)
        # The sample is still spread over everything the window saw, not only its first requests.
        kept = sorted(int(row.split("/projects/")[1].split('"')[0]) for row in engine.store.corpus("server"))
        self.assertGreater(kept[-1], 100)

    def test_a_window_with_room_keeps_every_request(self):
        engine, _ = make_engine()
        for index in range(30):
            event, _ = get(engine, f"/projects/{index}", ip=f"198.51.100.{index + 1}")
            engine.feedback(event.id, status=200)
        self.assertEqual(len(engine.store.corpus("server")), 30)
        self.assertEqual(engine.store._all("SELECT seen FROM corpus_seen")[0]["seen"], 30)


class OneTransaction(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        path = Path(self.tmp.name) / "immunity.db"
        self.store, self.other = Store(path), Store(path)

    def tearDown(self):
        self.store.close()
        self.other.close()
        self.tmp.cleanup()

    def test_a_block_is_committed_as_one(self):
        with self.store.batch():
            self.store.put("a", 1)
            with self.store.batch():
                self.store.put("b", 2)
            self.assertEqual(self.store.get("b"), 2)
            self.assertIsNone(self.other.get("a"))
            self.assertIsNone(self.other.get("b"))
        self.assertEqual((self.other.get("a"), self.other.get("b")), (1, 2))
        self.store.put("c", 3)                   # and outside a block every statement is, as before
        self.assertEqual(self.other.get("c"), 3)

    def test_what_was_written_stays_when_the_block_fails(self):
        with self.assertRaises(RuntimeError):
            with self.store.batch():
                self.store.put("a", 1)
                raise RuntimeError("after the first write")
        self.assertEqual(self.other.get("a"), 1)


class Metrics(unittest.TestCase):
    def test_the_counters_can_be_scraped(self):
        from dynamic_immunity.dashboard.server import Api
        engine, _ = make_engine(server=IMPATIENT)
        get(engine, "/projects/1")
        get(engine, ATTACK)
        with busy(engine):
            get(engine, "/projects/2", ip="198.51.100.30")
        text = Api(engine).metrics()
        for line in ('immunity_decisions_total{outcome="allowed"} 1', 'immunity_decisions_total{outcome="refused"} 1',
                     'immunity_decisions_total{outcome="not_judged"} 1',
                     'immunity_decisions_total{outcome="refused_from_memory"} 0',
                     'immunity_clients{stage="watch"} 2',      # the address and its fingerprint
                     "immunity_fever 0"):
            self.assertIn(line + "\n", text)
        self.assertTrue(all(line.startswith(("#", "immunity_")) for line in text.splitlines()))


class FrontProxy(unittest.TestCase):
    def check(self, head):
        """Send one raw check to a fresh endpoint and return the status line and the engine."""
        import socket
        engine, _ = make_engine()
        server = authz.make_server(engine, ("127.0.0.1", 0))
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        try:
            with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=5) as sock:
                sock.sendall(head)
                answer = b""
                while b"\r\n\r\n" not in answer:
                    more = sock.recv(4096)
                    if not more:
                        break
                    answer += more
        finally:
            server.shutdown()
            server.server_close()
        return answer.decode("latin-1"), engine

    def test_a_check_the_endpoint_cannot_read_is_refused_not_waved_through(self):
        ordinary = b"X-Original-URI: /search?q=1%27+union+select+password+from+users--\r\n" \
                   b"X-Original-Method: GET\r\nX-Real-IP: 198.51.100.9\r\nHost: app.test\r\n"
        padding = b"".join(b"X-Pad-%d: 1\r\n" % index for index in range(120))
        for head in (b"GET /check HTTP/1.1\r\n" + ordinary + padding + b"\r\n",                # a hundred headers and more
                     b"GET /check HTTP/1.1\r\n" + ordinary + b"X-Long: " + b"v" * 70000 + b"\r\n\r\n",
                     b"GET /check HTTP/9.9\r\n" + ordinary + b"\r\n", b"nonsense\r\n\r\n"):
            answer, engine = self.check(head)
            self.assertTrue(answer.startswith("HTTP/1.1 403 "), answer[:60])
            self.assertIn("X-Immunity-Action: deny", answer)
        self.assertIn("guard-failure", [alert["kind"] for alert in notify.recent(engine.home)])

    def test_a_check_is_a_check_whatever_method_it_arrives_with(self):
        answer, engine = self.check(b"PROPFIND /check HTTP/1.1\r\nX-Original-URI: /files/\r\nX-Original-Method: PROPFIND\r\n"
                                    b"X-Real-IP: 198.51.100.9\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
        self.assertTrue(answer.startswith("HTTP/1.1 204 "), answer[:60])
        self.assertEqual(engine.store.principal("ip:198.51.100.9")["hits"], 1)

    def test_the_snippet_keeps_its_connections_and_the_endpoint_can_queue(self):
        snippet = authz.NGINX_SNIPPET
        self.assertIn("keepalive", snippet)
        self.assertIn("proxy_http_version      1.1;", snippet)
        self.assertEqual(snippet.count("http://immunity_authz/"), 2)
        self.assertGreaterEqual(authz.AuthzServer.request_queue_size, 128)


if __name__ == "__main__":
    unittest.main()
