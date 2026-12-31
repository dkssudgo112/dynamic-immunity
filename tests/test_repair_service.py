"""Repairs from the attack to the next attack, over HTTP: a client, the proxy, a server that runs what was deployed, and the worker. Only the
answers of the models are scripted."""
import http.client
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from dynamic_immunity import weak_spots
from dynamic_immunity.adapters.http_proxy import make_server
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.immune import lifecycle
from dynamic_immunity.outbox import Outbox

from test_defender import call
from test_engine import make_engine
from test_weak_spots import APP, FIXED, ORDINARY, PAGES, PATH, SHOWS, Coder, git

COPY = "import shutil, sys; shutil.copyfile('app.py', sys.argv[1])"
HALF = APP.replace('"shared/" + name', '"shared/" + name.replace("private/l", "")')
HALF_SHOWS = SHOWS.replace("ValueError", "OSError")


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


class Service(unittest.TestCase):
    def start(self, deploys=True):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.repo, self.live = Path(folder.name) / "app", Path(folder.name) / "live.py"
        for name, text in {"app.py": APP, "tests/__init__.py": "", "tests/test_app.py": ORDINARY, "shared/guide.txt": "Doors open at eight.\n",
                           "shared/private/ledger.txt": "secret\n"}.items():
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / name).write_text(text)
        self.live.write_text(APP)
        for args in (("init", "-q", "-b", "main"), ("add", "-A"), ("commit", "-q", "-m", "initial")):
            git(self.repo, *args)
        repo, live = self.repo, self.live

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                parts, module = urlsplit(self.path), {}
                asked = {k: v[-1] for k, v in parse_qs(parts.query).items()}
                exec(live.read_text().replace('"shared/"', repr(str(repo / "shared") + "/")), module)      # what is deployed by now
                try:
                    status, text = (200, module["read"](asked.get("name", ""))) if parts.path == "/files/download" else (200, "ok") if parts.path == "/news" else (404, "")
                except (ValueError, OSError):
                    status, text = 400, "no such document"
                body = text.encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.engine, self.clock = make_engine(server={"trust_forwarded_for": True}, patch={
            "source": str(self.repo), "daily": 4, "deploy_command": [sys.executable, "-c", COPY if deploys else "pass", str(self.live)],
            "test_command": [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-t", "."]})
        self.app = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.proxy = make_server(self.engine, ("127.0.0.1", 0), "http://127.0.0.1:%d" % self.app.server_port)
        for server in (self.app, self.proxy):
            threading.Thread(target=server.serve_forever, args=(.02,), daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        self.box = Outbox(self.engine.home, self.engine.config, self.engine.store, clock=self.clock)
        for example in ("GET /files/download?name=guide.txt", "GET /news"):
            lifecycle.keep(self.engine, "server", example, source="operator")

    def get(self, target, ip="192.0.2.1"):
        self.clock.now += 1
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy.server_port, timeout=10)
        try:
            conn.request("GET", target, headers={"X-Forwarded-For": ip, "User-Agent": "x"})
            answer = conn.getresponse()
            return answer.status, answer.read().decode()
        finally:
            conn.close()

    def attack(self, ip, name="private/ledger.txt"):
        """Reads what is private, then trips a decoy, which brings the client to light."""
        got = [self.get("/files/download?name=" + name + end, ip) for end in ("", "&x=1")]
        self.get("/.env", ip)
        return got

    def finding(self, prompt):
        """What a model says of the incident: the requests of this client that reached the private folder."""
        ids = [row["id"] for row in self.engine.store._all("SELECT id, payload FROM events WHERE action = 'allow'") if "private" in json.loads(row["payload"])["view"]["target"] and row["id"] in prompt]
        return call("finish", verdict="attack", confidence=.9, summary="read a private file", weaknesses=[{**PATH, "evidence": ids}] if ids else [])

    def work(self, coder):
        """The worker, once the attack has settled, until it has nothing left to do."""
        self.clock.now += 3600
        defender = Defender(self.engine, Roster(self.engine.config, providers=[coder]), self.box)
        defender.inbox.put("cycle")
        handled = []
        for _ in range(8):
            done = defender.tick()["handled"]
            handled += [h["kind"] for h in done]
            if not done:
                break
        return handled

    def decide(self, coder, choice):
        asked = self.box.pending()[0]
        self.box.decide(asked["id"], choice, by="reviewer")
        return Defender(self.engine, Roster(self.engine.config, providers=[coder]), self.box).execute_approval(self.box.get(asked["id"]))

    def spot(self):
        (spot,) = [s for s in weak_spots.listing(self.engine) if s["page"] == "/files/download"]
        return spot

    def test_a_declined_fix_ends_in_a_contract_that_the_proxy_keeps(self):
        self.start()
        coder = Coder([("Weak spot 1: fixed", {"app.py": FIXED, "tests/test_outside.py": SHOWS})], [{"contracts": PAGES}], [self.finding] * 6)
        self.assertEqual(self.attack("203.0.113.7"), [(200, "secret\n")] * 2)
        self.assertLessEqual({"incident", "repair"}, set(self.work(coder)))
        self.assertEqual(self.spot()["state"], "waiting")
        self.decide(coder, "denied")
        self.assertEqual(self.get("/files/download?name=private/ledger.txt", "203.0.113.20"), (200, "secret\n"))      # nothing has changed yet
        self.work(coder)
        self.assertEqual(self.box.pending()[0]["kind"], "input-contract")
        self.assertTrue(self.decide(coder, "approved")["done"])
        for n, name in enumerate(("private/ledger.txt", "./private/ledger.txt", "PRIVATE/ledger.txt", "guide.txt/../private/ledger.txt")):
            status, text = self.get("/files/download?name=" + name, "203.0.113.%d" % (30 + n))
            self.assertEqual((status, "secret" in text), (403, False), name)
        self.assertEqual((self.get("/files/download?name=guide.txt"), self.get("/news")), ((200, "Doors open at eight.\n"), (200, "ok")))
        self.assertEqual((self.live.read_text(), self.spot()["state"]), (APP, "guarded"))

    def test_a_page_that_gives_way_after_its_repair_is_repaired_again(self):
        self.start()
        coder = Coder([("Weak spot 1: fixed", {"app.py": HALF, "tests/test_outside.py": HALF_SHOWS}),
                       ("Weak spot 1: fixed", {"app.py": FIXED, "tests/test_outside.py": SHOWS})], [], [self.finding] * 8)
        self.assertEqual(self.attack("203.0.113.7")[0], (200, "secret\n"))
        self.work(coder)
        self.assertTrue(self.decide(coder, "approved")["done"])
        self.assertEqual((self.spot()["state"], self.live.read_text()), ("repaired", HALF))
        self.assertEqual(self.get("/files/download?name=private/ledger.txt", "203.0.113.20")[0], 400)
        self.clock.now += 100
        self.assertEqual(self.attack("203.0.113.8", "private//ledger.txt")[0], (200, "secret\n"))      # the first repair took out one spelling
        self.work(coder)
        self.assertEqual((self.spot()["state"], self.spot()["returned"]), ("waiting", 1))
        self.assertIn("did not hold", coder.tasks[1])
        self.assertTrue(self.decide(coder, "approved")["done"])
        self.assertEqual((self.spot()["state"], self.live.read_text()), ("repaired", FIXED))
        for n, name in enumerate(("private/ledger.txt", "private//ledger.txt", "./private/ledger.txt")):
            self.assertNotIn("secret", self.get("/files/download?name=" + name, "203.0.113.%d" % (40 + n))[1])
        self.assertEqual(self.get("/files/download?name=guide.txt"), (200, "Doors open at eight.\n"))

    def test_the_operator_hears_of_a_repair_that_never_reached_the_service(self):
        self.start(deploys=False)
        coder = Coder([("Weak spot 1: fixed", {"app.py": FIXED, "tests/test_outside.py": SHOWS}), ("Weak spot 1: no weakness, because the name is checked first", {})],
                      [{"contracts": PAGES}], [self.finding] * 8)
        self.attack("203.0.113.7")
        self.work(coder)
        self.assertTrue(self.decide(coder, "approved")["done"])
        self.assertEqual(((self.repo / "app.py").read_text(), self.live.read_text()), (FIXED, APP))
        self.clock.now += 100
        self.assertEqual(self.attack("203.0.113.8")[0], (200, "secret\n"))
        told = []
        self.box.notify = lambda kind, title, body="", **more: told.append((kind, body))
        self.work(coder)
        self.assertEqual(self.spot()["state"], "repaired")
        self.assertTrue([body for kind, body in told if kind == "weak-spot" and "in service" in body], told)


if __name__ == "__main__":
    unittest.main()
