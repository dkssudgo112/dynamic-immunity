"""The check for owners and administrators in the edge's proxy, held to the Python proxy's: the same people send the same requests through
both, each on a home of its own, and the answers, what was learned, the alerts and the weak spots have to be the same."""
import http.client
import json
import random
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from dynamic_immunity import config, edge, weak_spots
from dynamic_immunity.adapters.http_proxy import make_server
from dynamic_immunity.engine import Engine

from edge_shim import BINARY
from test_owners import numbered

OFFICES = {"alice": "north", "bora": "north", "chen": "south", "dana": "south", "erin": "east", "finn": "east", "newbie": "north", "mallory": "guest"}
ADMINS = ("dana", "root")
STAFF = ("alice", "bora", "chen", "erin", "finn")
ROWS = [{"id": n, "office": ("north", "south", "east")[n % 3], "title": "row %d" % n} for n in range(1, 40)]
HANDSHAKE = {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13"}


class App(BaseHTTPRequestHandler):
    """Forgets somewhere to ask who the client is, and answers in every way an answer can end."""
    protocol_version = "HTTP/1.1"
    asked = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        who, parts = self.headers.get("Authorization", ""), urlsplit(self.path)
        args = {k: v[-1] for k, v in parse_qs(parts.query).items()}
        App.asked.append((who, self.command, self.path, self.headers.get("Accept-Encoding"), self.headers.get("Range")))
        status, kind = 200, "application/json; charset=utf-8"
        office = OFFICES.get(who)
        if parts.path == "/show":
            data = next((r for r in ROWS if str(r["id"]) == args.get("id")), {"error": "none"})
        elif parts.path == "/me":
            data = {"name": who, "office": office, "role": "admin" if who in ADMINS else "staff"}
        elif parts.path in ("/admin/memo", "/closed", "/site-admin/news"):
            status, data = (403, {"error": "no"}) if who in STAFF and parts.path != "/site-admin/news" else (200, {"memo": "for administrators"})
        elif parts.path == "/notices":
            data = {"notices": [{"audience": "all"}] + [{"audience": "admin"}] * (who not in STAFF)}
        elif parts.path == "/list":
            data = {"rows": [r for r in ROWS if r["office"] == office or args.get("all") == "yes"]}
        elif parts.path == "/much":
            data = {"rows": ROWS * 90}
        elif parts.path == "/broken":
            data = "{"
        elif parts.path == "/page":
            kind, data = "text/html", {"office": "north"}
        else:
            data = {"news": [{"office": "north"}, {"office": "south"}]}
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        way = {"chunked": 1, "close": 2}.get(args.get("way"), 0)
        if way == 1:
            self.send_header("Transfer-Encoding", "chunked")
        elif way == 2:
            self.send_header("Connection", "close")
            self.close_connection = True
        else:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command == "HEAD":
            return
        if way == 1:
            for at in range(0, len(body), 50):
                piece = body[at:at + 50]
                self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.wfile.write(body)

    do_POST = do_HEAD = do_GET


class Silent(App):
    """Never says who anybody is."""

    def do_GET(self):
        who, parts = self.headers.get("Authorization", ""), urlsplit(self.path)
        args = {k: v[-1] for k, v in parse_qs(parts.query).items()}
        App.asked.append((who, self.command, self.path, "identity", None))
        office = OFFICES.get(who, "guest")
        if parts.path == "/cases/open":
            data = {"case": next((r for r in ROWS if str(r["id"]) == args.get("id")), None)}
        elif parts.path == "/cases/list":
            data = {"cases": [{"office": r["office"]} for r in ROWS if r["office"] == args.get("office", office)]}
        elif parts.path == "/team/list":        # everybody's default is the same
            data = {"team": [{"office": args.get("office", "north")}]}
        elif parts.path == "/office/memo":
            data = {"memos": [{"audience": "admin"}, {"audience": "all"}]}
        elif parts.path == "/policy":
            data = {"policy": "8 to 18", **({"adminNote": "key"} if who not in ("alice", "bora", "chen", "dana", "erin", "finn") else {})}
        elif parts.path == "/tickets":
            data = {"tickets": [{"state": "open" if int(args.get("id", 0)) % 5 else "closed", "visibility": "admin"}]}
        else:
            data = {"news": [{"office": "north"}, {"office": "south"}]}
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_POST = do_HEAD = do_GET


class Numbered(App):
    """Names records and never their owner."""

    def do_GET(self):
        who, parts = self.headers.get("Authorization", ""), urlsplit(self.path)
        data = numbered(who, OFFICES.get(who, "guest"), who in ADMINS, parts.path, {k: v[-1] for k, v in parse_qs(parts.query).items()}, 7)
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_POST = do_HEAD = do_GET


class Quiet(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


class Side:
    """One of the two proxies on a home of its own."""

    def __init__(self, home, upstream, mode, native, key):
        self.home, self.upstream, self.native, self.process, self.server = home, upstream, native, None, None
        config.init_home(home, {"server": {"owners": {"mode": mode}, "burst": {"requests": 1000000, "seconds": 10}, "probe": {"misses": 1000000, "seconds": 60}, "decoys": {"enabled": False}}})
        (home / "immunity.db.users-key").write_bytes(key)
        (home / "immunity.db.users-key").chmod(0o600)
        self.engine = Engine(home)

    def start(self):
        self.stop()
        if self.native:
            edge.write(edge.snapshot(self.engine), self.home / "edge" / "policy.json")
            with socket.create_server(("127.0.0.1", 0)) as free:
                self.port = free.getsockname()[1]
            self.process = subprocess.Popen([str(BINARY), "proxy", "--home", str(self.home), "--listen", "127.0.0.1:%d" % self.port, "--upstream", self.upstream],
                                            stderr=subprocess.DEVNULL)
            for _ in range(200):
                try:
                    socket.create_connection(("127.0.0.1", self.port), timeout=.2).close()
                    return
                except OSError:
                    if self.process.poll() is not None:
                        raise RuntimeError("the edge did not start")
                    threading.Event().wait(.05)
        else:
            self.server = make_server(self.engine, ("127.0.0.1", 0), self.upstream)
            self.port = self.server.server_port
            threading.Thread(target=self.server.serve_forever, args=(.02,), daemon=True).start()

    def stop(self):
        if self.process is not None:
            self.process.terminate()
            self.process.wait(10)
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        self.process = self.server = None

    def send(self, who, target, headers=(), method="GET", body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request(method, target, body=body, headers={**({"Authorization": who} if who else {}), "User-Agent": "Mozilla/5.0", **dict(headers)})
            answer = conn.getresponse()
            text = answer.read()
            return answer.status, b"blocked" if b"request blocked" in text else text
        finally:
            conn.close()

    def told(self):
        """Everything that was written down, without times, ids and addresses."""
        if self.native:
            edge.crossings(self.engine, self.home / "edge" / "crossings.jsonl")
        rows = lambda table, *fields: sorted(tuple(r[f] for f in fields) for r in self.engine.store._all("SELECT * FROM " + table))
        alerts = [json.loads(line) for line in (self.home / "alerts.jsonl").read_text().splitlines()] if (self.home / "alerts.jsonl").exists() else []
        spots = [{**{k: s[k] for k in ("page", "kind", "state", "title", "why")}, "requests": [(r["view"]["target"], r["respelled"], r["answer"], r["passed"], r["withheld"]) for r in s["requests"]]}
                 for s in weak_spots.listing(self.engine)]
        return {"answers": rows("owner_answers", "page", "field", "who", "value", "n"), "asked": rows("owner_asked", "target", "field", "who", "value"),
                "alerts": [{k: v for k, v in a.items() if k != "ts"} for a in alerts], "spots": sorted(spots, key=lambda s: (s["page"], s["kind"])),
                "events": sorted((r["outcome"], r["action"]) for r in self.engine.store._all("SELECT outcome, action FROM events"))}


@unittest.skipUnless(BINARY.is_file(), "the edge is not built: cd edge && cargo build --release")
class Alike(unittest.TestCase):
    pause = 0       # after each request, for what a proxy does once the client has its answer

    def sides(self, mode, application=App):
        app = Quiet(("127.0.0.1", 0), application)
        threading.Thread(target=app.serve_forever, args=(.02,), daemon=True).start()
        folder = Path(tempfile.mkdtemp())
        made = [Side(folder / name, "http://127.0.0.1:%d" % app.server_port, mode, name == "edge", b"k" * 32) for name in ("python", "edge")]

        def close():
            for side in made:
                side.stop()
                side.engine.store.close()
            app.shutdown()
            app.server_close()
            shutil.rmtree(folder, ignore_errors=True)
        self.addCleanup(close)
        for side in made:
            side.start()
        return made

    def both(self, sides, requests):
        out = []
        for one in requests:
            answers = [side.send(*one) for side in sides]
            threading.Event().wait(self.pause)
            self.assertEqual(answers[0], answers[1], one)
            out.append(answers[0])
        return out

    def ordinary(self, rng, count):
        for _ in range(count):
            who = rng.choice(("alice", "bora", "chen", "dana", "erin", "finn"))
            own = [r["id"] for r in ROWS if r["office"] == OFFICES[who]]
            target = rng.choice(["/show?id=%d" % rng.choice(own), "/show?id=%d" % rng.choice(own[:3]), "/list", "/list", "/me", "/me", "/news", "/notices", "/closed", "/admin/memo", "/much", "/broken", "/page",
                                 "/list?q=Red+Shoes", "/orders?state=open"] + (["/site-admin/news"] if who in ADMINS else []))
            way = rng.choice(("", "", "", "chunked", "close"))
            yield (who, target + (("&" if "?" in target else "?") + "way=" + way if way else ""), {"X-Site-Flavor": "a"} if rng.random() < .2 else {}, rng.choice(("GET", "GET", "GET", "GET", "POST", "HEAD")))

    def odd(self, rng, count):
        for _ in range(count):
            target = rng.choice(("/show?id=%d" % rng.choice(ROWS)["id"], "/list?all=yes", "/list?all=yes&way=chunked", "/list?all=yes&way=close", "/closed", "/admin/memo", "/admin/memo/", "/ADMIN/memo;v=1", "/site-admin/news",
                                 "/notices", "/notices?way=chunked", "/me", "/list", "/show?ID=3&id=%34"))
            headers = rng.choice(({}, {}, {}, {"X-Role": "admin"}, {"X-Flavor": "b"}, HANDSHAKE, {"Accept-Encoding": "gzip", "Range": "bytes=0-10", "If-None-Match": "x"}, {"Content-Type": "application/json"}))
            method, body = ("POST", b'{"id": ["7"], "q": "A"}') if rng.random() < .2 else (rng.choice(("GET", "GET", "HEAD")), None)
            yield rng.choice(("alice", "chen", "finn", "newbie", "mallory", "dana", "root", "guest-%d" % rng.randrange(5), "")), target, headers, method, body

    def compare(self, mode, seed):
        rng, sides = random.Random(seed), self.sides(mode)
        self.both(sides, self.ordinary(rng, 180))
        self.assertEqual(*[side.told() for side in sides])
        statuses = []
        for _ in range(2):          # with a new process each time, which works out again who is who
            for side in sides:
                side.start()
            statuses += [status for status, _ in self.both(sides, self.odd(rng, 110))]
            self.both(sides, [("mallory", path) for path in ("/closed", "/notices", "/admin/memo", "/list?all=yes")])
            self.both(sides, self.ordinary(rng, 40))
            self.assertEqual(*[side.told() for side in sides])
        return sides, statuses

    def test_enforcing(self):
        sides, statuses = self.compare("enforce", 1)
        told = sides[1].told()
        self.assertGreater(statuses.count(403), 40)
        self.assertGreater(statuses.count(200), 60)
        self.assertEqual({s["kind"] for s in told["spots"]}, {"owner", "role"})
        whys = {a["why"].partition(" ")[2][:18] for a in told["alerts"] if a["kind"] == "owner-crossing"}
        self.assertGreaterEqual(len(whys), 4, whys)
        self.assertTrue(all(plain in ("identity", None) for who, _, _, plain, _ in App.asked))

    def test_observing(self):
        sides, statuses = self.compare("observe", 2)
        told = sides[1].told()
        self.assertTrue(told["spots"] and all(not r[4] for s in told["spots"] for r in s["requests"]))
        self.assertTrue(any(s["state"] == "open" for s in told["spots"]))

    def test_where_nobody_says_who_anybody_is(self):
        self.pause = .02
        rng, sides = random.Random(3), self.sides("enforce", Silent)
        staff = ("alice", "bora", "chen", "dana", "erin", "finn")
        def day(count):
            for _ in range(count):
                who = rng.choice(staff)
                own = [r["id"] for r in ROWS if r["office"] == OFFICES[who]]
                yield who, rng.choice(["/cases/open?id=%d" % rng.choice(own)] * 5 + ["/cases/list?office=" + OFFICES[who], "/cases/list?page=2&office=%s" % OFFICES[who].upper().lower(), "/team/list?office=" + OFFICES[who],
                                       "/news", "/policy", "/tickets?id=%d" % rng.randrange(1, 40), "/tickets?id=%d" % rng.randrange(1, 40)])
        for _ in range(3):
            self.both(sides, day(110))
            self.assertEqual(*[side.told() for side in sides])
            for side in sides:              # a night goes by
                side.stop()
                side.engine.store._run("UPDATE owner_answers SET value = CAST(value AS INTEGER) - 1 WHERE field = '@day'")
                side.start()
        odd = [(who, path) for who in ("mallory", "newbie", "guest-1", "alice", "guest-2", "erin") for path in
               ("/office/memo", "/policy", "/admin/x", "/cases/open?id=3", "/cases/open?id=1", "/cases/open?id=%32", "/cases/list?office=north", "/cases/list", "/tickets?id=5", "/news", "/team/list")]
        answers = dict(zip(odd, self.both(sides, odd)))
        self.assertEqual(*[side.told() for side in sides])
        self.assertEqual([answers["mallory", path][0] for path in ("/office/memo", "/policy", "/admin/x", "/cases/open?id=3", "/tickets?id=5", "/news")], [403, 403, 403, 403, 200, 200])
        self.assertEqual([answers["newbie", path][0] for path in ("/office/memo", "/cases/open?id=3", "/cases/open?id=1")], [200, 200, 403])
        self.assertIn("/cases/list", {target for target, *_ in sides[1].told()["asked"]})

    def test_records_that_only_have_a_number(self):
        rng, sides = random.Random(4), self.sides("enforce", Numbered)
        own = {who: [n for n in range(1, 13) if ("north", "south", "guest")[n % 3] == OFFICES[who]] for who in ("alice", "bora", "chen", "dana")}
        def day(count):
            for _ in range(count):
                who = rng.choice(list(own))
                yield who, rng.choice(["/me", "/me", "/cases/list", "/cases/list", "/donors/list", "/donors/search", "/notes/admin", "/tickets/latest", "/bikes/list?harbour=" + OFFICES[who], "/notices", "/plan",
                                       *(["/board?week=1"] if who != "chen" else []), "/board?week=2",
                                       *("/%s/view?id=%d" % (kind, rng.choice(own[who])) for kind in ("cases", "cases", "donors", "bikes"))])
        for _ in range(2):
            self.both(sides, day(120))
            self.both(sides, [(who, path) for who in own for path in ("/me", "/notices", "/board?week=2", "/plan")])
            self.assertEqual(*[side.told() for side in sides])
            for side in sides:              # a night goes by
                side.stop()
                side.engine.store._run("UPDATE owner_answers SET value = CAST(value AS INTEGER) - 1 WHERE field = '@day'")
                side.start()
        odd = [(who, path) for who in ("mallory", "newbie", "alice", "chen", "root", "dana", "") for path in
               ("/cases/view?id=3", "/cases/view?id=1", "/cases/view?ID=%31", "/cases/view?id=2", "/donors/view?id=1", "/donors/search", "/bikes/view?id=3", "/tickets/latest", "/notes/admin", "/cases/list", "/board?week=1", "/board?week=2", "/notices", "/plan")]
        answers = dict(zip(odd, self.both(sides, odd)))
        self.assertEqual(*[side.told() for side in sides])
        self.assertEqual([answers["mallory", path][0] for path in ("/cases/view?id=3", "/cases/view?id=1", "/cases/view?id=2", "/donors/view?id=1", "/bikes/view?id=3", "/notes/admin")], [403, 403, 200, 200, 200, 403])
        self.assertEqual([answers["newbie", path][0] for path in ("/cases/view?id=3", "/cases/view?id=1", "/notes/admin")], [200, 403, 200])
        # dana is the only administrator and belongs to the south, as chen does, who never asked for the first week.
        self.assertEqual([answers["chen", path][0] for path in ("/board?week=1", "/board?week=2")] + [answers["mallory", path][0] for path in ("/notices", "/plan")], [200, 200, 403, 200])

    def test_the_edge_needs_the_key_that_the_command_makes(self):
        _, side = self.sides("enforce")
        side.stop()
        (side.home / "immunity.db.users-key").unlink()
        command = [str(BINARY), "proxy", "--home", str(side.home), "--listen", "127.0.0.1:0", "--upstream", side.upstream]
        done = subprocess.run(command, capture_output=True, timeout=20)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(b"immunity edge policy --write", done.stderr)
        edge.owners_key(side.engine)
        side.start()
        self.assertEqual(side.send("alice", "/me")[0], 200)

    def test_a_broken_record_keeps_nobody_from_the_application(self):
        _, side = self.sides("enforce")
        side.engine.store._run("DROP TABLE owner_answers")
        side.engine.store._run("CREATE TABLE owner_answers (page)")
        self.assertEqual([side.send("alice", path)[0] for path in ("/me", "/list", "/news")], [200] * 3)
        alerts = [json.loads(line) for line in (side.home / "alerts.jsonl").read_text().splitlines()]
        self.assertEqual([(a["kind"], a["where"]) for a in alerts], [("guard-failure", "owners")])


if __name__ == "__main__":
    unittest.main()
