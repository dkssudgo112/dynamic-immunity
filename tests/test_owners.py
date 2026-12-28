import contextlib
import http.client
import io
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from dynamic_immunity import cli, owners, weak_spots
from dynamic_immunity.adapters.http_proxy import make_server

from test_engine import make_engine


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


PEOPLE = {"alice": "north", "bora": "north", "chen": "south", "dana": "south", "mallory": "guest", "newbie": "north", "boss": "south"}
ROWS = [{"id": n, "office": ("north", "south", "guest")[n % 3], "title": "row %d" % n} for n in range(1, 13)]


class App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        who, parts = self.headers.get("Authorization", ""), urlsplit(self.path)
        args = {k: v[-1] for k, v in parse_qs(parts.query).items()}
        App.seen.append((who, self.path, self.headers.get("Accept-Encoding")))
        if parts.path == "/show":           # forgets whose record it is
            data = next((r for r in ROWS if str(r["id"]) == args.get("id")), {"error": "none"})
        elif parts.path == "/orders":       # by state, and everybody happens to look at one state only
            data = {"orders": [{"state": args.get("state")}]}
        elif parts.path == "/list":
            data = {"rows": [r for r in ROWS if r["office"] == PEOPLE.get(who) or args.get("all") == "yes"]}
        else:
            data = {"news": [{"office": "north"}, {"office": "south"}]}
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Site:
    def __init__(self, mode):
        self.engine, self.clock = make_engine()
        self.engine.config["server"]["owners"] = {"mode": mode}
        self.app = ThreadingHTTPServer(("127.0.0.1", 0), App)
        self.proxy = make_server(self.engine, ("127.0.0.1", 0), "http://127.0.0.1:%d" % self.app.server_port)
        for server in (self.app, self.proxy):
            threading.Thread(target=server.serve_forever, args=(.02,), daemon=True).start()

    def get(self, who, path):
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy.server_port, timeout=10)
        try:
            conn.request("GET", path, headers={"Authorization": who, "Accept-Encoding": "br"} if who else {})
            answer = conn.getresponse()
            return answer.status, answer.read().decode()
        finally:
            conn.close()

    def work(self):
        own = {"alice": (3, 6), "bora": (9, 12), "chen": (1, 4), "dana": (7, 10)}
        for who, ids in own.items():
            for n in ids:
                self.get(who, "/show?id=%d" % n)
            for path in ("/list", "/news", "/list", *["/orders?state=" + ("open" if who in ("alice", "bora") else "closed")] * 3):
                self.get(who, path)
        for n in (1, 3, 4, 6):
            self.get("boss", "/show?id=%d" % n)
        if self.proxy.owners:
            self.proxy.owners.read_at = -owners.FRESH

    def close(self):
        for server in (self.proxy, self.app):
            server.shutdown()
            server.server_close()


class Fields(unittest.TestCase):
    def test_values_are_read_by_where_they_stand(self):
        found = owners.fields(json.dumps({"rows": [{"id": 1, "office": "north"}, {"id": 2, "office": "south"}], "ok": True, "long": "x" * 100}))
        self.assertEqual(found, {".rows[].id": {"1", "2"}, ".rows[].office": {"north", "south"}})
        self.assertEqual(owners.name(".rows[].office"), "office")
        self.assertEqual(owners.fields(b"<html>"), {})
        self.assertEqual(owners.fields("[" * 100000), {})


class Crossing(unittest.TestCase):
    def site(self, mode="enforce"):
        site = Site(mode)
        self.addCleanup(site.close)
        site.work()
        return site

    def test_the_records_of_others_are_withheld_however_they_are_asked_for(self):
        site = self.site()
        self.assertEqual([p["page"] for p in owners.summary(site.engine)], ["/list", "/show"])     # not the news, which everybody gets alike
        for path in ("/show?id=1", "/show?id=3", "/show?id=2&id=4", "/show?%69d=%31", "/list?all=yes"):
            status, text = site.get("mallory", path)
            self.assertEqual((status, "office" in text), (403, False), path)
        self.assertEqual(site.get("mallory", "/show?id=2")[0], 200)
        self.assertEqual(site.get("mallory", "/list")[0], 200)
        self.assertEqual(site.get("mallory", "/news")[0], 200)
        self.assertEqual({site.get(who, "/orders?state=" + state)[0] for who in ("alice", "mallory") for state in ("open", "closed")}, {200})
        (spot,) = [s for s in weak_spots.listing(site.engine) if s["page"] == "/show"]
        self.assertEqual((spot["kind"], spot["state"], len(spot["requests"])), ("owner", "open", 3))        # %69d=%31 is id=1 again

    def test_a_new_colleague_is_introduced_and_served(self):
        site = self.site()
        App.seen.clear()
        self.assertEqual(site.get("newbie", "/show?id=3")[0], 200)
        self.assertEqual([path for who, path, _ in App.seen if who == "newbie"], ["/show?id=3", "/list"])       # one question in the client's own name
        self.assertEqual(site.get("newbie", "/show?id=1")[0], 403)
        self.assertEqual(sum(path == "/list" for _, path, _ in App.seen), 1)

    def test_a_slow_introduction_keeps_nobody_else_waiting(self):
        site = self.site()
        sense, seen, gate = site.proxy.owners, [], threading.Event()
        view = lambda who: {"route": "/show", "headers": {"authorization": who}}
        slow = threading.Thread(target=lambda: seen.append(sense.crossing(view("stranger"), {".office": {"north"}}, lambda target: gate.wait(5) and None)))
        slow.start()
        started = time.monotonic()
        self.assertEqual(sense.crossing(view("another"), {".office": {"guest"}}, lambda target: None), "")
        self.assertLess(time.monotonic() - started, 1)
        gate.set()
        slow.join()
        self.assertEqual(seen, [""])                    # nobody could say where the stranger belongs

    def test_whoever_gets_the_records_of_several_offices_every_day_is_left_alone(self):
        site = self.site()
        for n in (1, 3, 9, 10):
            self.assertEqual(site.get("boss", "/show?id=%d" % n)[0], 200)

    def test_a_page_where_people_look_at_anybodys_records_hides_nobodys_home(self):
        site = Site("enforce")
        self.addCleanup(site.close)
        for who in ("alice", "bora", "chen", "dana"):
            for n in range(1, 11):
                site.get(who, "/show?id=%d" % n)
            for _ in range(4):
                site.get(who, "/list")
        site.proxy.owners.read_at = -owners.FRESH
        self.assertEqual([p["page"] for p in owners.summary(site.engine)], ["/list"])
        self.assertEqual((site.get("mallory", "/show?id=1")[0], site.get("mallory", "/list?all=yes")[0]), (200, 403))

    def test_observing_reports_and_passes_on(self):
        site = self.site("observe")
        self.assertEqual(site.get("mallory", "/show?id=1")[0], 200)
        self.assertEqual(len(weak_spots.listing(site.engine)), 1)

    def test_nothing_is_read_unless_the_operator_asks_for_it(self):
        site = self.site("off")
        App.seen.clear()
        self.assertEqual(site.get("mallory", "/show?id=1")[0], 200)
        self.assertEqual(App.seen[-1][2], "br")
        self.assertEqual(site.engine.store._all("SELECT * FROM owner_answers"), [])

    def test_the_operator_sees_what_was_learned_and_old_answers_are_forgotten(self):
        site, out = self.site("observe"), io.StringIO()
        with contextlib.redirect_stdout(out), patch.object(cli, "_engine", lambda args: site.engine):
            cli.cmd_owners(cli.build_parser().parse_args(["--home", str(site.engine.home), "owners", "--json"]))
        self.assertIn({"page": "/show", "field": "office", "clients who get several": 1}, json.loads(out.getvalue())["pages"])
        site.clock.now += owners.KEPT + 1
        owners.prune(site.engine)
        self.assertEqual(site.engine.store._all("SELECT * FROM owner_answers"), [])

    def test_neither_values_nor_credentials_are_kept(self):
        site = self.site()
        kept = json.dumps([dict(r) for r in site.engine.store._all("SELECT * FROM owner_answers")])
        for word in ("north", "south", "alice", "row 1"):
            self.assertNotIn(word, kept)

    def test_somebody_who_is_not_signed_in_is_not_judged(self):
        self.assertEqual(self.site().get("", "/show?id=1")[0], 200)


if __name__ == "__main__":
    unittest.main()
