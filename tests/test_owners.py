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

from dynamic_immunity import cli, experience, owners, weak_spots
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
        elif parts.path == "/me":
            data = {"name": who, "role": "admin" if who in ("dana", "erin") else "staff"}
        elif parts.path in ("/admin/memo", "/closed", "/admin/news") and who in ("alice", "bora", "chen") and parts.path != "/admin/news":
            self.send_response(403)         # and forgets everybody else who is no administrator
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif parts.path in ("/admin/memo", "/closed", "/admin/news"):
            data = {"memo": "for administrators"}
        elif parts.path == "/notices":      # hides the notes for administrators from the staff of north and south only
            data = {"notices": [{"audience": "all"}] + [{"audience": "admin"}] * (who not in ("alice", "bora", "chen"))}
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

    def get(self, who, path, headers=()):
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy.server_port, timeout=10)
        try:
            conn.request("GET", path, headers={"Authorization": who, "Accept-Encoding": "br", **dict(headers)} if who else {})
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


class Quiet(App):
    """Never says who anybody is, as many applications."""

    def do_GET(self):
        who, parts = self.headers.get("Authorization", ""), urlsplit(self.path)
        args = {k: v[-1] for k, v in parse_qs(parts.query).items()}
        App.seen.append((who, self.path, None))
        office = PEOPLE.get(who, "guest")
        if parts.path == "/cases/open":
            data = {"case": next((r for r in ROWS if str(r["id"]) == args.get("id")), None)}
        elif parts.path == "/cases/list":
            data = {"cases": [{"office": r["office"]} for r in ROWS if r["office"] == args.get("office", office) and r["office"] != "guest"], "page": args.get("page")}
        elif parts.path == "/office/memo":
            data = {"memos": [{"audience": "admin", "body": "x"}, {"audience": "all", "body": "y"}]}
        elif parts.path == "/policy":
            data = {"policy": "8 to 18", **({"adminNote": "key"} if who not in ("alice", "bora", "chen", "dana") else {})}
        elif parts.path == "/bulletin/admin":
            data = {"notice": "z"}
        elif parts.path == "/tickets":
            data = {"tickets": [{"state": "open" if int(args.get("id", 0)) % 5 else "closed"}]}
        else:
            data = {"news": [{"office": "north"}, {"office": "south"}]}
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def numbered(who, office, admin, path, args, count):
    """An application whose answers name records and never their owner. /cases/view, /donors/view and /bikes/view forget to ask who the client is."""
    offices = ("north", "south", "guest")
    ids = [n for n in range(1, 13) if office in ("all", offices[n % 3])]
    show = lambda numbers: [{"id": n, "title": "row %d" % n} for n in numbers]
    if path == "/me":
        return {"name": who, "office": office, "role": "admin" if admin else "staff"}
    if path in ("/cases/list", "/donors/list"):
        return {"rows": show(ids[:3])}
    if path in ("/cases/view", "/donors/view", "/bikes/view"):
        return {"row": show([int(args.get("id", 0))])}
    if path == "/bikes/list":           # a public list, in which people look for their own office
        return {"bikes": show([n for n in range(1, 13) if offices[n % 3] == args.get("harbour")])}
    if path == "/donors/search":        # shows everybody's donors to everybody, and means to
        return {"rows": show(range(1, 13))}
    if path == "/tickets/latest":       # another one every time
        return {"ticketId": count}
    if path == "/board":                # every office its own, without a number or the name of the office
        return {"lessons": [{"title": "row %d" % n} for n in ids]}
    if path == "/plan":                 # administrators see every office
        return {"plan": [{"office": offices[n % 3], "title": "row %d" % n} for n in (range(1, 13) if admin else ids)]}
    if path == "/notices":              # hides the notice for administrators from the staff, and forgets guests
        return {"notices": [{"title": "all"}] + [{"title": "keys"}] * (admin or office == "guest")}
    if path == "/notes/admin":          # open to all of the staff
        return {"note": "for administrators"}
    return {"news": "x"}


class Numbered(App):
    count = 0

    def do_GET(self):
        who, parts = self.headers.get("Authorization", ""), urlsplit(self.path)
        Numbered.count += parts.path == "/tickets/latest"
        data = numbered(who, PEOPLE.get(who, "guest"), who == "boss", parts.path, {k: v[-1] for k, v in parse_qs(parts.query).items()}, Numbered.count)
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class RecordsThatOnlyHaveANumber(unittest.TestCase):
    def setUp(self):
        self.site = Site("enforce")
        self.site.app.RequestHandlerClass = Numbered
        self.addCleanup(self.site.close)
        own = {"alice": ("north", (3, 6)), "bora": ("north", (12, 3)), "chen": ("south", (1, 4)), "dana": ("south", (10, 1))}
        for _ in range(3):
            for who, (office, ids) in own.items():
                for path in ("/me", "/cases/list", *("/cases/view?id=%d" % n for n in ids), "/bikes/list?harbour=" + office, *("/bikes/view?id=%d" % n for n in ids),
                             "/donors/list", "/donors/search", "/donors/view?id=%d" % ids[0], "/tickets/latest", "/notes/admin"):
                    self.assertEqual(self.site.get(who, path)[0], 200, (who, path))
            self.site.proxy.owners.read_at = -owners.FRESH
            self.site.clock.now += 86400

    def got(self, who, *paths):
        return [self.site.get(who, path)[0] for path in paths]

    def test_a_number_belongs_to_those_who_get_it_for_the_same_question(self):
        self.assertEqual(self.got("mallory", "/cases/view?id=3", "/cases/view?id=%31", "/cases/view?id=2", "/cases/list"), [403, 403, 200, 200])
        self.assertEqual(self.got("alice", "/cases/view?id=6", "/cases/view?id=1", "/cases/view?id=12"), [200, 403, 200])
        self.assertEqual(self.got("newbie", "/cases/view?id=3", "/cases/view?id=1"), [200, 403])     # new, and introduced by /me
        self.assertEqual(self.got("boss", "/cases/view?id=3", "/cases/view?id=1"), [200, 200])      # an administrator
        self.assertEqual(self.site.proxy.owners.records.keys(), {("cases", "id")})
        spot, = weak_spots.listing(self.site.engine)
        self.assertEqual((spot["page"], spot["kind"]), ("/cases/view", "owner"))

    def test_what_people_choose_to_look_at_shows_nobody_whose_it_is(self):
        self.assertEqual(self.got("mallory", "/bikes/list?harbour=north", "/bikes/view?id=3", "/donors/search", "/donors/view?id=3", "/tickets/latest"), [200] * 5)

    def test_what_the_office_of_the_administrators_gets_is_not_for_administrators_only(self):
        for people in (("boss", "alice", "bora"), ("boss", "alice", "bora", "chen")):       # chen is a colleague of the only administrator
            for who in people * 3:
                self.got(who, "/me", "/board?week=1", "/notices")
            self.site.proxy.owners.read_at = -owners.FRESH
            self.assertEqual(self.got("chen", "/board?week=1"), [200])
        self.assertEqual(self.got("mallory", "/notices", "/board?week=1"), [403, 200])
        self.assertEqual(self.got("chen", "/notices"), [200])

    def test_what_administrators_get_of_an_office_that_nobody_else_asked_from_is_not_for_them_only(self):
        for who in ("boss", "alice", "bora", "chen") * 3:
            self.got(who, "/me", "/plan")
        self.site.proxy.owners.read_at = -owners.FRESH
        self.assertEqual(self.got("mallory", "/plan"), [200])       # a guest gets what guests get, which only the administrator got before

    def test_a_stranger_does_not_enter_a_page_for_administrators_that_the_staff_uses(self):
        self.assertEqual([self.got(who, "/notes/admin") for who in ("mallory", "newbie", "alice")], [[403], [200], [200]])

    def test_the_names_of_a_number(self):
        self.assertEqual([owners.record(f) for f in (".id", ".rows[].orderId", ".ticket_no", ".refs[]", ".customer_id", ".idle", ".note")], [True, True, True, False, False, False, False])


class NobodySaysWhoAnybodyIs(unittest.TestCase):
    def site(self, mode="enforce", days=3):
        site = Site(mode)
        site.app.RequestHandlerClass = Quiet
        self.addCleanup(site.close)
        own = {"alice": ("north", (3, 6, 9)), "bora": ("north", (12, 6, 3)), "chen": ("south", (1, 4, 7)), "dana": ("south", (10, 4, 1))}
        for _ in range(days):
            for who, (office, ids) in own.items():
                for path in [*("/cases/open?id=%d" % n for n in ids), "/cases/list?office=" + office, "/cases/list?office=%s&page=2" % office, "/news", "/policy", "/tickets?id=%d" % ids[0], "/tickets?id=%d" % ids[1]]:
                    site.get(who, path)
            site.proxy.owners.read_at = -owners.FRESH
            site.clock.now += 86400
        return site

    def test_habit_shows_an_owner_and_a_tried_question_introduces_new_clients(self):
        site = self.site()
        site.get("alice", "/news")
        sense = site.proxy.owners
        self.assertEqual({page: list(found) for page, found in sense.owned.items()}, {"/cases/open": [".case.office"], "/cases/list": [".cases[].office"]})
        self.assertEqual(sense.fair["office"][0], ("/cases/list", ".cases[].office"))
        self.assertEqual([site.get("mallory", path)[0] for path in ("/cases/open?id=3", "/cases/open?id=1", "/cases/open?id=%31", "/cases/list?office=north")], [403] * 4)
        self.assertEqual([site.get("newbie", path)[0] for path in ("/cases/open?id=3", "/cases/open?id=1", "/cases/list?office=north")], [200, 403, 200])
        self.assertEqual([site.get("mallory", "/tickets?id=%d" % n)[0] for n in (3, 5)], [200, 200])

    def test_the_question_is_tried_in_the_name_of_regulars_and_only_until_it_is_known(self):
        App.seen.clear()
        site = self.site(days=4)
        tried = [who for who, path, _ in App.seen if path == "/cases/list"]
        self.assertEqual(sorted(tried), ["alice", "bora", "chen", "dana"])

    def test_what_says_that_it_is_for_administrators_is_kept_from_strangers(self):
        site = self.site()
        self.assertEqual([site.get("mallory", path)[0] for path in ("/office/memo", "/policy", "/bulletin/admin", "/news")], [403, 403, 403, 200])
        for who in ("alice", "newbie"):         # a regular, and a new colleague, who may well be an administrator
            self.assertEqual([site.get(who, path)[0] for path in ("/office/memo", "/policy", "/bulletin/admin")], [200] * 3, who)
        whys = {a["why"].rpartition(" with its ")[2] for a in map(json.loads, (site.engine.home / "alerts.jsonl").read_text().splitlines()) if a["kind"] == "owner-crossing"}
        self.assertLessEqual({"audience that it is for administrators", "adminnote that it is for administrators"}, whys)

    def test_on_the_first_day_nobody_is_a_stranger(self):
        site = self.site(days=1)
        self.assertEqual([site.get("mallory", path)[0] for path in ("/office/memo", "/bulletin/admin", "/cases/open?id=3")], [200] * 3)

    def test_the_words_of_a_field(self):
        self.assertEqual([owners.words(f) for f in (".policy.adminNote", ".admin_note", ".rows[].AdminOnly[]", ".administer")], [{"admin", "note"}, {"admin", "note"}, {"admin", "only"}, {"administer"}])


class Fields(unittest.TestCase):
    def test_values_are_read_by_where_they_stand(self):
        found = owners.fields(json.dumps({"rows": [{"id": 1, "office": "north"}, {"id": 2, "office": "south"}], "ok": True, "long": "x" * 100}))
        self.assertEqual(found, {".rows[].id": {"1", "2"}, ".rows[].office": {"north", "south"}})
        self.assertEqual(owners.name(".rows[].office"), "office")
        self.assertEqual(owners.fields(b"<html>"), {})
        self.assertEqual(owners.fields("[" * 100000), {})


class Administrators(unittest.TestCase):
    def site(self, mode="enforce", pages=()):
        site = Site(mode)
        self.addCleanup(site.close)
        for who in ("alice", "bora", "chen", "dana"):
            for path in ("/me", "/me", "/me", "/news", "/news", "/news", "/news", "/notices", *pages):
                site.get(who, path)
        site.proxy.owners.read_at = -owners.FRESH
        return site

    def test_a_page_for_administrators_by_its_name_is_closed_to_others_and_open_to_new_administrators(self):
        site = self.site()
        self.assertEqual([site.get("mallory", path)[0] for path in ("/admin/memo", "/admin/memo/", "/admin/memo;v=1", "/admin/memo?x=1")], [403] * 4)
        self.assertEqual((site.get("erin", "/admin/memo")[0], site.get("dana", "/admin/memo")[0]), (200, 200))
        (spot,) = weak_spots.listing(site.engine)
        self.assertEqual((spot["page"], spot["kind"], spot["state"]), ("/admin/memo", "role", "suspected"))      # nobody knows what it would have answered

    def test_asking_for_a_websocket_is_no_way_around(self):
        site = self.site(pages=("/closed",))
        upgrade = {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13"}
        self.assertEqual([site.get("mallory", path, upgrade)[0] for path in ("/admin/memo", "/closed", "/notices")], [403] * 3)
        self.assertEqual((site.get("mallory", "/news", upgrade)[0], site.get("erin", "/admin/memo", upgrade)[0]), (200, 200))

    def test_one_request_is_not_judged_by_what_the_one_before_was(self):
        site = self.site()
        conn = http.client.HTTPConnection("127.0.0.1", site.proxy.server_port, timeout=10)
        self.addCleanup(conn.close)
        for who, path, upgrade in (("dana", "/admin/memo", False), ("mallory", "/admin/memo", True), ("mallory", "/news", True), ("dana", "/notices", True)):
            conn.request("GET", path, headers={"Authorization": who, **({"Connection": "Upgrade", "Upgrade": "websocket"} if upgrade else {})})
            answer = conn.getresponse()
            answer.read()
            self.assertEqual(answer.status, 403 if (who, path) == ("mallory", "/admin/memo") else 200, (who, path))

    def test_a_page_that_the_staff_ordinarily_uses_is_open_whatever_its_name(self):
        site = self.site()
        self.assertEqual(site.get("mallory", "/admin/news")[0], 403)
        site = Site("enforce")
        self.addCleanup(site.close)
        ordinary = ("/me", "/me", "/me", "/news")
        for who in ("dana", "newbie", "boss"):
            for path in ordinary + ("/admin/news",):
                site.get(who, path)
        site.proxy.owners.read_at = -owners.FRESH
        self.assertEqual(site.get("mallory", "/admin/news")[0], 200)

    def test_an_answer_is_withheld_where_everybody_like_the_client_was_turned_away(self):
        site = self.site(pages=("/closed",))
        status, text = site.get("mallory", "/closed")
        self.assertEqual((status, "administrators" in text), (403, False))
        self.assertEqual(site.get("erin", "/closed")[0], 200)
        self.assertEqual([s["state"] for s in weak_spots.listing(site.engine) if s["page"] == "/closed"], ["guarded"])
        weak_spots.review(site.engine)
        self.assertEqual([s["state"] for s in weak_spots.listing(site.engine) if s["page"] == "/closed"], ["guarded"])
        harm = experience.case(site.engine, "closed")["harm"]           # another service may not say who is an administrator
        self.assertEqual([(h["page"], h["requests"][0]["withheld"]) for h in harm], [("/closed", True)])
        self.assertIn("held back only because of what the answer said", experience._harm(harm[0]))
        site.engine.config["server"]["owners"]["mode"] = "observe"
        site.engine.bump_rules()
        weak_spots.review(site.engine)
        self.assertEqual([s["state"] for s in weak_spots.listing(site.engine) if s["page"] == "/closed"], ["open"])

    def test_a_value_that_the_same_question_gets_administrators_only(self):
        site = self.site()
        self.assertEqual(site.get("mallory", "/notices")[0], 403)
        self.assertEqual((site.get("alice", "/notices")[0], site.get("erin", "/notices")[0]), (200, 200))

    def test_a_header_that_claims_an_identity_is_refused_unless_it_is_ordinary_here(self):
        site = self.site()
        for header in ("X-Role", "X-User-Id", "x-admin"):
            self.assertEqual(site.get("mallory", "/news", {header: "admin"})[0], 403, header)
        self.assertEqual(site.get("mallory", "/news", {"X-Request-Id": "1", "X-Theme": "dark"})[0], 200)
        site.get("alice", "/news", {"X-Tenant": "a"})
        self.assertEqual(site.get("alice", "/news", {"X-Tenant": "a"})[0], 403)         # a first time by one person makes nothing ordinary
        fresh = Site("enforce")
        self.addCleanup(fresh.close)
        for who in ("alice", "bora", "chen", "dana") * 9:
            fresh.get(who, "/news", {"X-Tenant": "a"})                                  # a gateway in front adds it to every request
        fresh.proxy.owners.read_at = -owners.FRESH
        self.assertEqual(fresh.get("mallory", "/news", {"X-Tenant": "a"})[0], 200)

    def test_observing_reports_and_passes_on(self):
        site = self.site("observe")
        self.assertEqual((site.get("mallory", "/admin/memo")[0], site.get("mallory", "/news", {"X-Role": "admin"})[0]), (200, 200))
        self.assertEqual(site.get("bora", "/admin/memo?again=1")[0], 403)               # by the application, so there is nothing to repair
        spots = weak_spots.listing(site.engine)
        self.assertEqual({(s["page"], s["kind"], s["state"]) for s in spots}, {("/admin/memo", "role", "open"), ("/news", "role", "open")})
        self.assertEqual([len(s["requests"]) for s in spots], [1, 1])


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
        self.assertEqual((spot["kind"], spot["state"], len(spot["requests"])), ("owner", "guarded", 3))        # %69d=%31 is id=1 again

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
