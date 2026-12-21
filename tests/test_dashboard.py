"""The page alone never authorizes reading the queue or spending a grant."""
import http.client
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest

from dynamic_immunity import config
from dynamic_immunity.dashboard import server
from dynamic_immunity.engine import Engine
from dynamic_immunity.outbox import Outbox


class Login(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        config.init_home(home)
        self.engine = Engine.open(home)
        self.addCleanup(self.engine.store.close)
        self.box = Outbox(home, self.engine.config, self.engine.store)
        self.ticket = self.box.request_approval("example", "Local test", "Do nothing", {"action": "example"})
        self.server = server.DashboardServer(("localhost", 0), server.Handler)
        self.addCleanup(self.server.server_close)
        self.server.api = server.Api(self.engine, self.box)
        self.server.cookie_name = "test_session"
        self.codes = []
        self.server.access = server.Access(self.codes.append)
        threading.Thread(target=self.server.serve_forever, args=(.02,), daemon=True).start()
        self.addCleanup(self.server.shutdown)

    def request(self, path, status, headers=None, body=None):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        try:
            data = json.dumps(body) if body is not None else None
            conn.request("POST" if data else "GET", path, data,
                         {"Content-Type": "application/json", **(headers or {})})
            result = conn.getresponse()
            text = result.read().decode()
            self.assertEqual(result.status, status, path)
            return text, result.getheader("Set-Cookie")
        finally:
            conn.close()

    def login(self):
        text, cookie = self.request("/api/session", 200, body={"code": self.codes[0]})
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        return {"X-Immunity-Token": json.loads(text)["token"], "Cookie": cookie.split(";")[0]}

    def test_no_secret_on_page_and_all_routes_require_both_credentials(self):
        html, cookie = self.request("/", 200)
        self.assertIsNone(cookie)
        for hidden in (self.codes[0], self.ticket, "__TOKEN__"):
            self.assertNotIn(hidden, html)
        for path in ("/api/overview", "/api/clients", "/api/incidents", "/api/antibodies",
                     "/api/incident?id=unknown", "/api/approvals", "/metrics"):
            self.request(path, 403)
        for path in ("/api/approvals/decide", "/api/incidents/label", "/api/approvals/ask"):
            self.request(path, 403, body={})
        self.request("/api/session", 403, body={"code": "wrong"})
        auth = self.login()
        self.request("/api/session", 403, body={"code": self.codes[0]})
        for k, v in auth.items():
            self.request("/api/approvals", 403, {k: v})
        self.request("/api/approvals", 403, dict(auth, Host="other.invalid"))
        self.request("/api/approvals", 403, dict(auth, Origin="https://other.invalid"))
        text, _ = self.request("/api/approvals", 200, auth)
        self.assertIn(self.ticket, text)
        body = dict(id=self.ticket, decision="denied")
        reply, _ = self.request("/api/approvals/decide", 200, auth, body)
        self.assertTrue(json.loads(reply)["ok"])
        self.assertEqual(self.box.get(self.ticket)["decision"], "denied")
        self.server.access.expires = 0
        self.request("/api/approvals", 403, auth)

    def test_unused_code_expires(self):
        self.server.access.expires = 0
        self.request("/api/session", 403, body={"code": self.codes[0]})
