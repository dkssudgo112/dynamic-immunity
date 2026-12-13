"""A local issuer rotates single-use grants. No external service or real credential is involved."""
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from dynamic_immunity.control import model
from dynamic_immunity.demo.onboarding import paired, product_spec
from dynamic_immunity.onboarding import kit, oauth, parameters, trial


def spec_for(origin):
    spec = product_spec()
    doc = spec["openapi"]
    auth = {"type": "oauth2", "flows": {"authorizationCode": {
        "authorizationUrl": origin + "/consent", "tokenUrl": origin + "/tokens",
        "scopes": {"audit.read": "Read events", "ledger.use": "Act as the application"}}}}
    doc["components"]["securitySchemes"] = {"delegated": auth}
    doc["security"] = [{"delegated": ["ledger.use"]}]
    paths = doc["paths"]
    reader = paths["/api/changes"]["get"]
    reader["security"] = [{"delegated": ["audit.read"]}]
    reader["parameters"] = [{"name": "cursor", "in": "query", "schema": {"type": "string"}}]
    spec["integration"]["pagination"] = {"cursor": "cursor", "next": "next", "max_pages": 3}
    action = paths.pop("/api/exportReport")
    action["post"]["parameters"] = [
        {"in": "path", "name": "account", "schema": {"type": "string"}, "required": True},
        {"in": "query", "name": "limit", "schema": {"type": "integer", "minimum": 1, "maximum": 40}},
        {"in": "query", "name": "signed", "schema": {"type": "boolean"}},
    ]
    paths["/teams/{account}/export"] = action
    return spec


class OAuth(unittest.TestCase):
    def setUp(self):
        self.issued = []
        self.calls = []
        self.fail = None
        self.unauthorized = 0
        self.loop = False
        self.replacement = secrets.token_hex(32)
        self.initial = secrets.token_hex(32)
        env = patch.dict(os.environ, DI_PRODUCT_REFRESH=self.initial, DI_PRODUCT_SECRET=secrets.token_hex(32))
        env.start()
        self.addCleanup(env.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.directory = self.root / "oauth"
        case = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def answer(self, data, status=200):
                body = model.canonical(data)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                if self.path == "/tokens":
                    form = parse_qs(data.decode())
                    expected = case.replacement if case.issued else case.initial
                    token = form["refresh_token"][0]
                    case.issued.append((token == expected, self.headers.get("Authorization", "").startswith("Basic ")))
                    if case.fail == "abort":
                        self.connection.close()
                        return
                    if case.fail == "revoke" or token != expected:
                        self.answer({"error": "invalid_grant"}, 400)
                        return
                    case.replacement = secrets.token_hex(32)
                    time.sleep(.03)
                    self.answer({"access_token": "access-" + str(len(case.issued)), "refresh_token": case.replacement,
                                 "expires_in": 300, "token_type": "Bearer",
                                 "scope": "other" if case.fail == "scope" else form["scope"][0]})
                    return
                case.calls.append((self.path, self.headers["Authorization"], json.loads(data)))
                self.answer({"ok": True}, 401 if case.unauthorized else 200)

            def do_GET(self):
                case.calls.append((self.path, self.headers["Authorization"]))
                if case.unauthorized:
                    case.unauthorized -= 1
                    self.answer({}, 401)
                    return
                page = 2 if parse_qs(urlsplit(self.path).query).get("cursor") else 1
                self.answer({"entries": [{"page": page}], "next": "next & more" if case.loop or page == 1 else None})

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        self.origin = f"http://127.0.0.1:{server.server_port}"
        self.spec = spec_for(self.origin)
        self.binding = kit.manifest(self.spec)
        self.endpoint = self.binding["interface"]["collector"]

    def setup_grant(self, role="reader"):
        report = oauth.initialize(self.binding, self.directory, role=role, product=self.origin,
                                  token_url=self.origin + "/tokens", client_id="demo-client",
                                  refresh_env="DI_PRODUCT_REFRESH", secret_env="DI_PRODUCT_SECRET")
        self.assertNotIn(self.initial, str(report))
        return oauth.Session(self.binding, role, self.origin, self.directory)

    def test_serializes_concurrent_workers_and_rotates_once(self):
        grant = self.setup_grant()
        with ThreadPoolExecutor(max_workers=10) as pool:
            grants = list(pool.map(lambda i: grant.bearer(self.endpoint), range(20)))
        self.assertEqual(set(grants), {("access-1", 1)})
        self.assertEqual(self.issued, [(True, True)])
        grant.invalidate(1)
        other = oauth.Session(self.binding, "reader", self.origin, self.directory)
        self.assertEqual(other.bearer(self.endpoint), ("access-2", 2))
        grant.invalidate(1)
        self.assertEqual(grant.bearer(self.endpoint), ("access-2", 2))
        self.assertEqual(self.issued, [(True, True), (True, True)])
        self.assertNotIn(self.initial, str(oauth.status(self.directory)))
        self.assertNotIn(self.replacement, str(oauth.status(self.directory)))

    def test_live_get_recovery_cursor_and_no_stale_authorization(self):
        grant = self.setup_grant()
        self.unauthorized = 1
        self.assertEqual(kit.collect(self.binding, self.origin, grant), [{"page": 1}, {"page": 2}])
        self.assertEqual(self.calls, [("/api/changes", "Bearer access-1"), ("/api/changes", "Bearer access-2"),
                                      ("/api/changes?cursor=next%20%26%20more", "Bearer access-2")])
        self.assertEqual(oauth.status(self.directory)["generation"], 2)

    def test_second_401_stops_and_mutations_are_never_replayed(self):
        grant = self.setup_grant("service")
        action = self.binding["interface"]["operations"]["exportReport"]
        args = {"path": {"account": "north"}, "params": {"signed": True, "limit": 7}, "data": {"ok": 1}}
        route, data = parameters.render(action, args)
        self.unauthorized = 1
        with self.assertRaises(model.Refused):
            kit._exchange(self.origin, dict(action, path=route), grant, model.canonical(data))
        self.assertEqual(self.calls, [("/teams/north/export?limit=7&signed=true", "Bearer access-1", {"ok": 1})])
        self.assertEqual(len(self.issued), 1)

    def test_repeated_401_on_a_read_stops_after_one_retry(self):
        session = self.setup_grant()
        self.unauthorized = 3
        with self.assertRaises(model.Refused):
            kit.collect(self.binding, self.origin, session)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(len(self.issued), 2)

    def test_product_key_paths_cannot_repurpose_model_credentials(self):
        with self.assertRaises(model.Refused):
            kit._exchange(self.origin, {"header": "Authorization"}, "CLAUDE_CODE_OAUTH_TOKEN")
        self.assertFalse(self.calls)

    def test_no_cursor_loop_or_partial_output(self):
        grant = self.setup_grant()
        self.loop = True
        with self.assertRaises(model.Refused):
            kit.snapshot(self.spec, self.origin, grant, self.root / "inbox")
        self.assertFalse(list((self.root / "inbox").iterdir()))

    def test_stale_scope_and_ambiguous_refresh_fail_closed(self):
        for state in ("revoke", "abort", "scope"):
            self.directory = self.root / state
            self.fail = state
            self.issued.clear()
            grant = self.setup_grant()
            for _ in range(2):
                with self.assertRaisesRegex(model.Refused, "authoriz"):
                    grant.bearer(self.endpoint)
            self.assertEqual(len(self.issued), 1)
            self.assertEqual(oauth.status(self.directory)["status"], "reauthorize")

    def test_wrong_contract_role_endpoint_and_ai_credentials(self):
        grant = self.setup_grant()
        with self.assertRaises(model.Refused):
            kit.collect(self.binding, "https://other.invalid", grant)
        with self.assertRaises(model.Refused):
            kit.collect(dict(self.binding, contract="other"), self.origin, grant)
        for role, origin in (("reader", "https://example.invalid"), ("service", self.origin)):
            other = oauth.Session(self.binding, role, origin, self.directory)
            with self.assertRaises(model.Refused):
                other.bearer({"oauth": other.grant})
        with self.assertRaises(model.Refused):
            oauth._credential("CLAUDE_CODE_OAUTH_TOKEN")
        for url in ("https://auth.openai.com/token", "https://claude.ai/login", "https://login.invalid#x",
                    "http://login.invalid/token", "https://login.invalid/token?secret=oops", "https://a@b/c"):
            with self.assertRaises(model.Refused):
                oauth.endpoint(url)
        self.assertFalse(self.issued)
        if os.name != "nt":
            grant.path.chmod(0o644)
            with self.assertRaises(model.Refused):
                grant.bearer(self.endpoint)

    def test_path_boundaries_and_paired_evaluation(self):
        action = self.binding["interface"]["operations"]["exportReport"]
        for group in ({"path": {"account": value}, "data": {}, "params": {}} for value in
                      (".", "..", "../abc", "id%2f", "name?x", "a/b", "a\\\\b", "a#fragment", 1)):
            with self.assertRaises(model.Refused):
                parameters.render(action, group)
        for values in ({"limit": True}, {"limit": 100}, {"query": "ignored"}, {"signed": "true"}):
            with self.assertRaises(model.Refused):
                parameters.render(action, {"path": {"account": "ok"}, "params": values, "data": {}})
        rows = paired("dev")
        for row in rows:
            if row["request"]["operation"] == "exportReport":
                row["request"]["body"] = {"path": {"account": "demo"}, "params": {}, "data": row["request"]["body"]}
        candidate = trial.inspect_candidate(self.spec, rows)[0]
        self.assertTrue(trial.good(candidate["holdout"]))

    def test_actual_cli_read_with_two_independent_processes(self):
        spec = self.root / "spec.json"
        spec.write_bytes(model.canonical(self.spec))
        cmd = [sys.executable, "-m", "dynamic_immunity", "onboard"]
        result = subprocess.run(cmd + ["oauth-init", str(spec), str(self.directory), "--origin", self.origin,
                                      "--token-url", self.origin + "/tokens", "--role", "reader", "--client-id",
                                      "example", "--refresh-env", "DI_PRODUCT_REFRESH"], capture_output=True, check=True)
        self.assertNotIn(self.initial.encode(), result.stdout)
        def run(index):
            proc = subprocess.run(cmd + ["pull", str(spec), str(self.root / f"inbox{index}"), "--origin",
                                         self.origin, "--oauth", str(self.directory)], check=True, capture_output=True)
            return json.loads(proc.stdout)["records"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(list(pool.map(run, (1, 2))), [2, 2])
        self.assertEqual(self.issued, [(True, False)])
