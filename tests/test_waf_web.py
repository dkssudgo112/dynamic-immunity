"""Run against the installed web wheel, with an isolated home and a local calendar."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from dynamic_immunity import cli, config, edge, waf_install, waf_policy
from dynamic_immunity.adapters import http_proxy
from dynamic_immunity.engine import Engine
from test_adapters import QuietServer, request, settle, start
from test_waf_enforcement import Calendar, panel


@unittest.skipUnless(waf_install.BUNDLE.is_dir(), "requires the platform web wheel")
class Web(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "site"
        server = QuietServer(("127.0.0.1", 0), Calendar)
        self.addCleanup(server.server_close)
        self.url = f"http://127.0.0.1:{start(server)}"
        self.addCleanup(server.shutdown)
        self.file = Path(tmp.name) / "validation.jsonl"
        panel(self.file)
        self.call("init", "--no-ai")
        self.assertEqual(config.load(self.home)["waf"]["mode"], "observe")
        rule = dict(id="local.private", title="Private calendar", surface="server", action="deny",
                    match={"field": "path_clean", "op": "eq", "value": "/internal"})
        (self.home / "rules" / "calendar.json").write_text(json.dumps(rule))

    def call(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--home", str(self.home), *args])
        self.assertEqual(code, 0, err.getvalue())
        return out.getvalue()

    def authorize(self):
        report = json.loads(self.call("waf", "validate", str(self.file), "--upstream", self.url,
                                     "--on-error", "deny", "--timeout-ms", "500"))
        self.assertEqual(report["pairs"]["restricted"]["waf_only"], 1)
        self.call("approvals", "approve", report["approval"])
        self.assertTrue(json.loads(self.call("waf", "status"))["enforcement"])

    def exercise(self, port, enforce, store=None):
        Calendar.seen.clear()
        self.assertEqual(request(port, "GET", "/calendar")[0], 200)
        self.assertEqual(request(port, "PATCH", "/calendar")[0], 403 if enforce else 200)
        self.assertEqual(request(port, "POST", "/calendar", b"x"*65537)[0], 503 if enforce else 200)
        if store:
            self.assertTrue(settle(lambda: len(store.corpus("server")) == 1))
            self.assertEqual(store.principal("ip:127.0.0.1")["danger"], 0)
        self.assertEqual(request(port, "GET", "/internal")[0], 403)
        self.assertEqual([r[0] for r in Calendar.seen], ["GET"] if enforce else ["GET", "PATCH", "POST"])

    def test_protect_observe_approve_proxy_and_rollback(self):
        original = http_proxy.GuardServer.serve_forever

        def listen(enforce):
            def run(srv, **kwargs):
                thread = threading.Thread(target=original, args=(srv, .02), daemon=True)
                thread.start()
                try:
                    self.exercise(srv.server_port, enforce)
                    if srv.waf_shadow:
                        srv.waf_shadow.pending.join()
                finally:
                    srv.shutdown()
                    thread.join(5)
            return run

        with patch.object(http_proxy.GuardServer, "serve_forever", listen(False)):
            self.call("protect", "--port", "0", "--upstream", self.url)
        self.assertEqual(json.loads(self.call("waf", "status"))["last_session"]["mode"], "observe")
        self.authorize()
        with patch.object(http_proxy.GuardServer, "serve_forever", listen(True)):
            self.call("proxy", "--engine", "python", "--upstream", self.url, "--listen", "127.0.0.1:0", "--no-defender")
        info = json.loads(self.call("waf", "status"))["last_session"]
        self.check_results(info)
        self.call("waf", "review", info["disagreements"][0]["id"], "restricted")
        self.assertEqual(json.loads(self.call("waf", "status"))["reviewed"], {"di_miss": 1})
        self.call("waf", "mode", "off")
        with patch.object(http_proxy.GuardServer, "serve_forever", listen(False)):
            self.call("protect", "--port", "0", "--upstream", self.url)

    def check_results(self, info):
        self.assertEqual(info["mode"], "enforce")
        self.assertEqual(info["counts"]["failure_denied"], 1)
        self.assertEqual(info["counts"]["waf_denied"], 1)
        self.assertEqual(info["unlabelled"]["waf_only"], 1)
        self.assertEqual(info["unlabelled"]["immunity_only"], 1)
        self.assertTrue(info["disagreements"][0]["rules"])

    @unittest.skipUnless(os.getenv("DI_TEST_EDGE"), "set DI_TEST_EDGE to the built Rust binary")
    def test_native_rust_proxy_uses_matching_grant(self):
        self.authorize()
        engine = Engine.open(self.home)
        self.addCleanup(engine.store.close)
        policy = waf_policy.select(engine, self.url)
        edge.write(edge.snapshot(engine), self.home / "edge" / "policy.json")
        argv = [os.environ["DI_TEST_EDGE"], "proxy", "--home", str(self.home), "--listen", "127.0.0.1:0",
                "--upstream", self.url, "--waf-pin", policy["pin"], "--waf-approval"]
        bad = subprocess.run(argv + ["unapproved"], capture_output=True, timeout=10)
        self.assertNotEqual(bad.returncode, 0)
        with subprocess.Popen([*argv, policy["approval"]], stderr=subprocess.PIPE, text=True) as proc:
            timer = threading.Timer(20, proc.kill)
            timer.start()
            try:
                line = proc.stderr.readline()
                match = re.search(r"on 127\.0\.0\.1:(\d+)", line)
                self.assertTrue(match, line)
                self.exercise(int(match.group(1)), True, engine.store)

                def complete():
                    info = waf_policy.status(engine).get("last_session", {})
                    return info.get("unlabelled", {}).get("total", 0) == 3
                self.assertTrue(settle(complete, 6))
                self.check_results(waf_policy.status(engine)["last_session"])
                # A later, independent DI operator denial must still invalidate that client's earlier sample.
                self.assertEqual(len(engine.store.corpus("server")), 0)
            finally:
                timer.cancel()
                proc.terminate()
