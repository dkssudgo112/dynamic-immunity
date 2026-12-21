"""Real CLI paths in a disposable service home."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.demo import virtual_patch as demo
from dynamic_immunity.ops.virtual_patch import in_pilot


class Commands(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve() / "service"
        env = patch.dict(os.environ, {demo.HEALTH: secrets.token_hex(32)})
        env.start()
        self.addCleanup(env.stop)

    def call(self, *args, body=None, code=0):
        out, err = io.StringIO(), io.StringIO()
        stream = io.TextIOWrapper(io.BytesIO(json.dumps(body).encode()))
        with stream, patch("sys.stdin", stream), redirect_stdout(out), redirect_stderr(err):
            got = cli.main(["--home", str(self.home), *map(str, args)])
        self.assertEqual(got, code, (out.getvalue(), err.getvalue()))
        if code == 2:
            return err.getvalue()
        return json.loads(out.getvalue().removeprefix("Recorded.\n"))

    def test_approved_operation_and_authenticated_unhealthy_report(self):
        target = "cloud.write"
        self.call("virtual", "demo", self.home, "--mode", "runtime", "--target", target)
        pending = self.call("virtual", "prepare", "export", "--news", self.home / "news.txt")
        actor = next(f"actor{i}" for i in range(1000) if in_pilot(pending["approval"], f"actor{i}", 20))
        operation = dict(actor=actor, resource="orders", qualifier="private_notes")
        self.assertEqual(self.call("virtual", "check", target, body=operation)["decision"], "pass")
        self.call("approvals", "approve", pending["approval"], "--by", "demo-admin")
        self.assertEqual(self.call("virtual", "check", target, body=operation, code=1)["decision"], "deny")
        state = self.call("virtual", "status", "export")
        self.assertEqual((state["hits"], state["shadow_matches"]), (1, 1))
        self.assertNotIn(os.environ[demo.HEALTH], json.dumps(state))
        report = dict(approval=pending["approval"], proof=pending["proof"], observed=int(time.time()),
                      healthy=False, false_positives=0, samples=4)
        signed = self.call("virtual", "attest", demo.HEALTH, body=report)
        (self.home / "health.json").write_text(json.dumps(signed))
        self.assertEqual(self.call("virtual", "monitor", "export", code=1)["state"], "unhealthy")
        self.assertEqual(self.call("virtual", "check", target, body=operation)["decision"], "pass")

    def test_source_withdrawal_and_no_implicit_cross_service_authority(self):
        self.call("virtual", "demo", self.home, "--mode", "source", "--target", "web.request")
        pending = self.call("virtual", "prepare", "export")
        self.assertEqual(self.call("virtual", "withdraw", "export")["state"], "withdrawn")
        self.assertEqual(self.call("approvals", "show", pending["approval"])["decision"], "withdrawn")
        self.assertNotIn("service.py", str(pending))
        doc = json.loads((self.home / "config.json").read_text())
        doc["virtual_service"] = "other"
        (self.home / "config.json").write_text(json.dumps(doc))
        self.assertIn("service mismatch", self.call("virtual", "prepare", "export", code=2))
