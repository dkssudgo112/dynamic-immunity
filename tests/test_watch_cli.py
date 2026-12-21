"""Exercise unattended CLI polling and the separate verifier with synthetic inputs."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from unittest.mock import patch
import unittest

from dynamic_immunity import cli
from dynamic_immunity.demo.watch import WITNESS
from test_watch import WatchHome


class Commands(WatchHome, unittest.TestCase):
    def command(self, *args, report=None, expected=0):
        stream = io.TextIOWrapper(io.BytesIO(json.dumps(report).encode("ascii")))
        with stream, patch("sys.stdin", stream), redirect_stdout(io.StringIO()) as out, \
                redirect_stderr(io.StringIO()) as err:
            result = cli.main(["--home", str(self.home), "watch", *map(str, args)])
        self.assertEqual(result, expected, err.getvalue())
        return json.loads(out.getvalue()) if result != 2 else err.getvalue()

    def test_poll_status_and_separate_verifier(self):
        self.start_watch()
        self.assertEqual(self.command("status")["state"], "not_checked")
        (self.home / "independent.json").unlink()
        self.assertEqual(self.command("run", expected=1)["assets"][0]["witness"], "witness_unavailable")
        report = dict(self.report, protections={})
        packet = self.command("attest", WITNESS, "--panel", "export", self.home / "training.json",
                              self.home / "validation.json", report=report)
        self.assertEqual(packet["report"], self.report)
        self.write("independent.json", packet)
        snapshot = self.command("run")
        self.assertEqual(snapshot["assets"][0]["virtual"][0]["state"], "awaiting_approval")
        self.assertEqual(snapshot["assets"], self.command("status")["assets"])
        self.assertNotIn("command", self.command("attest", WITNESS, report=dict(report, command="bad"), expected=2))
