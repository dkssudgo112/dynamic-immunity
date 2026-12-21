"""Offline operator workflow for signed inventories and approved long-term rules."""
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

from dynamic_immunity import cli, config
from dynamic_immunity.control.long_cases import DAY


class Commands(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve() / "lab"

    def call(self, *args, data=None, code=0):
        out, err = io.StringIO(), io.StringIO()
        stdin = io.TextIOWrapper(io.BytesIO(json.dumps(data).encode()))
        with stdin, redirect_stdout(out), redirect_stderr(err), patch("sys.stdin", stdin):
            status = cli.main(["--home", str(self.home), *map(str, args)])
        self.assertEqual(status, code, (out.getvalue(), err.getvalue()))
        if code == 2:
            return err.getvalue()
        return json.loads(out.getvalue().removeprefix("Recorded.\n"))

    def test_signed_drift_and_cleartext_stays_at_collector(self):
        env = {key: secrets.token_hex(32) for key in ("DI_STATE_TEST", "DI_ALIAS_TEST")}
        spec = dict(source="audit", zone="security", key_env="DI_STATE_TEST")
        control = dict(tenant="demo", audience="central", identity_env="DI_ALIAS_TEST", inventory=spec,
                       history_days=180, learn=False)
        config.init_home(self.home, {"control": control})
        with patch.dict(os.environ, env):
            baseline = [dict(actor="operator", kind="logging", object="security-events", state="enabled")]
            extra = dict(actor="operator", kind="startup", object="new-record", state="enabled")
            enrolled = self.call("control", "baseline-state", data=baseline)
            spec.update(baseline=str(self.home / "base.json"), fingerprint=enrolled["fingerprint"],
                        snapshot=str(self.home / "current.json"))
            Path(spec["baseline"]).write_text(json.dumps(enrolled))
            config.init_home(self.home, {"control": control})
            incoming = dict(complete=True, observed=int(time.time()), items=baseline + [extra])
            current = self.call("control", "attest-state", data=incoming)
            Path(spec["snapshot"]).write_text(json.dumps(current))
            self.assertEqual(self.call("control", "tick")["inventory"]["added"], 1)
            report = self.call("control", "inventory")
            self.assertEqual(report["state"], "drift")
            self.assertFalse(report["changes"][0]["confirmed"])
            for value in ["operator", "new-record", "security-events", *env.values()]:
                self.assertNotIn(value, str([enrolled, current, report]))
            text = self.call("control", "attest-state", data=dict(incoming, complete=False), code=2)
            self.assertNotIn("new-record", text)

    def test_long_demo_approved_alert_carries_only_the_ordered_timeline(self):
        self.call("adapt", "demo", self.home, "--mode", "source", "--long-term")
        record = self.call("adapt", "learn", "reports")
        self.assertEqual(record["context"]["history_days"], 180)
        self.call("approvals", "approve", record["approval"], "--by", "simulation")
        self.assertEqual(self.call("adapt", "scan", "reports")["alerts"], 3)
        alert = self.call("adapt", "status", "reports")["alerts"][0]
        self.assertEqual(alert["span_seconds"], 59 * DAY)
        self.assertEqual([r["fact"] for r in alert["timeline"]], ["iam.risk", "host.process", "database.bulk"])
