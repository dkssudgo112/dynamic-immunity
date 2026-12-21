"""End-to-end advisories, chat approvals, local controls and a harmless update."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import config
from dynamic_immunity.dashboard.server import Api
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.engine import Engine
from dynamic_immunity.feeds import monitor, nginx
from dynamic_immunity.ops import update
from dynamic_immunity.outbox import Outbox
from test_outbox import (OutboxCase, CHECK, CROSS, DISCORD_APPROVER, SLACK_APPROVER,
                         TELEGRAM_APPROVER)

PAGE = """<ul><li><p>Sample issue<br><a>Advisory</a><br>CVE-2099-10001<br>
Not vulnerable: 1.31.11+, 1.30.9+<br>Vulnerable: 1.20.0-1.31.10</p></li>
<li><p>Second issue<br>CVE-2099-10002<br>Not vulnerable: 1.31.11+, 1.30.9+<br>
Vulnerable: 1.30.8, 1.31.1-1.31.10</p></li></ul>"""


class NginxVersions(unittest.TestCase):
    def test_backport_and_mainline_are_independent(self):
        self.assertEqual(len(nginx.parse(PAGE, "1.30.8")), 2)
        self.assertEqual(len(nginx.parse(PAGE, "1.31.10")), 2)
        self.assertEqual(len(nginx.parse(PAGE, "1.30.7")), 1)
        for version in ("1.19.0", "1.30.9", "1.30.10", "1.31.11", "1.32.0"):
            self.assertEqual(nginx.parse(PAGE, version), [])
        for invalid in ("1.30", "1.30.9-ubuntu1", "", "1.30.8; echo"):
            with self.assertRaises(ValueError):
                nginx.installed({"version": invalid})
        with self.assertRaises(ValueError):
            nginx.parse("<html>not an advisory</html>", "1.30.8")


class AdvisoryUpdates(OutboxCase):
    def setUp(self):
        super().setUp()
        self.home = Path(self.tmp.name)
        self.file = self.home / "config.json"
        self.marker = self.home / "ran"
        self.plan = {"watch": {"source": "nginx", "package": "nginx", "ecosystem": "nginx"},
                     "command": [sys.executable, "-c", "open('ran','a').write('1');print('private-output')"],
                     "verify": [sys.executable, "-c", "from pathlib import Path;assert Path('ran').exists()"],
                     "cwd": str(self.home),
                     "rollback": [sys.executable, "-c", "open('rolled-back','w').close()"]}
        settings = {**self.config(), "feeds": {"nginx": {"version": "1.30.8"}},
                    "updates": {"patch-nginx": self.plan}}
        self.file.write_text(json.dumps(settings))
        self.engine = Engine(self.home, config=config.load(self.home), store=self.store, clock=self.clock)
        self.box = Outbox(self.home, self.engine.config, self.store, clock=self.clock)
        self.worker = Defender(self.engine, Roster(self.engine.config, providers=[]), self.box)

    def scan(self):
        with patch.object(nginx, "fetch_page", return_value=PAGE):
            return self.worker._handle("feed", {})

    def approve(self, approval_id):
        self.assertTrue(self.box.decide(approval_id, "approved", "test"))
        self.clock.advance(10)
        self.worker.tick()
        self.worker.pump()

    def test_fan_out_one_plan_then_a_single_run_and_redacted_receipt(self):
        first = self.scan()
        self.assertEqual(first["new_advisories"], 2)
        self.assertEqual(self.scan()["new_advisories"], 0)
        self.assertFalse(self.marker.exists())
        self.assertEqual(len(self.box.pending()), 1)
        a = self.box.get(first["notices"][0]["approval"])
        self.assertEqual({d["channel"] for d in a["deliveries"]}, {"slack", "discord", "telegram", "hook"})
        self.assertEqual(len([d for d in a["deliveries"] if d["can_approve"]]), 3)
        self.assertEqual([d["kind"] for d in self.webhook.documents], ["update", "security.advisory"])
        self.assertEqual(self.webhook.documents[1]["severity"], "critical")
        self.assertEqual(len(self.slack.messages), 2)
        self.assertEqual(len(self.discord.messages), 2)
        self.assertEqual(len(self.telegram.sent), 2)
        self.slack.react(self.slack.messages[0]["ts"], "white_check_mark", SLACK_APPROVER)
        self.discord.react(self.discord.messages[0]["id"], CHECK, DISCORD_APPROVER)
        self.telegram.press(11, TELEGRAM_APPROVER, "di:approve:" + a["id"])
        self.clock.advance(10)
        self.worker.tick()
        self.worker.pump()
        self.assertEqual(self.marker.read_text(), "1")
        result = self.store.get("update_last")
        self.assertTrue(result["verified"])
        self.assertEqual(self.webhook.documents[-1]["kind"], "update.result")
        self.assertNotIn("private-output", json.dumps(self.webhook.documents[-1]))
        self.assertNotIn("private-output", json.dumps(result))
        self.assertTrue(self.worker.execute_approval(self.box.get(a["id"]))["duplicate"])
        self.assertEqual(self.marker.read_text(), "1")
        self.assertEqual(Api(self.engine, self.box).overview()["last_update"], result)

    def test_chat_denial_beats_approval(self):
        identifier = self.scan()["notices"][0]["approval"]
        self.slack.react(self.slack.messages[0]["ts"], "white_check_mark", SLACK_APPROVER)
        self.discord.react(self.discord.messages[0]["id"], CROSS, DISCORD_APPROVER)
        self.clock.advance(10)
        self.worker.tick()
        self.assertEqual(self.box.get(identifier)["decision"], "denied")
        self.assertFalse(self.marker.exists())

    def test_timeout_and_late_decision(self):
        identifier = self.scan()["notices"][0]["approval"]
        self.clock.advance(1801)
        self.worker.tick()
        self.assertFalse(self.box.decide(identifier, "approve", "late"))
        self.assertEqual(self.box.get(identifier)["decision"], "expired")
        self.assertFalse(self.marker.exists())

    def test_no_binding_still_alerts(self):
        self.engine.config["updates"] = {}
        notice = self.scan()["notices"][0]
        self.assertNotIn("approval", notice)
        self.assertEqual(self.box.pending(), [])
        self.assertEqual(self.webhook.documents[0]["kind"], "security.advisory")

    def test_unfixed_advisories_are_never_folded_into_an_update(self):
        page = PAGE + "<li>CVE-2099-99999<br>Not vulnerable: none<br>Vulnerable: all</li>"
        result = monitor.scan(self.engine, self.box, nginx_fetch=lambda: page)
        self.assertEqual(result["new_advisories"], 3)
        self.assertEqual(len(self.box.pending()), 1)
        self.assertEqual(len(self.box.pending()[0]["payload"]["advisory"]["ids"]), 2)
        self.assertFalse(result["notices"][1].get("approval"))

    def test_live_config_changed_after_request(self):
        identifier = self.scan()["notices"][0]["approval"]
        data = json.loads(self.file.read_text())
        data["updates"]["patch-nginx"]["verify"] = [sys.executable, "-c", "pass"]
        self.file.write_text(json.dumps(data))
        self.approve(identifier)
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.store.get("update_last")["done"])

    def test_verification_failure_rolls_back_and_reports(self):
        self.engine.config["updates"]["patch-nginx"]["verify"] = [sys.executable, "-c", "exit(8)"]
        self.approve(self.scan()["notices"][0]["approval"])
        self.assertTrue((self.home / "rolled-back").exists())
        result = self.store.get("update_last")
        self.assertFalse(result["done"])
        self.assertTrue(result["rolled_back"])
        self.assertEqual(self.webhook.documents[-1]["severity"], "critical")

    def test_nginx_still_affected_after_successful_process(self):
        self.engine.config["feeds"]["nginx"] = {"binary": "/example/nginx"}
        with patch.object(nginx, "installed", return_value="1.30.8"):
            self.approve(self.scan()["notices"][0]["approval"])
        self.assertFalse(self.store.get("update_last")["verified"])
        self.assertTrue((self.home / "rolled-back").exists())

    def test_dashboard_approval_and_transactional_handoff(self):
        identifier = self.scan()["notices"][0]["approval"]
        self.assertFalse(Api(self.engine, self.box).decide(identifier, "approved")["ok"])
        self.assertTrue(self.box.decide(identifier, "approved", "operator"))
        with patch.object(self.worker.inbox, "put", side_effect=OSError("simulated interruption")):
            with self.assertRaises(OSError):
                self.worker.pump()
        self.worker.tick()
        self.assertEqual(self.marker.read_text(), "1")

    def test_untrusted_payload_cannot_start_an_update(self):
        a = self.box.get(self.scan()["notices"][0]["approval"])
        a["decision"] = "approved"
        self.assertFalse(update.execute_once(self.engine, self.box, a)["done"])
        self.assertFalse(self.marker.exists())

    def test_osv_exact_binding_and_source_failure(self):
        pkg = {"ecosystem": "PyPI", "name": "imaginary", "version": "1.0"}
        def fetch(url, payload):
            if payload:
                return {"results": [{"vulns": [{"id": "OSV-9999"}]}]}
            return {"id": "OSV-9999", "database_specific": {"severity": "HIGH"},
                    "affected": [{"package": {"name": "imaginary"}, "ranges": [{"events": [{"fixed": "1.1"}]}]}]}
        self.engine.config["updates"]["example"] = {**self.plan, "watch": {
            "source": "osv", "package": "imaginary", "ecosystem": "PyPI"}}
        result = monitor.scan(self.engine, self.box, packages=[pkg], fetch=fetch, nginx_fetch=lambda: "invalid")
        self.assertTrue(result["errors"])
        self.assertEqual(len(self.box.pending()), 1)
        self.assertEqual(self.box.pending()[0]["payload"]["name"], "example")
        self.assertEqual(result["notices"][0]["fixed"], ["1.1"])
