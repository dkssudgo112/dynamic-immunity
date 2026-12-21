"""One service, two disposable homes, zero published IDs, credentials or raw samples."""
import copy
import json
import secrets
import threading
import unittest
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory

from dynamic_immunity import config, fleet, knowledge_fleet as relay, knowledge_view
from dynamic_immunity.demo import adapt as demo
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import adapt
from dynamic_immunity.outbox import Outbox


class Transfer(unittest.TestCase):
    def site(self, direction, mode):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name).resolve() / "site"
        demo.create(home, mode)
        config.init_home(home, {"knowledge": {direction: {"reports": self.channel}}})
        engine = Engine.open(home)
        self.addCleanup(engine.store.close)
        return Defender(engine, outbox=Outbox(home, engine.config, engine.store, clock=engine.clock))

    def approve(self, worker, row):
        self.assertTrue(worker.outbox.decide(row["approval"], "approved", "local-owner"))
        return worker.execute_approval(worker.outbox.get(row["approval"]))

    def setUp(self):
        self.channel = secrets.token_hex(32)
        self.hub = self.site("publish", "source")
        self.peer = self.site("subscribe", "runtime")
        self.engine = self.peer.engine
        self.origin = adapt.learn(self.hub, "reports")
        self.publisher = relay.Publisher(self.hub.engine)

    def send(self, body):
        self.request = json.loads(body)
        self.reply = self.publisher.handle("subscriber", self.request)
        return self.reply

    def sync(self):
        return relay.pull(self.engine, self.send, "subscriber")

    def test_signed_exchange_requires_distinct_local_approval_and_rechecks(self):
        self.assertEqual(self.sync()["received"], 0)
        self.assertTrue(self.approve(self.hub, self.origin)["done"])
        token = secrets.token_hex(32)
        server = fleet.make_server(self.hub.engine, ("127.0.0.1", 0), token, hub=self.publisher)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, args=(.02,), daemon=True).start()
        self.addCleanup(server.shutdown)
        send = fleet.http_sender("http://127.0.0.1:" + str(server.server_port), token, "subscriber")
        with self.assertRaises(ValueError):
            send(json.dumps(dict(node="subscriber", push={})).encode())
        self.assertEqual(relay.pull(self.engine, send, "subscriber")["received"], 1)
        self.sync()
        packet = json.dumps([self.reply, self.request])
        for text in ("reports", "claude", "private", "actor", "local-owner", "evidence",
                     "events", "authorization", self.origin["approval"]):
            self.assertNotIn(text, packet)
        result = adapt.learn(self.peer, "reports")
        self.assertEqual(result["state"], "awaiting_approval")
        self.assertEqual(result["candidate"]["author"], "fleet-review")
        self.assertNotEqual(result["approval"], self.origin["approval"])
        self.assertEqual(adapt.scan(self.engine, self.peer.outbox, "reports")["state"], "inactive")
        self.assertTrue(self.approve(self.peer, result)["done"])
        scan = adapt.scan(self.engine, self.peer.outbox, "reports")
        self.assertEqual(scan["state"], "active")
        self.assertFalse(scan["enforcement"])
        self.assertIsNone(relay._offer(self.engine, "reports", self.channel))
        old = copy.deepcopy(self.reply)
        adapt.withdraw(self.hub.engine, self.hub.outbox, "reports")
        self.assertEqual(self.sync()["received"], 0)
        self.assertEqual(adapt.scan(self.engine, self.peer.outbox, "reports")["state"], "paused")
        with self.assertRaises(ValueError):
            relay.pull(self.engine, lambda *_: old, "subscriber")
        nodes = knowledge_view.recent(self.engine.store, self.engine.clock(), "defense")
        self.assertEqual(nodes[0]["status"], "source_withdrawn")

    def test_withdraw_during_human_review_invalidates_ticket(self):
        self.approve(self.hub, self.origin)
        self.sync()
        pending = adapt.learn(self.peer, "reports")
        adapt.withdraw(self.hub.engine, self.hub.outbox, "reports")
        self.sync()
        self.assertFalse(self.peer.outbox.decide(pending["approval"], "approved", "local-owner"))
        self.assertEqual(self.peer.outbox.get(pending["approval"])["decision"], "withdrawn")
        self.assertFalse(self.peer.outbox.pending())
        self.assertFalse(adapt.status(self.engine, self.peer.outbox, "reports")["active"])

    def test_reject_wrong_channels_stale_and_unsolicited_fields(self):
        self.approve(self.hub, self.origin)
        self.sync()
        for edit in ({"extra": "untrusted narrative"}, {"rule": dict(when="unknown", after=[], within=1)},
                     {"channel": "a"*64}, {"receipt": "untrusted"}):
            bad = copy.deepcopy(self.reply)
            bad["offers"][0].update(edit)
            with self.assertRaises(ValueError):
                relay.pull(self.engine, lambda *_: bad, "subscriber")
        pending = adapt.learn(self.peer, "reports")
        self.approve(self.peer, pending)
        with patch.object(self.engine, "clock", return_value=self.engine.clock()+relay.LEASE+1):
            with self.assertRaises(ValueError):
                adapt.scan(self.engine, self.peer.outbox, "reports")
            self.assertEqual(adapt.status(self.engine, self.peer.outbox, "reports")["state"], "stale")

    def test_changed_files_and_no_consent_cannot_supply_knowledge(self):
        self.approve(self.hub, self.origin)
        (self.hub.engine.home/"project"/"reports.py").write_text("changed", encoding="utf-8")
        self.assertEqual(self.sync()["received"], 0)
        self.engine.config["knowledge"]["subscribe"] = {}
        with self.assertRaises(ValueError):
            self.sync()
