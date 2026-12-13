"""Endpoint metadata projection, acknowledged retries and authenticated roster-to-host assignments."""
import copy
import json
import os
import secrets
import unittest
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import model, stream
from dynamic_immunity.onboarding import catalogs, fleet, host_agent, host_logs, inventory, receiver, sender
from dynamic_immunity.store import Store

NOW = 1700000000
PEER = "db7.nodes.lab.invalid"
INPUTS = {
    "oslog": {"os": "macos", "subsystem": "org.example.app"},
    "orders": {"os": "linux", "unit": "orders.service"},
    "audit": {"os": "windows", "channel": "Application", "provider": "Lab Fixture", "event_ids": [711]}}
PROFILE = {"protocol": host_agent.PROTOCOL, "tenant": "lab", "group": "hosts", "streams": INPUTS,
           "origin": "https://observer.invalid:8822", "ca": "ca.pem", "key": "host.key", "cert": "host.pem"}
GROUP = {"kind": "host-audit", "id": "hosts", "streams": INPUTS, "max_age": 60,
         "source": {"dns_suffix": "nodes.lab.invalid"}}
WIN_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Lab Fixture"/><EventID Qualifiers="0">711</EventID><Level>2</Level>
<TimeCreated SystemTime="2023-11-14T22:13:20.1569501Z"/><EventRecordID>121</EventRecordID>
<Channel>Application</Channel><Computer>private-device</Computer></System>
<EventData><Data>private-text</Data></EventData></Event>"""


def packet(at=NOW, code="id-711", status="ready"):
    events = [] if code is None else [{"time": at, "code": code, "id": secrets.token_hex(32)}]
    return {"protocol": host_agent.PROTOCOL, "tenant": "lab", "group": "hosts", "profile": model.digest(INPUTS),
            "at": at, "nonce": secrets.token_hex(32), "platform": "windows", "gap": False,
            "channels": {"audit": {"events": events, "status": status}}}


class Readers(unittest.TestCase):
    def test_windows_extracts_only_system_fields_and_checks_scope(self):
        source = INPUTS["audit"]
        ts, ref, code = host_logs._windows_xml(source, WIN_XML)
        self.assertEqual((ts, code), (NOW, "id-711"))
        self.assertNotIn("private", str(ref))
        self.assertEqual(host_logs._windows_xml(dict(source, event_ids=[]), WIN_XML)[2], "error")
        for bad in (WIN_XML.replace("Application", "Other"), WIN_XML.replace("Lab Fixture", "Elsewhere"),
                    WIN_XML.replace("<System>", "<System/><System>"), "<!DOCTYPE foo>" + WIN_XML, "<invalid"):
            with self.assertRaises(ValueError):
                host_logs._windows_xml(source, bad)

    def test_linux_explicit_journal_fields_only_and_repeated_identity(self):
        rows = [model.canonical({"__REALTIME_TIMESTAMP": str(NOW * 10**6), "__CURSOR": "private-position",
                                 "PRIORITY": "3", "MESSAGE": "private-text"})]
        key = secrets.token_bytes(32)
        with patch.object(host_logs, "_local", return_value=rows) as command:
            first, seen = host_logs.collect(INPUTS, key, NOW, {}, local="linux")
            next_pass, _ = host_logs.collect(INPUTS, key, NOW, seen, local="linux")
            self.assertEqual(first["orders"]["events"][0]["code"], "error")
            self.assertEqual(next_pass["orders"]["events"], [])
            self.assertNotIn("private", str([first, seen]))
            self.assertIn("_SYSTEMD_UNIT=orders.service", command.call_args.args[0])
            self.assertIn("--output-fields=PRIORITY", command.call_args.args[0])

    def test_macos_stream_terminator_and_saturation(self):
        item = {"eventType": "logEvent", "subsystem": "org.example.app", "messageType": "Fault",
                "timestamp": "2023-11-14 22:13:20.997531+0000", "threadID": 2, "processID": 17,
                "machTimestamp": 123, "bootUUID": "private-boot", "eventMessage": "private-text"}
        first = model.canonical(item)
        more = model.canonical(dict(item, machTimestamp=124))
        key = secrets.token_bytes(32)
        with patch.object(host_logs, "_local", return_value=[first]):
            channels, _ = host_logs.collect(INPUTS, key, NOW, {}, local="macos")
            self.assertEqual(channels["oslog"]["status"], "unavailable")
        with patch.object(host_logs, "_local", return_value=[first, more, b'{"finished":true}']), \
                patch.object(host_logs, "MAX_RECORDS", 1):
            channels, seen = host_logs.collect(INPUTS, key, NOW, {}, local="macos")
            self.assertEqual(channels["oslog"]["status"], "gap")
            self.assertEqual(len(channels["oslog"]["events"]), 1)
            self.assertNotIn("private", str([channels, seen]))

    def test_closed_channel_selection_and_unavailable_reader(self):
        for entry in (dict(INPUTS["orders"], unit="../orders.service"),
                      dict(INPUTS["oslog"], subsystem='app" OR TRUEPREDICATE'),
                      dict(INPUTS["audit"], provider="other' ]"),
                      {"os": "windows", "channel": "Application", "event_ids": [711]},
                      {"os": "linux", "unit": "orders.service", "cmd": "no"}):
            with self.assertRaises(model.Refused):
                host_logs.validate({"main": entry})
        with self.assertRaises(model.Refused):
            host_logs.collect({"main": INPUTS["orders"]}, b"a"*32, NOW, {}, local="macos")
        with patch.object(host_logs, "_linux", side_effect=PermissionError):
            channels, _ = host_logs.collect(INPUTS, b"a"*32, NOW, {}, local="linux")
        self.assertEqual(channels["orders"], {"status": "unavailable", "events": []})


class Endpoint(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.clock.now = NOW
        self.addCleanup(self.engine.store.close)
        self.root = self.engine.home.parent.resolve()
        self.manifest = self.root/"inventory.json"
        self.cfg = copy.deepcopy(GROUP)
        self.start()

    def start(self, **options):
        self.cfg.update(options)
        self.manifest.write_bytes(model.canonical({"tenant": "lab", "catalogs": [self.cfg]}))
        binding = catalogs.source_binding(self.root, "lab", self.cfg)
        self.queue = receiver.Queue(self.engine, "lab", self.cfg, binding, root=self.root)

    def push(self, data=None, peer=PEER, issued=NOW):
        return self.queue.accept(peer, model.canonical([packet() if data is None else data]), issued=issued)

    def poll(self, **kw):
        result = inventory.reconcile(self.engine, self.manifest, listeners={"hosts": self.queue}, **kw)
        for table in ("incoming_events", "kv"):
            saved = str([tuple(row) for row in self.engine.store._all("SELECT * FROM " + table)])
            for marker in ("private", PEER, "Lab Fixture", "orders.service", "org.example.app"):
                self.assertNotIn(marker, saved)
                self.assertNotIn(marker, str(result))
        return result

    def directory(self, roles=None):
        self.roster = self.root/"roster.json"
        self.asset = {"id": "db7", "role": "workstations", "generation": 1}
        self.extra = {"id": "desk5", "role": "workstations", "generation": 1}
        self.roster.write_bytes(model.canonical([self.asset, self.extra]))
        self.start(group_by="certificate", format="native", zone="terminals", roster={
            "kind": "records", "file": "roster.json", "key": "/id", "role": "/role", "incarnation": "/generation"},
            profiles=roles or {"workstations": {"domain": "host"}})

    def test_certificate_enrollment_silence_loss_recovery_and_duplicate(self):
        self.start(source=dict(GROUP["source"], peers=[PEER]))
        self.assertEqual(self.poll()["host_waiting"], 1)
        self.push(packet(code=None))
        quiet = self.poll()
        self.assertEqual((quiet["reporting_hosts"], quiet["catalog_metrics"], quiet["catalog_events"]), (1, 1, 0))
        first = packet()
        self.push(first)
        self.assertEqual(self.poll()["catalog_events"], 1)
        self.start()
        self.assertEqual(self.push(first)["duplicates"], 1)
        self.assertEqual(self.poll()["systems"][0]["host"]["channels"]["audit"]["received"], 1)
        self.clock.now += 60
        self.assertEqual(inventory.status(self.engine)["reporting_hosts"], 0)
        self.assertEqual(self.poll()["host_stale"], 1)
        self.push(packet(NOW+60, None))
        self.assertEqual(self.poll()["stage"], "connected")
        self.assertEqual(self.poll(require_gates=True)["stages"], {"gate_unverified": 1})

    def test_reject_misrouting_unsolicited_keys_and_unapproved_event_codes(self):
        for change in ({"tenant": "other"}, {"profile": "f"*64}, {"host": "another"},
                       {"at": NOW-300}, {"channels": {}}, {"platform": "linux"}, {"gap": 1}):
            with self.assertRaises(model.Refused):
                self.push(dict(packet(), **change))
        for bad in (packet(code="id-999"), packet(status="fake")):
            with self.assertRaises(model.Refused):
                self.push(bad)
        with self.assertRaises(model.Refused):
            self.push(peer="other.invalid")
        self.assertFalse(self.poll()["total"])

    def test_unavailable_and_gaps_are_drained_and_visible_in_outbox(self):
        outbox = Mock()
        self.push(packet(code=None, status="unavailable"))
        self.assertEqual(self.poll(outbox=outbox)["host_readers_down"], 1)
        self.assertTrue(outbox.notify.called)
        self.push(packet(status="gap"))
        report = self.poll(outbox=outbox)
        self.assertEqual((report["host_gaps"], report["host_pending"]), (1, 0))
        self.assertEqual(inventory.status(self.engine, True)["daily"][0]["host_gaps"], 1)
        self.push(packet(code=None))
        self.assertEqual(self.poll()["stage"], "connected")

    def test_backlog_and_concurrent_device_isolation(self):
        for _ in range(2):
            self.push()
        self.push(peer="different.nodes.lab.invalid")
        result = self.poll()
        self.assertEqual((result["total"], result["host_pending"], result["stage"]), (2, 1, "draining"))
        again = self.poll()
        self.assertEqual((again["host_pending"], again["stage"]), (0, "connected"))
        self.assertEqual(sum(x["host"]["channels"]["audit"]["received"] for x in again["systems"]), 3)

    def test_directory_rollover_denies_reuse_and_rechecks_queued_frames(self):
        self.directory()
        with self.assertRaises(model.Refused):
            self.push()
        self.assertEqual(self.poll()["host_waiting"], 2)
        self.push()
        self.roster.write_bytes(model.canonical([dict(self.asset, generation=2), self.extra]))
        result = self.poll()
        self.assertEqual((result["reporting_hosts"], result["catalog_errors"]), (0, 1))
        self.assertEqual(result["host_pending"], 0)
        with self.assertRaises(model.Refused):
            self.push()
        self.clock.now += 2
        with self.assertRaises(model.Refused):
            self.push(packet(NOW+2))
        self.push(packet(NOW+2), issued=NOW+2)
        self.assertEqual(self.poll()["reporting_hosts"], 1)
        self.roster.write_bytes(model.canonical([self.extra]))
        self.assertEqual(len(self.poll()["removed"]), 1)
        with self.assertRaises(model.Refused):
            self.push(packet(NOW+2))

    def test_only_scoped_approved_signals_reach_central_and_live_site(self):
        self.directory({"workstations": {"domain": "host", "signal": {
            "channel": "managedhost", "map": {"audit.id-711": "host.process"}}}})
        settings = self.root/"channels.json"
        fleet.prepare(self.manifest, settings, sites=["edge=managedhost"])
        cfg = json.loads(self.manifest.read_bytes())
        self.manifest.write_bytes(model.canonical(dict(cfg, forward="channels.json")))
        channels = json.loads(settings.read_bytes())
        site = channels["fleet_sites"]["edge"]
        secrets_env = {channels["identity_env"]: secrets.token_hex(32)}
        for item in (channels, site):
            secrets_env[item["sources"]["managedhost"]["key_env"]] = secrets.token_hex(32)
        with patch.dict(os.environ, secrets_env):
            self.poll()
            self.push()
            current = self.poll()
            self.assertEqual(sum(s["emitted"] for s in current["systems"]), 1)
            for audience, grant in (("central", channels), ("site-edge", site)):
                file = self.engine.home/"connections"/(audience+".jsonl")
                signed = json.loads(file.read_bytes())
                self.assertNotIn('"db7"', json.dumps(signed))
                store = Store(":memory:")
                self.addCleanup(store.close)
                self.assertEqual(stream.accept(store, grant, [signed], NOW)["accepted"], 1)
            self.push(packet(code="info"))
            self.assertEqual(sum(s["emitted"] for s in self.poll()["systems"]), 0)

    def test_unsigned_weak_selectors_cannot_become_fleet_facts(self):
        for value in ("oslog.error", "audit.id-712", "audit.info"):
            with self.assertRaises(model.Refused):
                self.directory({"workstations": {"domain": "host", "signal": {
                    "channel": "managedhost", "map": {value: "host.process"}}}})


    def test_failed_directory_and_stale_grant_refuse_new_frames(self):
        self.directory()
        self.poll()
        self.clock.now += 60
        with self.assertRaises(model.Refused):
            self.push(packet(NOW+60))
        self.poll()
        self.roster.unlink()
        self.assertEqual(self.poll()["catalog_errors"], 1)
        with self.assertRaises(model.Refused):
            self.push(packet(NOW+60))

    def test_receipt_advances_only_after_ack_and_exact_pending_body_is_retried(self):
        config = self.root/"host.json"
        config.write_bytes(model.canonical(PROFILE))
        reads = []
        def sample(streams, key, now, state):
            reads.append(state)
            return packet(now)["channels"], {"done": now}
        deliveries = []
        def deliver(origin, tls, events, *, route):
            deliveries.append((events, route))
            if len(deliveries) == 1:
                raise ConnectionError()
            return {"accepted": 1, "duplicates": 0}
        with patch.object(host_agent, "_context", return_value=(None, "test")), \
                patch.object(host_logs, "platform", return_value="windows"), \
                patch.object(host_logs, "collect", side_effect=sample), patch.object(sender, "_deliver", side_effect=deliver):
            with self.assertRaises(ConnectionError):
                sender.ship(self.engine, config)
            self.clock.now += 10
            sender.ship(self.engine, config)
            self.assertEqual(reads, [{}])
            self.assertEqual(deliveries[0], deliveries[1])
            self.assertEqual(deliveries[0][1], "/v1/host")
            self.clock.now += 10
            sender.ship(self.engine, config)
            self.assertEqual(reads[1], {"done": NOW})

    def test_offline_past_window_reports_gap_instead_of_replaying_old_record(self):
        config = self.root/"host.json"
        config.write_bytes(model.canonical(PROFILE))
        with patch.object(host_agent, "_context", return_value=(None, "test")), \
                patch.object(host_logs, "platform", return_value="windows"), \
                patch.object(host_logs, "_windows", return_value=[]), patch.object(sender, "_deliver") as deliver:
            deliver.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                sender.ship(self.engine, config)
            deliver.side_effect = None
            deliver.return_value = {"accepted": 1, "duplicates": 0}
            self.clock.now += 301
            self.assertEqual(sender.ship(self.engine, config)["stage"], "delivery_gap")
            current, = deliver.call_args.args[2]
            self.assertEqual(current["at"], NOW+301)
            self.assertTrue(current["gap"])
            self.assertEqual(sender.ship(self.engine, config)["stage"], "delivered")

    def test_removed_peer_cannot_replay_and_new_entity_cannot_use_prior_events(self):
        self.directory()
        self.poll()
        self.push()
        self.assertEqual(self.poll()["observing"], 1)
        self.roster.write_bytes(model.canonical([self.extra]))
        self.poll()
        self.roster.write_bytes(model.canonical([self.extra, self.asset]))
        self.poll()
        self.clock.now += 5
        event = packet(self.clock.now)
        event["channels"]["audit"]["events"][0]["time"] = NOW-15
        self.push(event, issued=self.clock.now)
        report = self.poll()
        self.assertEqual(report["catalog_events"], 0)
        self.assertEqual(report["reporting_hosts"], 1)
        current, = (item for item in report["systems"] if item["host"])
        self.assertEqual(current["host"]["channels"]["audit"]["prior_events"], 1)
        self.assertEqual(current["host"]["channels"]["audit"]["received"], 0)
        self.assertFalse(sum(item["records"] for item in report["systems"]))
