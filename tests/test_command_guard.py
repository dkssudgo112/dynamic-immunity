"""Checks on authenticated streams have distinct proof from successful admission."""
import asyncio
import hashlib
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import test_stream_access as streams
from test_engine import tearDownModule  # noqa: F401

from dynamic_immunity.control import cache_wire, command_guard as guard, command_wire as wire, commands, managed
from dynamic_immunity.control.model import canonical
from dynamic_immunity.onboarding import cli, inventory, stream_access

REDIS = {"protocol": "redis", "mode": "gate", "max_batch": 2, "reads_per_second": 3,
         "namespaces": {"orders": {"prefix": "o:", "commands": ["GET", "SET", "MGET", "MSET", "DEL", "HMGET"]},
                        "invoices": {"prefix": "i:", "commands": ["GET"]}}}
SQL = b"SELECT amount FROM amounts WHERE id=$1"
PG = {"protocol": "postgresql", "mode": "gate", "max_batch": 10, "reads_per_second": 100,
      "statements": {hashlib.sha256(SQL).hexdigest(): {"resource": "amounts", "target": "service.read", "units": 2}}}
ADAPTER = {"system": "cache", "port": 8181, "key_env": "DI_COMMAND_CACHE", "contract": "b"*64,
           "targets": ["service.read"]}


class Contracts(unittest.TestCase):
    def test_example_plan_can_only_activate_reviewed_protocols(self):
        plan = json.loads((Path(__file__).resolve().parents[1]/"docs"/"stream-command-plan.json").read_bytes())
        access = {"node": "office", "service_suffix": "apps.example.invalid", "share_attempts": False, "plan": plan}
        stream_access.validate_access(access)
        for rule in plan["inspection"].values():
            self.assertEqual(rule["mode"], "observe")
            rule["mode"] = "gate"
        stream_access.validate_access(access)
        for channel, query in (("records", SQL), ("sales", SQL.replace(b"$1", b"?"))):
            self.assertTrue(commands.sql_command(plan["inspection"][channel], query, prepared=True).approved)
        plan["inspection"]["records"] = REDIS
        with self.assertRaises(ValueError):
            stream_access.validate_access(access)

    def test_only_explicit_targets_and_disjoint_prefixes(self):
        commands.validate(REDIS)
        commands.validate({**PG, "adapter": ADAPTER})
        self.assertEqual(commands.operation_scope(REDIS), ["service.access", "service.read", "service.write"])
        self.assertEqual(commands.operation_scope(dict(REDIS, mode="observe")), ["service.access"])
        for bad in (
            dict(REDIS, reads_per_second=True), dict(REDIS, max_batch=0), dict(REDIS, mode="always"),
            dict(REDIS, namespaces={}), dict(REDIS, statements=PG["statements"]),
            dict(REDIS, adapter=ADAPTER, mode="observe"), dict(REDIS, adapter=dict(ADAPTER, port=0)),
            dict(REDIS, adapter=dict(ADAPTER, targets=["service.admin"])),
            dict(REDIS, adapter=dict(ADAPTER, key_env="PATH")),
            dict(PG, statements={"SELECT 1": {}}), dict(PG, protocol="generic"),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                commands.validate(bad)
        for alias, prefix, verb in (("other", "a:", "GET"), ("keys", "o:x", "GET"),
                                    ("keys", "", "GET"), ("keys", "a:", "UNKNOWN")):
            with self.assertRaises(ValueError):
                commands.validate(dict(REDIS, namespaces={**REDIS["namespaces"],
                                  alias: {"prefix": prefix, "commands": [verb]}}))

    def test_binary_keys_batch_and_control_arguments(self):
        def parse(*args):
            return commands.redis_command(REDIS, args)
        self.assertIsNone(parse(b"AUTH", b"account", b"credential"))
        self.assertIsNone(parse(b"HELLO", b"3"))
        self.assertIsNone(parse(b"CLIENT", b"SETINFO", b"LIB-NAME", b"library"))
        self.assertEqual(parse(b"get", b"o:\x00").resource, "orders")
        self.assertEqual(parse(b"HMGET", b"o:1", b"a", b"b").units, 2)
        self.assertEqual(parse(b"MSET", b"o:1", b"i:1", b"o:2", b"v").units, 2)
        for op in (parse(b"MSET", b"o:1", b"v", b"i:1", b"v"), parse(b"DEL", b"o:1", b"i:1"),
                   parse(b"MGET", b"o:1", b"none"), parse(b"SET", b"i:2", b"v"),
                   parse(b"SET", b"o:1", b"v", b"GET"), parse(b"CLIENT", b"TRACKING"), parse(b"SCAN", b"0"), parse(b"\xff")):
            self.assertFalse(op.approved)
        with self.assertRaises(ValueError):
            parse(b"MSET", b"o:1")

    def test_statement_id_preserves_exact_bytes_and_has_no_text(self):
        out = io.StringIO()
        with patch.object(cli.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(SQL))), redirect_stdout(out):
            self.assertEqual(cli.run(SimpleNamespace(task="statement-id")), 0)
        self.assertNotIn(SQL.decode(), out.getvalue())
        self.assertIn(json.loads(out.getvalue())["sha256"], PG["statements"])
        self.assertEqual(commands.sql_command(PG, SQL, prepared=True).units, 2)
        for text in (SQL+b" ", SQL+b"\n", SQL.lower(), SQL+b"\0", SQL+b"; SELECT 1"):
            self.assertFalse(commands.sql_command(PG, text).approved)


class Inspection(streams.Site):
    inspection = {"front": REDIS}

    def run_command(self, session, *args):
        return guard.check(self.gate, session, commands.redis_command(REDIS, args))

    def receipt(self):
        self.assertEqual(self.gate.refresh()["stage"], "ready")
        report = self.poll()
        return report, next(x["command_checks"] for x in report["systems"] if "command_checks" in x)

    def test_sharing_requires_both_permissions_and_a_pinned_scope(self):
        access = self.cfg["access"]
        for change in ({"front": dict(REDIS, share_findings=True)}, {"missing": REDIS}):
            with self.assertRaises(ValueError):
                stream_access.validate_access(dict(access, share_attempts=False, plan=dict(access["plan"], inspection=change)))
        self.site.cfg["fleet_gate"]["routes"]["front"]["targets"] = ["service.access"]
        with self.assertRaises(ValueError):
            managed._settings(self.site.cfg)

    def test_rate_aggregates_connections_by_member_and_certificate(self):
        first, _ = self.admit()
        second, _ = self.admit()
        other, _ = self.admit(actor="west.staff.example.invalid")
        self.assertTrue(self.run_command(first, b"MGET", b"o:1", b"o:2"))
        self.assertTrue(self.run_command(second, b"GET", b"o:2"))
        self.assertFalse(self.run_command(first, b"GET", b"o:3"))
        self.assertTrue(self.run_command(other, b"GET", b"o:3"))
        self.clock.now += 1.2
        self.assertTrue(self.run_command(second, b"GET", b"o:3"))
        report, counts = self.receipt()
        self.assertEqual((counts["verified"], counts["denied"], counts["burst"]), (5, 1, 1))
        self.assertEqual(report["stream_command_gates"], 1)
        self.assertEqual(report["stream_emitted"], 2)
        self.assertNotIn(b"service.bulk", self.central.read_bytes())
        self.clock.now += 31
        stale = inventory.status(self.engine)
        self.assertEqual(stale["stream_command_gates"], 0)
        self.assertFalse(any("command_checks" in row for row in stale["systems"]))

    def test_handshake_and_partial_checks_are_not_complete_and_adapter_loss_is_visible(self):
        user, _ = self.admit()
        self.gate.stream_stats.backend(user, self.clock.now, opened=True)
        self.gate.refresh()
        self.assertEqual(self.poll()["stages"]["awaiting_commands"], 1)
        self.assertTrue(self.run_command(user, b"GET", b"o:1"))
        report, _ = self.receipt()
        self.assertEqual(report["unchecked_by_target"], {"service.write": 1})
        self.assertTrue(self.run_command(user, b"SET", b"o:1", b"v"))
        report, _ = self.receipt()
        self.assertNotIn("awaiting_commands", report["stages"])
        self.gate.inspections["front"] = dict(REDIS, adapter=ADAPTER)
        with patch.object(guard.client, "command_verdict", return_value=False):
            self.assertFalse(self.run_command(user, b"GET", b"o:1"))
        report, _ = self.receipt()
        self.assertEqual(report["stages"]["command_policy_unavailable"], 1)
        self.assertEqual(report["stream_command_gates"], 0)
        with patch.object(guard.client, "command_verdict", return_value={"revision": 1, "denied": False}):
            self.assertTrue(self.run_command(user, b"GET", b"o:1"))
        report, counts = self.receipt()
        self.assertEqual((report["stream_command_gates"], counts["adapter_errors"]), (1, 1))

    def test_unknown_invalid_and_unavailable_are_not_coverage(self):
        user, _ = self.admit()
        guard.invalid(self.gate, user)
        self.assertFalse(self.run_command(user, b"QUERY", b"raw"))
        self.gate.inspections["front"] = dict(REDIS, adapter=ADAPTER)
        with patch.object(guard.client, "command_verdict", return_value=False):
            self.assertFalse(self.run_command(user, b"GET", b"o:1"))
        report, counts = self.receipt()
        self.assertEqual((counts["invalid_frames"], counts["unknown"], counts["adapter_errors"]), (1, 1, 1))
        self.assertEqual((counts["verified"], counts["seen"], report["stream_command_gates"]), (0, 2, 0))
        self.assertEqual(sum(item.get("gate", {}).get("checks", 0) for item in report["systems"]), 1)

    def test_signed_product_refusal_and_withdrawal_during_check(self):
        user, _ = self.admit()
        self.gate.inspections["front"] = dict(REDIS, adapter=ADAPTER)
        with patch.object(guard.client, "command_verdict", return_value={"revision": 2, "denied": True}) as call:
            self.assertFalse(self.run_command(user, b"GET", b"o:1"))
            self.assertFalse(self.run_command(user, b"MGET", b"o:1", b"o:2", b"o:3"))
            call.assert_called_once()
        _, counts = self.receipt()
        self.assertEqual((counts["adapter_denied"], counts["adapter_errors"], counts["denied"]), (1, 0, 2))
        self.clock.now += 2

        def revoke(*args):
            self.signal()
            return {"revision": 2, "denied": False}
        with patch.object(guard.client, "command_verdict", side_effect=revoke), self.assertRaises(ValueError):
            self.run_command(user, b"GET", b"o:1")
        self.assertTrue(user.revoked.is_set())

    def test_independent_signal_and_bulk_fact_contain_only_the_risky_principal(self):
        self.site.active["clauses"] = [["network.alert", "service.bulk"]]
        user, _ = self.admit()
        peer, _ = self.admit()
        other, _ = self.admit(actor="west.staff.example.invalid")
        self.assertEqual(self.signal()["accepted"], 1)
        self.assertFalse(user.revoked.is_set())
        self.assertTrue(self.run_command(user, b"GET", b"o:1"))
        self.assertFalse(self.run_command(user, b"MGET", b"o:1", b"o:2", b"o:3"))
        self.assertTrue(user.revoked.is_set() and peer.revoked.is_set())
        self.assertTrue(self.run_command(other, b"GET", b"o:1"))
        self.assertIsNone(self.admit())

    def test_previous_member_session_cannot_issue_a_command_after_reassignment(self):
        user, _ = self.admit()
        self.rows = [streams.B]
        self.poll()
        with self.assertRaises(ValueError):
            self.run_command(user, b"SET", b"o:1", b"value")
        self.assertEqual(guard.samples(self.site, "front", 1), [])

    def test_samples_are_local_bounded_and_have_no_product_arguments(self):
        user, _ = self.admit()
        with patch.object(guard, "SAMPLES", 2):
            for i in range(4):
                self.assertTrue(self.run_command(user, b"SET", b"o:sensitive", b"private-value"))
        samples = guard.samples(self.site, "front", 10)
        self.assertEqual(len(samples), 2)
        self.assertNotEqual(samples[0]["id"], samples[1]["id"])
        self.assertEqual(samples[-1]["event"]["pattern"], "seen")
        self.assertTrue(all(row["actor"] == user.subject and "label" not in row for row in samples))
        self.receipt()
        data = canonical(samples) + self.central.read_bytes() + self.gate.receipts.read_bytes()
        for fragment in (b"private-value", b"sensitive", user.actor.encode()):
            self.assertNotIn(fragment, data)
        with self.assertRaises(ValueError):
            guard.samples(self.site, "data", 1)
        self.clock.now += guard.RETENTION + 1
        self.assertEqual(guard.samples(self.site, "front", 100), [])

    def test_anomalous_usage_emits_bounded_facts_without_automatic_denial(self):
        user, _ = self.admit()
        self.gate.inspections["front"] = dict(REDIS, reads_per_second=100, max_batch=10, share_findings=True)
        for i in range(9):
            self.assertTrue(self.run_command(user, b"GET", b"o:1"))
            self.clock.now += 1
        self.assertTrue(self.run_command(user, b"MGET", *([b"o:1"] * 9)))
        event = guard.samples(self.site, "front", 1)[0]["event"]
        self.assertEqual((event["pace"], event["pattern"]), ("surge", "new"))
        self.assertTrue(self.run_command(user, b"MGET", *([b"o:1"] * 9)))
        report, counts = self.receipt()
        self.assertEqual((counts["denied"], counts["burst"], counts["unusual"]), (0, 2, 2))
        self.assertEqual(report["stream_emitted"], 3)
        self.assertIn(b"service.bulk", self.central.read_bytes())
        self.assertIn(b"service.anomaly", self.central.read_bytes())


class Observe(streams.Site):
    inspection = {"front": dict(REDIS, mode="observe")}

    def test_observation_cannot_issue_commands_or_claim_a_gate(self):
        user, _ = self.admit()
        self.assertTrue(guard.check(self.gate, user, commands.redis_command(REDIS, [b"GET", b"outside"])))
        self.gate.refresh()
        report = self.poll()
        self.assertEqual((report["stream_command_observers"], report["stream_command_gates"]), (1, 0))
        row = next(item for item in report["systems"] if "command_checks" in item)
        self.assertEqual(row["gate"]["targets"], ["service.access"])
        self.assertEqual(row["command_checks"]["would_deny"], 1)
        self.assertEqual(row["command_checks"]["denied"], 0)
        self.assertEqual(report["stream_emitted"], 1)


def reader(raw):
    result = asyncio.StreamReader()
    result.feed_data(raw)
    result.feed_eof()
    return result


def writer():
    return SimpleNamespace(write=Mock(), drain=AsyncMock())


def frame(kind, body=b""):
    return kind + (4+len(body)).to_bytes(4, "big") + body


class Frames(unittest.IsolatedAsyncioTestCase):
    async def test_redis_fragmentation_and_complete_denial_before_any_denied_byte(self):
        source = asyncio.StreamReader()
        target = writer()
        auth = cache_wire.encode_redis([b"AUTH", b"not-a-feature"])
        put = cache_wire.encode_redis([b"SET", b"o:\x00", b"value\r\nwith lines"])
        denied = cache_wire.encode_redis([b"DEL", b"o:1", b"other"])
        check = AsyncMock(side_effect=lambda op: op.approved)
        task = asyncio.create_task(cache_wire.relay_requests(source, target, lambda: True, REDIS, check))
        source.feed_data(auth+put[:-1])
        await asyncio.sleep(0)
        self.assertEqual(target.write.call_count, 1)
        source.feed_data(put[-1:]+denied+b"PING\r\n")
        with self.assertRaises(ValueError):
            await task
        self.assertEqual([entry.args[0] for entry in target.write.call_args_list], [auth, put])
        self.assertEqual(check.await_count, 2)
        self.assertNotIn("not-a-feature", repr(check.await_args_list))

    async def test_redis_bad_frames_and_late_revocation(self):
        for raw in (b"*0\r\n", b"*1025\r\n", b"*2\r\n$3\r\nGET\r\n$1048576\r\n",
                    b'*1\r\n$-1\r\n', b'GET "quoted"\r\n', b"GET a\nPING\r\n", b"*1\r\n$3\r\nGETxx"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                await cache_wire.redis_frame(reader(raw))
        dest = writer()
        with self.assertRaises(ValueError):
            await cache_wire.relay_requests(reader(b"GET o:1\r\n"), dest, lambda: False, REDIS, AsyncMock(return_value=True))
        dest.write.assert_not_called()

    async def test_pg_rejects_nested_encryption_and_unknown_prepares(self):
        dest = writer()
        check = AsyncMock(return_value=False)
        with self.assertRaises(ValueError):
            await wire._postgres(reader(frame(b"", b"\x04\xd2\x16/")), dest, lambda: True, PG, check, asyncio.Queue())
        dest.write.assert_not_called()
        ready = asyncio.Queue()
        ready.put_nowait(False)
        startup = frame(b"", b"\0\x03\0\0\0")
        unknown = frame(b"P", b"stmt\0SELECT 1\0\0\0")
        await wire._postgres(reader(startup+unknown), dest, lambda: True, PG, check, ready)
        dest.write.assert_called_once_with(startup)
        self.assertFalse(check.await_args.args[0].approved)

    async def test_pg_no_handle_from_a_failed_cycle_and_no_unchecked_execute(self):
        startup = frame(b"", b"\0\x03\0\0\0")
        bind = frame(b"B", b"portal\0stmt\0"+b"\0"*6)
        start = startup+frame(b"P", b"stmt\0"+SQL+b"\0\0\0")+bind
        execute = frame(b"E", b"portal\0"+b"\0"*4)
        for failed in (True, False):
            ready = asyncio.Queue()
            ready.put_nowait(False)
            ready.put_nowait(failed)
            dest = writer()
            check = AsyncMock(return_value=False)
            with self.assertRaises(ValueError):
                await wire._postgres(reader(start+frame(b"S")+execute), dest, lambda: True, PG, check, ready)
            self.assertEqual(check.await_count, int(not failed))
            self.assertNotIn(execute, [entry.args[0] for entry in dest.write.call_args_list])

    async def test_mysql_repeated_execute_and_invalid_handle(self):
        def packet(data):
            return len(data).to_bytes(3, "little")+b"\0"+data
        handle = b"\1\0\0\0"
        prep = packet(b"\x16"+SQL)
        execute = packet(b"\x17"+handle+b"\0\1\0\0\0")
        for unknown in (True, False):
            dest = writer()
            check = AsyncMock(side_effect=[True, False])
            source = reader((b"" if unknown else prep)+execute+execute)

            async def response(front, back, allowed, prepared, handles, **kwargs):
                if prepared:
                    handles[handle] = prepared
            with patch.object(wire, "_handshake", return_value=False), patch.object(wire, "_response", response):
                with self.assertRaises(ValueError):
                    await wire._mysql((source, None), (None, dest), lambda: True, dict(PG, protocol="mysql"), check)
            self.assertEqual(check.await_count, 0 if unknown else 2)
            self.assertEqual(dest.write.call_count, 0 if unknown else 2)

    async def test_mysql_rejects_unreadable_transport_before_authentication(self):
        def packet(seq, data):
            return len(data).to_bytes(3, "little")+bytes([seq])+data
        greeting = packet(0, b"\x0a8.0\0"+b"\xff"*24)
        for flags in (0x800, 0x20, 0x4000000, 0x1000000):
            answer = packet(1, (flags | 0x200).to_bytes(4, "little")+b"\0"*35)
            dest = writer()
            with self.assertRaises(ValueError):
                await wire._handshake((reader(answer), writer()), (reader(greeting), dest), lambda: True)
            dest.write.assert_not_called()
