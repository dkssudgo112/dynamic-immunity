"""Parameter binding, atomic result release, direct clients and native cache restrictions."""
import asyncio
import hashlib
import io
import json
import os
import secrets
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from test_command_guard import ADAPTER, PG, REDIS, SQL, frame, reader, writer
from test_engine import tearDownModule  # noqa: F401

from dynamic_immunity.control import cache_wire as cache
from dynamic_immunity.control import command_guard, command_values as values, command_wire as wire, commands
from dynamic_immunity.control.direct import Direct
from dynamic_immunity.onboarding import cli, membership

NUMBER = {"kind": "integer", "min": 1, "max": 10}
TEXT = {"kind": "text", "max_bytes": 8, "prefix": "ok"}
RESULTS = {"max_bytes": 1024, "max_items": 4, "deny_contains": ["withhold"]}
LUA = b"return redis.call('GET',KEYS[1])"
SHA = hashlib.sha256(LUA).hexdigest()
SCRIPT = {"namespace": "orders", "keys": 1, "target": "service.read", "parameters": [TEXT]}
POLICY = dict(REDIS, responses=RESULTS, max_transaction=2, scripts={SHA: SCRIPT})
MEM = dict(REDIS, protocol="memcached", responses=RESULTS,
           namespaces={"orders": {"prefix": "o:", "commands": ["GET", "SET", "DELETE"]}})


class ValueContracts(unittest.TestCase):
    def test_parameter_limits_and_invalid_policies(self):
        values.validate_parameters([NUMBER, TEXT, {"kind": "bytes", "max_bytes": 5, "nullable": True}])
        self.assertTrue(values.accepts([NUMBER, TEXT], [b"10", b"ok-data"]))
        self.assertFalse(values.accepts([NUMBER], []))
        for v in (True, 11, None, b"1.0", b"01", b"+5", b"1\n", b"7"*100):
            self.assertFalse(values.matches(NUMBER, v))
        for v in (b"ok\xff", b"ok\0", b"no", b"oktoolong", 1):
            self.assertFalse(values.matches(TEXT, v))
        for rule in (dict(NUMBER, min=True), dict(NUMBER, min=12), dict(TEXT, kind="expression"),
                     dict(TEXT, prefix=""), dict(TEXT, nullable=1)):
            with self.assertRaises(ValueError):
                values.validate_parameters([rule])
        for policy in (dict(POLICY, max_transaction=True), dict(POLICY, max_transaction=129),
                       dict(POLICY, scripts={SHA: dict(SCRIPT, keys=0)}), dict(POLICY, scripts={"unknown": SCRIPT}),
                       dict(POLICY, scripts={SHA: dict(SCRIPT, namespace="missing")}), dict(MEM, scripts={}),
                       dict(PG, max_transaction=1), dict(PG, responses=dict(RESULTS, max_bytes=0)),
                       dict(REDIS, responses=dict(RESULTS, deny_contains=[""]))):
            with self.assertRaises(ValueError):
                commands.validate(policy)

    def test_redis_valkey_only_reviewed_sources_and_scoped_arguments(self):
        for protocol in ("redis", "valkey"):
            policy = dict(POLICY, protocol=protocol)
            commands.validate(policy)
            self.assertIn("service.admin", commands.operation_scope(policy))
            args = [b"EVAL_RO", LUA, b"1", b"o:1", b"ok"]
            self.assertFalse(commands.redis_command(policy, args).refused)
            for pos, value in enumerate((b"EVAL", LUA+b" ", b"2", b"i:1", b"wrong")):
                changed = list(args)
                changed[pos] = value
                self.assertTrue(commands.redis_command(policy, changed).refused)
            self.assertTrue(commands.redis_command(policy, args+[b"extra"]).refused)

    def test_acl_draft_never_enables_a_user_or_grants_scripts(self):
        draft = commands.acl_preview(POLICY, "reports")
        self.assertFalse(draft["active"])
        self.assertIn("reset off -@all", draft["acl"])
        self.assertNotIn("+eval", draft["acl"])
        self.assertIn("(~i:* +get)", draft["acl"])
        for user in ("default", "other on", "inject\n"):
            with self.assertRaises(ValueError):
                commands.acl_preview(REDIS, user)
        for prefix, verbs in (("a*", ["GET"]), ("a[1]", ["GET"]), ("a:", ["SET"])):
            with self.assertRaises(ValueError):
                commands.acl_preview(dict(REDIS, namespaces={"a": {"prefix": prefix, "commands": verbs}}), "reports")

    def test_native_snapshot_does_not_export_unknown_names_or_claim_operations(self):
        report = commands.cache_stats(POLICY, b"# Commandstats\r\ncmdstat_get:calls=3,rejected_calls=1\r\n"
                                     b"cmdstat_scan:calls=2\r\ncmdstat_private:calls=1\r\n")
        self.assertEqual(report["commands"]["GET"]["calls"], 3)
        self.assertEqual(report["outside_contract"], ["SCAN"])
        self.assertNotIn("private", str(report).lower())
        self.assertEqual(report["verified_operations"], 0)
        for raw in (b"", b"other:value", b"cmdstat_get:calls=-1", b"cmdstat_mget:calls=2,calls=1"):
            with self.assertRaises(ValueError):
                commands.cache_stats(POLICY, raw)

    def test_script_id_reads_exact_bytes_without_printing_the_script(self):
        out = io.StringIO()
        with patch.object(cli.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(LUA))), redirect_stdout(out):
            self.assertEqual(cli.run(SimpleNamespace(task="script-id")), 0)
        self.assertEqual(json.loads(out.getvalue()), {"sha256": SHA, "bytes": len(LUA)})

    def test_backward_compatible_counters_and_inconsistent_response_proof(self):
        item = {}
        proof = {"until": 1020, "command_checks": {"one": [999, [0]*command_guard.LEGACY_COUNT]}}
        membership._attach_commands(proof, item, "one", REDIS, 1000)
        self.assertEqual(item["command_checks"]["response_checks"], 0)
        proof["command_checks"]["one"][1] = [int(key == "response_denied") for key in command_guard.COUNTS]
        with self.assertRaises(ValueError):
            membership._attach_commands(proof, item, "one", REDIS, 1000)

    def test_postgres_binary_text_null_and_lengths(self):
        def bind(value, fmt=0):
            length = -1 if value is None else len(value)
            return (b"\0\1"+fmt.to_bytes(2, "big")+b"\0\1"+length.to_bytes(4, "big", signed=True)
                    + (value or b"") + b"\0\0")
        self.assertTrue(values.pg_bind(bind(b"4"), [NUMBER], ()))
        self.assertTrue(values.pg_bind(bind(b"\0\4", 1), [NUMBER], (21,)))
        self.assertFalse(values.pg_bind(bind(b"\0\4", 1), [NUMBER], (23,)))
        self.assertFalse(values.pg_bind(bind(b"\0\4", 1), [NUMBER], ()))
        self.assertFalse(values.pg_bind(bind(b"\xff\xff", 1), [NUMBER], (21,)))
        self.assertTrue(values.pg_bind(bind(None), [dict(TEXT, nullable=True)], ()))
        self.assertFalse(values.pg_bind(bind(None), [TEXT], ()))
        for data in (bind(b"1", 2), bind(b"1")+b"x", bind(b"1")[:-1]):
            with self.assertRaises(ValueError):
                values.pg_bind(data, [NUMBER], ())

    def test_mysql_type_reuse_nulls_and_query_attributes(self):
        data = b"\2\0\1\1\x80\0\xfe\0\0\5\2ok"
        rules = [NUMBER, TEXT]
        allowed, types = values.mysql_execute(data, rules, True, ())
        self.assertTrue(allowed)
        self.assertFalse(values.mysql_execute(b"\2\0\0\xff\2ok", rules, True, types)[0])
        self.assertTrue(values.mysql_execute(b"\2\2\0\1", [NUMBER, dict(TEXT, nullable=True)], True, types)[0])
        self.assertFalse(values.mysql_execute(b"\0\1\1\0\xff", [NUMBER], False, ())[0])
        for raw in (data+b"extra", data[:-1], b"\3"+data[1:], b"\2\0\0", b"\2\0\1\1\x80\1x"):
            with self.assertRaises(ValueError):
                values.mysql_execute(raw, rules, True, ())


class DirectPaths(unittest.TestCase):
    def test_no_driver_call_for_denied_key_and_no_restricted_results(self):
        db = Mock()
        app = Direct(db, POLICY, tenant="lab", actor="user")
        for args in (("GET", "other"), ("AUTH", "secret"), ("MULTI",), ("GET key", "o:1")):
            with self.assertRaises(PermissionError):
                app.command(*args)
        db.execute_command.assert_not_called()
        db.execute_command.return_value = [b"ok", b"withhold"]
        with self.assertRaises(PermissionError):
            app.command("MGET", "o:1", "o:2")
        self.assertEqual(app.status()["response_denied"], 1)
        self.assertNotIn("withhold", str(app.status()))

    def test_direct_queries_commit_only_after_result_review(self):
        text = "SELECT amount FROM amounts WHERE id=%s"
        policy = dict(PG, responses=RESULTS, statements={hashlib.sha256(text.encode()).hexdigest():
                      {"resource": "amounts", "target": "service.read", "units": 1, "parameters": [NUMBER]}})
        db = Mock(autocommit=False, info=SimpleNamespace(transaction_status=0))
        app = Direct(db, policy, tenant="lab", actor="reports")
        for params in ((), (0,), (11,)):
            with self.assertRaises(PermissionError):
                app.query(text, params)
        db.info.transaction_status = 2
        with self.assertRaises(ValueError):
            app.query(text, (1,))
        db.commit.assert_not_called()
        db.rollback.assert_not_called()
        db.info.transaction_status = 0
        db.cursor.assert_not_called()
        db.cursor.return_value = SimpleNamespace(execute=Mock(), close=Mock(), description=None,
                                                nextset=Mock(return_value=None))
        self.assertEqual(app.query(text, (1,)), [])
        db.commit.assert_called_once()
        db.cursor.return_value.nextset.return_value = True
        with self.assertRaises(PermissionError):
            app.query(text, (1,))
        db.rollback.assert_called_once()
        db.commit.assert_called_once()

    def test_direct_gate_signed_veto_and_transport_loss(self):
        db = Mock()
        app = Direct(db, dict(REDIS, responses=RESULTS, adapter=ADAPTER), tenant="lab", actor="reports")
        with patch.dict(os.environ, {ADAPTER["key_env"]: secrets.token_hex(32)}):
            with patch("dynamic_immunity.control.client.command_verdict", side_effect=[False, {"denied": True}]) as ask:
                for _ in range(2):
                    with self.assertRaises(PermissionError):
                        app.command("GET", "o:private")
        self.assertNotIn("o:private", str(ask.call_args))
        self.assertNotIn("reports", str(ask.call_args))
        db.execute_command.assert_not_called()


class Protocols(unittest.IsolatedAsyncioTestCase):
    async def test_denied_transaction_never_sends_exec(self):
        front = reader(b"MULTI\r\nGET o:1\r\nEXEC\r\n"), writer()
        back = reader(b"+OK\r\n+QUEUED\r\n"), writer()
        check = AsyncMock(return_value=False)
        with self.assertRaises(ValueError):
            await cache.redis_exchange(front, back, lambda: True, POLICY, check)
        self.assertEqual(back[1].write.call_count, 2)
        self.assertNotIn("EXEC", str(back[1].write.call_args_list))
        check.assert_awaited_once()

    async def test_transaction_limits_and_mixed_namespace(self):
        for extra in (b"GET i:1", b"MGET o:a o:b"):
            front = reader(b"MULTI\r\nGET o:1\r\n"+extra+b"\r\nEXEC\r\n"), writer()
            back = reader(b"+OK\r\n+QUEUED\r\n"), writer()
            check = AsyncMock(return_value=False)
            await cache.redis_exchange(front, back, lambda: True, POLICY, check)
            self.assertEqual(check.await_args.args[0].issue, "transaction")
            self.assertEqual(back[1].write.call_count, 2)

    async def test_nested_resp_and_truncation_never_release_a_prefix(self):
        for data in (b"*2\r\n+ok\r\n%1\r\n+secret\r\n$8\r\nwithhold\r\n",
                     b"*2\r\n+ok\r\n$9\r\nshort", b"*1\r\n"*26+b"+deep\r\n", b">1\r\n+push\r\n"):
            front = reader(b"GET o:1\r\n"), writer()
            back = reader(data), writer()
            check = AsyncMock(side_effect=[True, False])
            with self.assertRaises((ValueError, asyncio.IncompleteReadError)):
                await cache.redis_exchange(front, back, lambda: True, POLICY, check)
            front[1].write.assert_not_called()

    async def test_memcached_storage_length_no_reply_and_late_restricted_result(self):
        for body in (b"set o:1 0 0 1 noreply\r\na\r\n", b"set o:1 0 0 1\r\nabc\r\n", b"delete o:1 noreply\r\n"):
            back = reader(b""), writer()
            with self.assertRaises(ValueError):
                await cache.memcached((reader(body), writer()), back, lambda: True, MEM, AsyncMock(return_value=True))
            back[1].write.assert_not_called()
        front = reader(b"get o:a o:b\r\n"), writer()
        back = reader(b"VALUE o:a 0 1\r\nx\r\nVALUE o:b 0 8\r\nwithhold\r\nEND\r\n"), writer()
        with self.assertRaises(ValueError):
            await cache.memcached(front, back, lambda: True, MEM, AsyncMock(side_effect=[True, False]))
        front[1].write.assert_not_called()

    async def test_postgres_bind_refused_before_transmission(self):
        policy = dict(PG, statements={hashlib.sha256(SQL).hexdigest(): {
            "target": "service.read", "resource": "amounts", "units": 1, "parameters": [NUMBER]}})
        startup = frame(b"", b"\0\x03\0\0\0")
        prepare = frame(b"P", b"s\0"+SQL+b"\0\0\0")
        bind = frame(b"B", b"\0s\0\0\0\0\1\0\0\0\2" b"11\0\0")
        ready = asyncio.Queue()
        ready.put_nowait(False)
        dest, check = writer(), AsyncMock(return_value=False)
        await wire._postgres(reader(startup+prepare+bind), dest, lambda: True, policy, check, ready)
        self.assertEqual(dest.write.call_count, 2)
        self.assertEqual(check.await_args.args[0].issue, "parameter")
        self.assertNotIn("11", repr(check.await_args.args[0]))

    async def test_sql_result_denial_before_any_data_row(self):
        data = frame(b"D", b"visible")+frame(b"D", b"withhold")+frame(b"C", b"SELECT 2\0")
        dest, check = writer(), AsyncMock(return_value=False)
        with self.assertRaises(ValueError):
            await wire._pg_responses(reader(data), dest, lambda: True, asyncio.Queue(), RESULTS, check)
        self.assertTrue(check.await_args.args[0].sensitive)
        dest.write.assert_not_called()

        def packet(index, raw):
            return len(raw).to_bytes(3, "little")+bytes([index])+raw
        fields = [b"\1", b"column", b"\xfe", b"\7visible", b"\x08withhold", b"\xfe"]
        result = b"".join(packet(i+1, field) for i, field in enumerate(fields))
        with self.assertRaises(ValueError):
            await wire._response((None, dest), (reader(result), None), lambda: True, None, {},
                                 policy={"responses": RESULTS}, check=check)
        self.assertEqual(dest.write.call_count, 3)  # Result metadata only.
        self.assertNotIn("visible", repr(dest.write.call_args_list))
        self.assertTrue(check.await_args.args[0].sensitive)
