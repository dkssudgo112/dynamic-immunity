"""Tests for reviewed effects, server-local policy generation and provisional writes."""
import asyncio
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import test_stream_access as streams
from test_command_guard import ADAPTER, REDIS, frame, reader, writer
from test_command_values import MEM, RESULTS, TEXT
from test_engine import tearDownModule  # noqa: F401

from dynamic_immunity.control import cache_wire, command_guard, command_wire, commands, lua_review
from dynamic_immunity.control.command_values import Response, Result
from dynamic_immunity.control.direct import Direct
from dynamic_immunity.control.sql_boundary import Boundary
from dynamic_immunity.onboarding import cache_module, cli

REQUESTS = {"max_bytes": 128, "deny_contains": ["forbidden"]}
CACHE = dict(REDIS, requests=REQUESTS, responses=RESULTS, max_transaction=2, protect_writes=True)
CHANGE = b"UPDATE ledger SET amount=5"
SELECT = b"SELECT amount FROM ledger"
BEGIN = b"START TRANSACTION"


def sql_policy():
    rules = {hashlib.sha256(sql).hexdigest(): {
        "resource": "ledger", "units": 1, "target": "service.read" if sql == SELECT else "service.write"}
        for sql in (BEGIN, CHANGE, SELECT, b"ROLLBACK", b"COMMIT", b"DROP TABLE ledger", CHANGE+b"; COMMIT")}
    return {"protocol": "postgresql", "mode": "gate", "statements": rules, "max_batch": 10,
            "reads_per_second": 10, "protect_writes": True, "responses": RESULTS, "max_affected_rows": 1}


def evaluate(script, target, args, policy=CACHE):
    entry = {"namespace": "orders", "keys": 1, "target": "service."+target, "parameters": [TEXT]}
    rule = dict(policy, scripts={hashlib.sha256(script).hexdigest(): entry})
    verb = b"EVAL_RO" if target == "read" else b"EVAL"
    return commands.redis_command(rule, [verb, script, b"1", b"o:1", *args])


class LuaEffects(unittest.TestCase):
    def test_aliases_and_all_branches_are_reviewed(self):
        text = (b"-- a comment\nlocal key=KEYS[1]; local value=ARGV[1]\n"
                b"if value == 'sample' then return redis.call('GET',key) "
                b"else return redis.call('MGET',key,KEYS[2]) end")
        result = lua_review.report(text)
        self.assertEqual(result["keys"], [1, 2])
        self.assertEqual(result["arguments"], (1,))
        self.assertEqual(result["calls"], ("GET", "MGET"))
        self.assertFalse(result["writes"])
        self.assertFalse(evaluate(b"local k=KEYS[1]; return redis.call('GET',k)", "read", [b"ok"]).refused)

    def test_even_a_pinned_script_cannot_use_undeclared_effects(self):
        for text in (b"return redis.call('GET',KEYS[2])", b"return redis.call('SET',KEYS[1],ARGV[1])",
                     b"return redis.call('TTL',KEYS[1])", b"return redis.call('GET',ARGV[1])",
                     b"if ARGV[1] then return redis.call('GET',KEYS[1]) else return redis.call('GET',KEYS[2]) end"):
            with self.subTest(script=text):
                self.assertEqual(evaluate(text, "read", [b"ok"]).issue, "script")

    def test_unresolved_syntax_never_executes_or_exposes_input(self):
        for script in (b"return redis.call(ARGV[1],KEYS[1])", b"return redis.call('GET',KEYS[1]..'a')",
                       b"local KEYS=ARGV; return redis.call('GET',KEYS[1])", b"while true do end",
                       b"return redis.call('GET',KEYS[1])\nextra()", b"--[[multi-line]]\nreturn false",
                       b"if true then "*30, b"x"*65537):
            with self.subTest(size=len(script)):
                self.assertIsNone(lua_review.analyze(script))
        output = io.StringIO()
        raw = b"local value='private'; return redis.call('GET',KEYS[1])"
        with patch.object(cli.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(raw))), redirect_stdout(output):
            self.assertEqual(cli.run(SimpleNamespace(task="script-review")), 0)
        self.assertNotIn("private", output.getvalue())
        self.assertFalse(json.loads(output.getvalue())["active"])

    def test_write_requires_a_known_reply_and_matching_input(self):
        fixed = b"return redis.call('SET',KEYS[1],ARGV[1])"
        variable = b"redis.call('SET',KEYS[1],ARGV[1]); return ARGV[1]"
        self.assertFalse(evaluate(fixed, "write", [b"ok-1"]).refused)
        self.assertEqual(evaluate(fixed, "write", [b"no"]).issue, "parameter")
        self.assertEqual(evaluate(variable, "write", [b"ok-1"]).issue, "preflight")
        blocked = dict(CACHE, responses=dict(RESULTS, deny_contains=["OK"]))
        self.assertEqual(evaluate(fixed, "write", [b"ok-1"], blocked).issue, "preflight")


class NativeModule(unittest.TestCase):
    def test_draft_has_no_raw_grants_or_source_interpolation(self):
        for kind in ("redis", "valkey"):
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder)/"module"
                marker = '"value"\\string\n'
                policy = dict(CACHE, protocol=kind, requests=dict(REQUESTS, deny_contains=[marker]))
                report = cache_module.prepare(policy, "reports", path)
                self.assertFalse(report["active"])
                self.assertNotIn(marker, (path/"policy.h").read_text())
                self.assertEqual(hashlib.sha256((path/"di_guard.c").read_bytes()).hexdigest(), report["source_sha256"])
                acl = (path/"account.acl").read_text()
                self.assertIn("reset off -@all", acl)
                self.assertIn("+di.get", acl)
                for unsafe in ("+get", "+set", "+eval", "+di.stats", "+@all", "+multi"):
                    self.assertNotIn(unsafe, acl)
                with self.assertRaises(ValueError):
                    cache_module.prepare(policy, "reports", path)

    def test_no_fallback_for_signed_adapter_or_invalid_user(self):
        with tempfile.TemporaryDirectory() as folder:
            for policy, user in ((dict(CACHE, adapter=ADAPTER), "reader"), (CACHE, "default"), (REDIS, "user"),
                                 (dict(CACHE, namespaces={"a": {"prefix": "a*", "commands": ["GET"]}}), "user")):
                target = Path(folder)/"draft"
                with self.assertRaises(ValueError):
                    cache_module.prepare(policy, user, target)
                self.assertFalse(target.exists())


class PredictedResults(unittest.IsolatedAsyncioTestCase):
    async def test_exec_with_a_late_restricted_result_is_not_sent(self):
        for last in (b"GET o:1", b"GET o:other"):
            front = reader(b"MULTI\r\nSET o:1 withhold\r\n"+last+b"\r\nEXEC\r\n"), writer()
            back = reader(b"+OK\r\n+QUEUED\r\n+QUEUED\r\n"), writer()
            check = AsyncMock(return_value=False)
            await cache_wire.redis_exchange(front, back, lambda: True, CACHE, check)
            self.assertEqual(check.await_args.args[0].issue, "preflight")
            self.assertEqual(back[1].write.call_count, 3)
            self.assertNotIn("EXEC", repr(back[1].write.call_args_list))

    async def test_request_filter_and_uncertain_reply_never_reach_a_driver(self):
        db = Mock()
        app = Direct(db, CACHE, tenant="lab", actor="reports")
        with self.assertRaises(PermissionError):
            app.command("SET", "o:1", "forbidden")
        with self.assertRaises(PermissionError):
            app.command("SET", "o:1", "ok", "NX")
        db.execute_command.assert_not_called()
        app = Direct(db, dict(MEM, requests=REQUESTS, protect_writes=True), tenant="lab", actor="reports")
        with self.assertRaises(PermissionError):
            app.command("SET", "o:1", "forbidden")
        db.set.assert_not_called()

    async def test_memcached_success_code_is_checked_before_mutating(self):
        policy = dict(MEM, protect_writes=True, responses=dict(RESULTS, deny_contains=["STORED"]))
        back = reader(b""), writer()
        check = AsyncMock(return_value=False)
        with self.assertRaises(ValueError):
            await cache_wire.memcached((reader(b"set o:1 0 0 1\r\na\r\n"), writer()), back, lambda: True,
                                       policy, check)
        self.assertEqual(check.await_args.args[0].issue, "preflight")
        back[1].write.assert_not_called()


class TransactionLimits(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.policy = sql_policy()
        commands.validate(self.policy)
        self.tx = Boundary(self.policy)

    def start(self, sql):
        return self.tx.start(commands.sql_command(self.policy, sql))

    def begin(self):
        self.assertFalse(self.start(BEGIN).refused)
        self.tx.finish(True)
        self.assertFalse(self.start(CHANGE).refused)

    def test_no_implicit_write_or_unacknowledged_commit(self):
        for text in (CHANGE, b"COMMIT", b"ROLLBACK", b"DROP TABLE ledger", CHANGE+b"; COMMIT"):
            self.assertTrue(self.start(text).refused)
        self.assertFalse(self.start(BEGIN).refused)
        with self.assertRaises(ValueError):
            self.start(b"COMMIT")
        with self.assertRaises(ValueError):
            self.tx.finish(False)

    def test_row_budget_spans_all_writes_and_resets_on_rollback(self):
        self.begin()
        reply = Response(RESULTS)
        self.assertFalse(self.tx.pg_decision(reply, b"UPDATE 1\0").blocked)
        self.tx.finish(True)
        self.assertFalse(self.start(CHANGE).refused)
        self.assertTrue(self.tx.pg_decision(reply, b"UPDATE 1\0").blocked)
        self.tx.finish(True)
        self.assertFalse(self.start(b"ROLLBACK").refused)
        self.tx.finish(False)
        self.assertEqual(self.tx.affected, 0)

    async def test_postgres_completion_and_returned_rows_stay_provisional(self):
        self.begin()
        data = frame(b"D", b"withhold")+frame(b"C", b"UPDATE 1\0")+frame(b"Z", b"T")
        target, check = writer(), AsyncMock(return_value=False)
        with self.assertRaises(ValueError):
            await command_wire._pg_responses(reader(data), target, lambda: True, asyncio.Queue(), RESULTS, check, self.tx)
        self.assertEqual(check.await_args.args[0], Result(False, True, True))
        target.write.assert_not_called()

    async def test_mysql_inactive_status_or_excessive_count_never_acknowledged(self):
        self.begin()
        for status in (0, 1):
            packet = b"\7\0\0\1\0\2\0"+bytes([status])+b"\0\0\0"
            target, check = writer(), AsyncMock(return_value=False)
            with self.assertRaises(ValueError):
                await command_wire._response((None, target), (reader(packet), None), lambda: True, None, {},
                                     policy=self.policy, check=check, boundary=self.tx)
            self.assertEqual(check.await_count, status)
            target.write.assert_not_called()

    def test_direct_row_limit_forces_rollback(self):
        db = Mock(autocommit=False, info=SimpleNamespace(transaction_status=0))
        db.cursor.return_value = Mock(description=None, rowcount=2)
        db.cursor.return_value.nextset.return_value = None
        with self.assertRaises(PermissionError):
            Direct(db, self.policy, tenant="lab", actor="user").query(CHANGE.decode())
        db.rollback.assert_called_once()
        db.commit.assert_not_called()


class Evidence(streams.Site):
    inspection = {"front": sql_policy()}

    def test_transaction_control_never_counts_as_a_write(self):
        user, _ = self.admit()
        begin = commands.sql_command(self.inspection["front"], BEGIN)
        self.assertTrue(command_guard.check(self.gate, user, begin))
        self.gate.refresh()
        report = self.poll()
        self.assertNotIn("service.write", report["checked_by_target"])
        self.assertEqual(report["stream_command_gates"], 0)
