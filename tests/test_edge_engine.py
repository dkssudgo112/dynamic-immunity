"""The engine at the edge and the Python engine must decide alike and leave the same behind.

``edge/src/engine.rs`` is a port of ``Engine.evaluate`` and ``Engine.feedback`` for the server surface.
This test puts both under the same script of requests, outcomes and clock steps: the Python engine on
one data directory, ``immunity-edge replay`` on another. After every step the two decisions must be
equal in every field. At the end the tables ``principals``, ``events``, ``incidents``, ``antibodies``,
``corpus`` and ``corpus_seen``, the stored escalations, fever and version of the rules, and
``alerts.jsonl`` must be equal: numbers exactly, and JSON columns as the text that was written.

So that there is one right answer, nothing is left to chance. The clock is the script's. The n-th
identifier, the n-th ``random.random()`` and the n-th ``RANDOM()`` of SQLite are fixed sequences, here
by standing in for the modules the Python engine takes them from, there in ``edge/src/world.rs``.

What reaches an engine from outside (an operator who blocks or releases a client, the defender adding a
rule) is done by a second Python engine on each data directory, as another process would do it. Both
engines under test then hear of it the way they would in production: through the store.

It needs the edge to be built (``cd edge && cargo build --release``) and is skipped otherwise.
``IMMUNITY_ENGINE_SEEDS=1,2,3 IMMUNITY_ENGINE_OPS=50000`` runs longer random sequences than the ones here.
"""

import base64
import copy
import json
import os
import random
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

import dynamic_immunity.engine as engine_module
import dynamic_immunity.notify as notify_module
import dynamic_immunity.store as store_module
from dynamic_immunity import config as cfg
from dynamic_immunity import edge
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import beside, http_event
from dynamic_immunity.rules import signature
from dynamic_immunity.store import Store

BINARY = Path(__file__).resolve().parents[1] / "edge" / "target" / "release" / \
    ("immunity-edge.exe" if os.name == "nt" else "immunity-edge")
START = 1_797_000_000.0
TOKENS = ["a1b2c3d4e5f60718293a4b5c6d7e8f9012345678", "Zx9-Qw_ertyUIOPasdfGHJKLzxcvbnm1234567890"]
BROWSER = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", "Accept": "text/html",
           "Accept-Language": "en-US", "Host": "app.test"}
PHONE = {"Host": "app.test", "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) Safari/604.1",
         "Accept": "*/*", "Cookie": "session=0123456789abcdef"}
SCRIPT = {"host": "app.test", "user-agent": "python-requests/2.32", "accept-encoding": "gzip"}
SQLI = "/search?q=1%27+union+select+password+from+users--"
EXPORT = {"all": [{"field": "route", "op": "eq", "value": "/api/export"}, {"field": "args", "op": "has", "value": "fmt=raw"}]}
DUMP = {"all": [{"field": "route", "op": "eq", "value": "/api/dump"}, {"field": "param_names", "op": "has", "value": "all"}]}
TABLES = (("principals", "key"), ("events", "rowid"), ("incidents", "id"), ("antibodies", "id"), ("corpus", "id"),
          ("corpus_seen", "surface, win"), ("sqlite_sequence", "name"))
STORED_KEYS = ("escalations", "fever_until", "rules_version")
# Since Python 3.12 ``sum`` of floats is exact where adding one after the other is not; the edge follows that.
PARTS = (1, 2, 3) if sys.version_info >= (3, 12) else ()
SMALL_SAMPLE = {"learning": {"corpus_size": 12, "corpus_windows": 4, "corpus_per_client": 2, "normal_window_seconds": 100}}


class Script:
    """The clock and the entropy of one run, as ``edge/src/world.rs`` scripts them."""

    def __init__(self):
        self.now = START
        self.uuids = self.randoms = self.sqlite = 0

    def __call__(self):
        return self.now

    def uuid4(self):
        self.uuids += 1
        return mock.Mock(hex="%010x" % self.uuids + "0" * 22)

    def random(self):
        self.randoms += 1
        return ((self.randoms * 2654435761) % 4294967296) / 4294967296.0

    def sqlite_random(self):
        self.sqlite += 1
        return ((self.sqlite * 0x9E3779B97F4A7C15) % 2 ** 64) % 2 ** 63


class Standing:
    """Stands in for a module the engine imports: the names given here, everything else from the module."""

    def __init__(self, module, **names):
        self._module = module
        self.__dict__.update(names)

    def __getattr__(self, name):
        return getattr(self._module, name)


class ScriptedStore(Store):
    def __init__(self, path, script):
        self._script = script
        super().__init__(path)

    def _connect(self):
        conn = super()._connect()
        conn.create_function("random", 0, self._script.sqlite_random)
        return conn


def antibody(control, name, match, state="active", origin="learned", danger=30, action="deny", evidence=("ev000001",),
             scope=None, expires=0):
    rule = {"id": name, "title": f"Learned: {name}", "surface": "server", "action": action, "danger": danger,
            "match": match, "taxonomy": ["T1190"]}
    if scope:
        rule["scope"] = scope
    control.store.save_antibody({"id": name, "state": state, "origin": origin, "surface": "server", "rule": rule,
                                 "signature": signature(rule), "evidence": list(evidence), "expires": expires})


def merged(base, extra):
    out = copy.deepcopy(base)
    for key, value in (extra or {}).items():
        out[key] = merged(out[key], value) if isinstance(value, dict) and isinstance(out.get(key), dict) else value
    return out


class Pair:
    """The Python engine on one data directory and the Rust engine on another, under one script."""

    def __init__(self, case, overrides=None, prepare=None):
        self.case = case
        self.script = script = Script()
        self.tmp = tempfile.TemporaryDirectory()
        case.addCleanup(self.close)
        stand_ins = (
            (engine_module, "time", Standing(time, time=script)),
            (engine_module, "uuid", Standing(uuid, uuid4=script.uuid4)),
            (engine_module, "random", Standing(random, random=script.random)),
            (store_module, "time", Standing(time, time=script)),
            (store_module, "random", Standing(random, random=script.random)),
            (notify_module, "time", Standing(time, time=script)),
        )
        for module, name, stand_in in stand_ins:
            patch = mock.patch.object(module, name, stand_in)
            patch.start()
            case.addCleanup(patch.stop)
        self.homes = [Path(self.tmp.name) / side / ".immunity" for side in ("python", "rust")]
        for home in self.homes:
            cfg.init_home(home, merged({"honeytokens": TOKENS}, overrides))
        # What another process would do to the store is done through these.
        self.outside_engines = [Engine(home, clock=script) for home in self.homes]
        if prepare:
            for control in self.outside_engines:
                prepare(control)
                control.reload()
        self.engine = Engine(self.homes[0], store=ScriptedStore(self.homes[0] / "immunity.db", script), clock=script)
        self.policy = self.homes[1] / "edge" / "policy.json"
        edge.write(edge.snapshot(self.outside_engines[1]), self.policy)
        self.version = self.outside_engines[1].store.get("rules_version", 0)
        # ``--check``: the engine keeps clients' records in memory, and here it compares each one it uses
        # with the store. A record that went stale fails the request, and the comparison with it.
        command = [str(BINARY), "replay", "--home", str(self.homes[1])] + ([] if os.environ.get("IMMUNITY_ENGINE_NO_CHECK") else ["--check"])
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.count = self.steps = 0
        self.seen = {}      # what the decisions contained, so that a script can say it got where it meant to
        # The first line opens the engine, at the time the Python engine was made.
        case.assertEqual(self.ask({"op": "reload", "t": script.now}), {"ok": True})

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            if stream and not stream.closed:
                stream.close()
        self.process.wait(10)
        for held in (self.engine, *self.outside_engines):
            held.store.close()
        self.tmp.cleanup()

    # ── the script ────────────────────────────────────────
    def ask(self, line):
        text = line if isinstance(line, str) else json.dumps(line)
        try:
            self.process.stdin.write(text.encode("utf-8") + b"\n")
            self.process.stdin.flush()
            answer = self.process.stdout.readline()
        except (BrokenPipeError, ValueError):
            answer = b""
        if not answer:
            self.process.wait(10)
            self.case.fail("immunity-edge replay ended: " + self.process.stderr.read().decode("utf-8", "replace")[-2000:])
        return json.loads(answer)

    def advance(self, seconds):
        self.script.now += float(seconds)

    def request(self, target, ip="203.0.113.7", headers=None, method="GET", body=b"", rate=None, op="evaluate"):
        event = http_event(method, target, BROWSER if headers is None else headers, body, ip)
        return self.judge(event, rate=rate, op=op)

    def judge(self, event, rate=None, op="evaluate"):
        self.count += 1
        event.id = "ev%07d" % self.count
        if rate is not None:
            event.view["_rate"] = rate
        line = json.dumps({"op": op, "t": self.script.now, "id": event.id, "principals": event.principals, "view": event.view,
                           "respelled": event.respelled, "more": beside(event)["_more"]})
        if op == "evaluate":
            decision = self.engine.evaluate(event)
        else:
            decision = self.engine._still_blocked(event, self.script.now, whenever=True) or \
                self.engine._not_judged(event, self.script.now)
        expected = {
            "action": decision.action, "stage": decision.stage, "principal": decision.principal,
            "event_id": decision.event_id, "reasons": [vars(reason) for reason in decision.reasons],
            "danger": decision.danger, "total": decision.total, "delay_ms": decision.delay_ms, "decoy": decision.decoy,
            "observed": decision.observed, "spared": decision.spared, "disputed": decision.disputed,
            "incident": decision.incident, "fever": decision.fever, "enforced": decision.enforced, "shed": decision.shed,
        }
        got = self.ask(line).get("decision")
        if got != expected:
            differing = sorted(key for key in expected if got is None or got.get(key) != expected[key])
            self.case.fail(f"step {self.steps}, {event.id} at {self.script.now!r}: the decisions differ in {differing}\n"
                           f"python: {expected}\nrust:   {got}\nrequest: {line[:600]}")
        for name in [reason.rule for reason in decision.reasons] + [f"observe:{rule}" for rule in decision.observed] + \
                [f"spared:{rule}" for rule in decision.spared] + [f"dispute:{rule}" for rule in decision.disputed] + \
                [f"action:{decision.action}", f"stage:{decision.stage}"] + (["fever"] if decision.fever else []):
            self.seen[name] = self.seen.get(name, 0) + 1
        self.after()
        return event, decision

    def feedback(self, event, status=None, ok=None, size=None):
        event_id = event if isinstance(event, str) else event.id
        self.engine.feedback(event_id, status=status, ok=ok, size=size)
        self.case.assertEqual(self.ask({"op": "feedback", "t": self.script.now, "id": event_id, "status": status, "ok": ok, "size": size}),
                              {"ok": True})
        self.after()

    def not_forwarded(self, event):
        self.engine.not_forwarded(event.id)
        self.case.assertEqual(self.ask({"op": "not_forwarded", "t": self.script.now, "id": event.id}), {"ok": True})
        self.after()

    def after(self):
        """The Rust engine narrowed a rule: publish the rules again, as a Python process would."""
        self.steps += 1
        control = self.outside_engines[1]
        version = control.store.get("rules_version", 0)
        if version != self.version:
            self.version = version
            self.case.assertTrue(control.sync_policy())     # what the companion of an engine at the edge does
            self.case.assertEqual(self.ask({"op": "reload", "t": self.script.now}), {"ok": True})

    def outside(self, action, overrides=None):
        """Something another process does to the store: the same on both sides. With ``overrides`` it is
        a process that was started with another configuration."""
        drawn = (self.script.uuids, self.script.randoms, self.script.sqlite)
        engines = self.outside_engines
        if overrides:
            engines = [Engine(home, config=merged(cfg.load(home), overrides), clock=self.script) for home in self.homes]
        results = []
        for control in engines:
            # As a process that has just started: it knows of rules and of a fever what the store says now.
            # (The one on the Rust side also publishes the rules and has read them more often for that.)
            control.reload()
            results.append(action(control))
        if overrides:
            for control in engines:
                control.store.close()
        self.case.assertEqual(drawn, (self.script.uuids, self.script.randoms, self.script.sqlite))
        # A control engine that changes the rules publishes them itself (`Engine.bump_rules`).
        self.version = self.outside_engines[1].store.get("rules_version", 0)
        return results[0]

    def establish(self, ip, headers=None, requests=6):
        """Give a client a history: enough requests, and afterwards (``advance``) enough time."""
        for index in range(requests):
            self.request(f"/projects/{index}", ip=ip, headers=headers)

    def stored(self, key):
        return self.engine.store.principal(key)

    # ── the end ───────────────────────────────────────────
    def finish(self):
        case = self.case
        counters = self.ask({"op": "counters"})["counters"]
        case.assertEqual({name: counters[name] for name in self.engine.counters}, self.engine.counters)
        case.assertEqual((counters["failed"], counters["rules_not_portable"]), (0, 0))
        self.records = (counters["records_read"], counters["records_kept"])
        self.process.stdin.close()
        case.assertEqual(self.process.wait(30), 0)
        case.assertEqual(self.process.stderr.read(), b"")
        python, rust = (self.dump(home) for home in self.homes)
        for table, _ in TABLES:
            (names, ours), (_, theirs) = python[table], rust[table]
            for row, (mine, other) in enumerate(zip(ours, theirs)):
                if mine != other:
                    column = next(index for index in range(len(names)) if mine[index] != other[index])
                    case.fail(f"{table}, row {row}, column {names[column]}:\npython: {mine[column]!r}\nrust:   {other[column]!r}\n"
                              f"row in python: {mine}\nrow in rust:   {other}")
            case.assertEqual(len(ours), len(theirs), f"{table}: {ours[len(theirs):][:3]} / {theirs[len(ours):][:3]}")
        case.assertEqual(python["kv"], rust["kv"])
        case.assertEqual(python["alerts"], rust["alerts"])
        return python

    @staticmethod
    def dump(home):
        conn = sqlite3.connect(home / "immunity.db")
        try:
            out = {}
            for table, order in TABLES:
                cursor = conn.execute(f"SELECT {'rowid, ' if table == 'events' else ''}* FROM {table} ORDER BY {order}")
                out[table] = ([column[0] for column in cursor.description], cursor.fetchall())
            marks = ",".join("?" * len(STORED_KEYS))
            out["kv"] = conn.execute(f"SELECT key, value FROM kv WHERE key IN ({marks}) ORDER BY key", STORED_KEYS).fetchall()
        finally:
            conn.close()
        alerts = home / "alerts.jsonl"
        out["alerts"] = alerts.read_text(encoding="utf-8").splitlines() if alerts.is_file() else []
        return out


def rows(dumped, table):
    names, found = dumped[table]
    return [dict(zip(names, row)) for row in found]


def kinds(dumped):
    return [json.loads(line)["kind"] for line in dumped["alerts"]]


@unittest.skipUnless(BINARY.is_file(), "the edge is not built: cd edge && cargo build --release")
class TheTwoEnginesAgree(unittest.TestCase):
    def profile_pair(self, model):
        from dynamic_immunity.immune import web_install
        from dynamic_immunity.innate import web_profile
        patcher = mock.patch.object(web_install, "installed", side_effect=lambda _: web_profile.Runtime(model))
        patcher.start()
        self.addCleanup(patcher.stop)
        return Pair(self)

    def test_web_profile_closed_schema(self):
        from dynamic_immunity.innate import web_profile as w
        salt = b"8" * 32
        normal = w.sample(http_event("GET", "/invoice/172?sort=red", {}).view, salt)
        pair = self.profile_pair({"version": 1, "kind": "contract", "salt": salt.hex(),
                                  "schemas": w.schema_catalog([normal] * 1024)})
        pair.request("/invoice/456?sort=blue")
        self.assertNotIn("web.profile", pair.seen)
        pair.request("/invoice/456?extra=blue")
        self.assertEqual(pair.seen["web.profile"], 1)
        pair.finish()

    def test_guarded_dual_scores_agree_with_the_python_runtime(self):
        from dynamic_immunity.immune import web_install
        from dynamic_immunity.innate import web_profile as w
        salt = b"8"*32
        normal = w.sample(http_event("GET", "/invoice/172?sort=red", {}).view, salt)
        spec = json.loads(web_install.ADAPTIVE.read_bytes())["cross_fit"]
        rows = [(f"{i:02x}", normal) for i in range(256)]
        program, profile, peaks = web_install.guarded_profile(spec, rows)
        model = {"version": 1, "kind": "context", "salt": salt.hex(), "program": program.spec,
                 "profile": profile, "threshold": 1, "use_history": False, "variant": "guarded",
                 "fold_peaks": peaks}
        pair = self.profile_pair(model)
        pair.request("/invoice/456?sort=red")
        self.assertNotIn("web.profile", pair.seen)
        pair.request("/invoice/456?extra=blue")
        self.assertEqual(pair.seen["web.profile"], 1)
        pair.finish()

    def test_standalone_extension_uses_the_local_cut_in_both_runtimes(self):
        from dynamic_immunity.immune import web_install
        from dynamic_immunity.innate import web_profile as w
        salt = b"6"*32
        normal = w.sample(http_event("GET", "/orders?view=100", {}).view, salt)
        spec = json.loads(web_install.ADAPTIVE.read_bytes())["cross_fit"]
        rows = [(f"{i:02x}", normal) for i in range(256)]
        program, profile, peaks = web_install.extension_profile(spec, rows)
        model = {"version": 1, "kind": "context", "salt": salt.hex(), "program": program.spec,
                 "profile": profile, "threshold": web_install.guarded_cut(peaks), "use_history": False,
                 "variant": "extension", "fold_peaks": peaks}
        pair = self.profile_pair(model)
        pair.request("/orders?view=120")
        pair.request("/orders?extra=120")
        self.assertNotIn("web.profile", pair.seen)
        pair.request("/orders?extra=north-shipments-99")
        self.assertEqual(pair.seen["web.profile"], 1)
        pair.finish()

    def test_transfer_dictionary_is_local_to_one_field_and_needs_corroboration(self):
        from dynamic_immunity.innate.web_transfer import tokens
        value = list(tokens("orange:blue"))
        path = list(tokens("/ledger-429"))
        config = {"version": 1, "kind": "transfer", "salt": "43"*32, "patterns": [
            ["v", *value], ["p", *path], ["P", "/", "A", "-", "D", "/"],
            ["v", *list(tokens("plum:"))], ["v", *list(tokens("red."))]]}
        pair = self.profile_pair(config)
        pair.request("/ledger-215")
        pair.request("/ledger?color=orange")
        pair.request("/ledger?color=plum:", body=b"red.", method="POST")
        self.assertNotIn("web.profile", pair.seen)
        pair.request("/ledger?color=orange:blue")
        pair.request("/ledger-215/")
        pair.request("/ledger?color=plum:red.")
        self.assertEqual(pair.seen["web.profile"], 3)
        pair.finish()

    def test_web_profile_patterns_use_only_values(self):
        from dynamic_immunity.immune import web_install
        from dynamic_immunity.innate import web_profile as w
        spec = web_install.templates()["patterns"]["program"]
        value = "blue.4444.red.22.finished"
        fragment = b"v" + w.Program(spec).project(w.skeleton(value))[:max(spec["orders"])+3]
        pair = self.profile_pair({"version": 1, "kind": "patterns", "salt": "45"*32,
                                  "program": spec, "fragments": [fragment.hex()]})
        pair.request("/" + value)
        self.assertNotIn("web.profile", pair.seen)
        pair.request("/invoice?memo=" + value)
        self.assertEqual(pair.seen["web.profile"], 1)
        pair.finish()

    def test_web_profile_temporal_score(self):
        from dynamic_immunity.innate import web_profile as w
        salt = b"7" * 32
        spec = {"groups": ["-_", "()"], "bands": [1, 4, 10], "orders": [1, 3], "window": 12,
                "score": "min(1, broken + foreign + uncommon) * min(2, recent + variants) // 2"}
        sample = w.sample(http_event("GET", "/invoice?sort=blue", {}).view, salt)
        model = w.fit(w.Program(spec), [sample]*50)
        pair = self.profile_pair({"version": 1, "kind": "context", "salt": salt.hex(),
                                  "program": spec, "threshold": 1, "profile": model})
        pair.request("/invoice?sort=blue")
        pair.advance(1)
        pair.request("/invoice?sort=cyan")
        pair.request("/invoice?sort=blue-2025", ip="203.0.113.9")
        self.assertNotIn("web.profile", pair.seen)
        pair.advance(2)
        pair.request("/invoice?sort=blue-2025")
        self.assertEqual(pair.seen["web.profile"], 1)
        pair.advance(13)
        pair.request("/invoice?sort=blue-2025")
        self.assertEqual(pair.seen["web.profile"], 1)
        pair.finish()

    def test_authored_feature_keeps_word_boundaries_order_and_field_scope(self):
        from dynamic_immunity.immune import discovery
        from dynamic_immunity.innate import extractors

        detector = extractors.compile_source("web", """def extract(text):
    first = near(text, 8, ['blue', 'red'], 'receipt')
    return first and word(text, ['review', 'ledger'])
""")
        with mock.patch.object(discovery, "installed", return_value={"web": detector}):
            pair = Pair(self)
            pair.request("/review/receipt-blue")
            pair.request("/preview/blue-receipt")
            pair.request("/review", method="POST", body=b"red-receipt")
            self.assertNotIn(detector.trigger.id, pair.seen)
            pair.request("/review/blue-receipt")
            pair.request("/audit", method="POST", body=b"ledger red-receipt", ip="203.0.113.8")
            self.assertEqual(pair.seen.get(detector.trigger.id), 2)
            pair.finish()

    def test_ordinary_requests_and_the_record_that_is_not_rewritten_every_time(self):
        pair = Pair(self)
        pair.establish("203.0.113.7")
        pair.establish("203.0.113.8", PHONE)
        pair.advance(700)
        first, _ = pair.request("/projects/1?tab=activity")
        self.assertEqual(pair.stored("ip:203.0.113.7")["hits"], 7)
        for index in range(40):                 # within the minute: counted in memory, by address and by fingerprint
            pair.advance(1.25)
            event, _ = pair.request(f"/projects/{index}?tab=files")
            if index % 3 == 0:
                pair.feedback(event, status=200)
        self.assertEqual(pair.stored("ip:203.0.113.7")["hits"], 7)
        pair.advance(20)
        pair.request("/", ip="203.0.113.8", headers=PHONE)     # another client finds the counts due and writes them
        self.assertEqual(pair.stored("ip:203.0.113.7")["hits"], 47)
        pair.advance(61)
        pair.request("/projects/9")                            # and the client's own record is due again
        pair.feedback(first, status=200)
        pair.feedback("no-such-event", status=200)
        pair.feedback("no-such-event", ok=True)
        dumped = pair.finish()
        self.assertEqual({row["key"]: row["hits"] for row in rows(dumped, "principals") if row["key"].startswith("ip:")},
                         {"ip:203.0.113.7": 48, "ip:203.0.113.8": 7})
        self.assertEqual(rows(dumped, "events"), [])
        self.assertEqual(len(rows(dumped, "corpus")), 15)
        # The edge read each record once after it was written and then knew that nobody had changed it.
        read, kept = pair.records
        self.assertGreater(kept, 3 * read)

    def test_every_request_is_written_when_touch_is_zero(self):
        pair = Pair(self, {"server": {"touch_seconds": 0}})
        pair.establish("203.0.113.7")
        pair.advance(700)
        for _ in range(5):
            pair.advance(1)
            pair.request("/projects/1")
        self.assertEqual(pair.stored("ip:203.0.113.7")["hits"], 11)
        pair.finish()

    def test_a_blocked_client_the_allowance_the_recheck_and_the_end_of_the_block(self):
        pair = Pair(self)
        who = "203.0.113.66"
        pair.request(f"/api/items?key={TOKENS[0]}", ip=who)                 # a decoy credential: blocked at once
        self.assertEqual(pair.seen.get("reflex.honeytoken"), 1)
        for _ in range(45):                                                 # 30 a minute are judged in full
            pair.advance(0.01)
            pair.request("/projects/1", ip=who)
        self.assertEqual(pair.engine.counters["refused_from_memory"], 16)
        pair.advance(2.5)
        pair.request("/projects/2", ip=who)                                 # the recheck
        pair.request("/projects/3", ip=who)
        self.assertEqual(pair.engine.counters["refused_from_memory"], 17)
        pair.advance(61)                                                    # a new minute, a new allowance
        for _ in range(35):
            pair.advance(0.02)
            pair.request("/projects/4", ip=who)
        self.assertEqual(pair.engine.counters["refused_from_memory"], 22)
        pair.request("/projects/4", ip="203.0.113.67", headers=PHONE)       # somebody else is not touched
        pair.advance(900)                                                   # the block has run out
        _, decision = pair.request("/projects/5", ip=who)
        self.assertEqual((decision.action, decision.stage), ("allow", "watch"))
        pair.request(f"/api/items?key={TOKENS[0]}", ip=who)                 # the second offence lasts twice as long
        self.assertEqual(pair.stored(f"ip:{who}")["offenses"], 2)
        pair.advance(1000)
        _, decision = pair.request("/projects/6", ip=who)
        self.assertEqual(decision.stage, "blocked")
        pair.advance(900)
        _, decision = pair.request("/projects/7", ip=who)
        self.assertEqual(decision.stage, "watch")
        dumped = pair.finish()
        self.assertEqual(kinds(dumped), ["stage", "stage"])
        self.assertEqual(len(rows(dumped, "incidents")), 1)     # never half an hour without something held against it

    def test_the_minute_of_a_blocked_client_ends_after_sixty_seconds_exactly(self):
        pair = Pair(self)
        pair.request(f"/api/items?key={TOKENS[0]}")
        for _ in range(29):
            pair.request("/projects/1")
        pair.request("/projects/1")
        self.assertEqual(pair.engine.counters["refused_from_memory"], 1)
        pair.advance(60.0)                                      # not a moment less: a new minute and a new allowance
        for _ in range(3):
            pair.request("/projects/1")
        pair.advance(0.5)
        for _ in range(30):
            pair.request("/projects/1")
        self.assertEqual(pair.engine.counters["refused_from_memory"], 4)
        pair.finish()

    def test_danger_decays_by_the_same_float(self):
        pair = Pair(self)
        # Intervals at which 0.5 ** x and exp2(-x) are not the same float where this was written.
        for index, seconds in enumerate((1288, 1571, 2532, 3041, 3088, 4088, 4332, 4888, 5122, 5888)):
            ip = f"198.51.100.{index + 1}"
            pair.request(SQLI, ip=ip, headers=SCRIPT)
            pair.advance(seconds)
            _, decision = pair.request("/projects/1", ip=ip, headers=SCRIPT)
            self.assertEqual(decision.total, 40.0 * 0.5 ** (seconds / 1800))
        pair.finish()

    def test_every_request_of_a_blocked_client_is_judged_when_the_recheck_is_zero(self):
        pair = Pair(self, {"server": {"blocked_recheck_seconds": 0}})
        pair.request(f"/api/items?key={TOKENS[0]}")
        for _ in range(40):
            pair.advance(0.01)
            pair.request("/projects/1")
        self.assertEqual(pair.engine.counters["refused_from_memory"], 0)
        pair.finish()

    def test_blocked_and_released_from_outside(self):
        pair = Pair(self)
        who, other = "203.0.113.70", "203.0.113.71"
        pair.establish(who)
        pair.establish(other, PHONE)
        pair.outside(lambda control: control.escalate(f"ip:{who}", stage="blocked", seconds=600, reason="an operator said so"))
        _, decision = pair.request("/projects/1", ip=who)       # within two seconds of the last look at the store:
        self.assertEqual(decision.stage, "blocked")             # judged in full, and blocked by its record
        pair.advance(2.1)
        for _ in range(40):
            pair.advance(0.01)
            pair.request("/projects/1", ip=who)
        self.assertGreater(pair.engine.counters["refused_from_memory"], 0)
        pair.outside(lambda control: control.release(f"ip:{who}"))
        pair.request("/projects/2", ip=who)                     # still refused from memory
        pair.advance(2.1)
        _, decision = pair.request("/projects/3", ip=who)       # and no longer once the store was looked at
        self.assertEqual((decision.action, decision.stage), ("allow", "normal"))
        # Danger from a signal outside the request path: enough of it blocks, too.
        pair.outside(lambda control: control.add_danger(f"ip:{other}", 70.0, "a log line"))
        _, decision = pair.request("/projects/4", ip=other, headers=PHONE)
        self.assertEqual(decision.stage, "quarantine")
        pair.outside(lambda control: control.add_danger(f"ip:{other}", 70.0, "another log line"))
        pair.advance(2.1)
        for _ in range(35):
            pair.advance(0.01)
            pair.request("/projects/5", ip=other, headers=PHONE)
        self.assertEqual(pair.seen["stage:blocked"], 77)
        pair.finish()

    def test_a_fingerprint_caps_and_counts_only_once_it_was_escalated(self):
        pair = Pair(self)
        fingerprint = http_event("GET", "/", SCRIPT, b"", "198.51.100.1").principals[1]
        for index in range(4):                                  # one address collects danger; the fingerprint is capped
            pair.advance(1)
            pair.request(SQLI, ip="198.51.100.1", headers=SCRIPT)
        self.assertEqual(pair.stored(fingerprint)["danger"], 59 * 0.5 ** (1 / 1800))    # 59 a second ago
        self.assertEqual(pair.stored("ip:198.51.100.1")["blocked_until"], pair.script.now - 1 + 900)
        _, decision = pair.request("/projects/1", ip="198.51.100.2", headers=SCRIPT)
        self.assertEqual((decision.stage, decision.delay_ms), ("normal", 0))    # the same fingerprint, another address
        pair.outside(lambda control: control.escalate(fingerprint, stage="quarantine", reason="one campaign"))
        _, decision = pair.request("/projects/1", ip="198.51.100.2", headers=SCRIPT)
        self.assertEqual((decision.stage, decision.delay_ms), ("normal", 1500))     # the address's own stage; slowed down
        pair.request("/admin/users", ip="198.51.100.3", headers=SCRIPT)
        self.assertEqual(pair.seen["stage.quarantine-sensitive"], 1)
        pair.outside(lambda control: control.escalate(fingerprint, stage="blocked", seconds=300))
        pair.advance(2.1)
        for index in range(40):                                 # refused by the fingerprint, from memory after the allowance
            pair.advance(0.01)
            pair.request("/projects/2", ip=f"198.51.100.{4 + index % 3}", headers=SCRIPT)
        self.assertGreater(pair.engine.counters["refused_from_memory"], 5)
        pair.advance(70)
        pair.request("/", ip="203.0.113.9")                     # the counts kept for the fingerprint are written
        pair.advance(300)
        _, decision = pair.request("/projects/3", ip="198.51.100.9", headers=SCRIPT)
        self.assertEqual((decision.action, decision.delay_ms), ("allow", 1500))     # the block ran out, the hold has not
        pair.finish()

    def test_decoys_and_what_they_serve(self):
        pair = Pair(self)
        paths = ("/.env", "/.env.bak", "/.git/config", "/.aws/credentials", "/config.php.bak", "/backup.sql", "/wp-login.php",
                 "/phpmyadmin/", "/actuator/env", "/server-status", "/admin/config.json", "/.ssh/id_rsa", "/.ENV/", "/PhpMyAdmin")
        for index, path in enumerate(paths):
            _, decision = pair.request(path, ip=f"198.51.100.{index + 1}", headers=SCRIPT)
            self.assertEqual(decision.action, "decoy", path)
            self.assertEqual(decision.decoy["status"], 200, path)
        pair.request("/.env", ip="198.51.100.1", headers=SCRIPT)            # twice: blocked
        _, decision = pair.request("/.env", ip="198.51.100.1", headers=SCRIPT)
        self.assertEqual((decision.action, decision.decoy), ("deny", None))
        # A decoy credential and a decoy path in one request: refused, and nothing is served.
        _, decision = pair.request(f"/.env?k={TOKENS[1]}", ip="198.51.100.40")
        self.assertEqual((decision.action, decision.decoy, decision.danger), ("deny", None, 100.0))
        dumped = pair.finish()
        self.assertEqual(sum("reflex.decoy" in row["rules"] for row in rows(dumped, "events")), 16)

    def test_no_decoys_when_they_are_switched_off(self):
        pair = Pair(self, {"server": {"decoys": {"enabled": False}}})
        _, decision = pair.request("/backup.sql")
        self.assertEqual((decision.action, decision.decoy), ("allow", None))
        _, decision = pair.request("/.env")
        self.assertEqual([reason.rule for reason in decision.reasons], ["innate.srv.secret-probe"])
        pair.finish()

    def test_decoy_credentials_wherever_and_however_they_are_sent(self):
        pair = Pair(self)
        token, other = TOKENS
        encoded = base64.b64encode(b"user=admin&key=" + token.encode() + b"&x=1").decode()
        sent = (
            dict(target=f"/api/items?key={token}"),
            dict(target="/api/items", headers={**BROWSER, "Authorization": f"Bearer {other}"}),
            dict(target="/api/items", headers={**BROWSER, "Cookie": f"session={token.upper()}"}),
            dict(target="/api/items", headers={**BROWSER, "X-Api-Key": token[::-1]}),
            dict(target="/api/login", method="POST", body=json.dumps({"user": "admin", "key": token}).encode(),
                 headers={**BROWSER, "Content-Type": "application/json"}),
            dict(target="/api/login", method="POST", body=f"blob={encoded}".encode(),
                 headers={**BROWSER, "Content-Type": "application/x-www-form-urlencoded"}),
            dict(target=f"/files/{token.encode().hex()}"),
            dict(target=f"/api/items?password={token}"),        # redacted in what is stored, still seen
        )
        for index, request in enumerate(sent):
            _, decision = pair.request(ip=f"198.51.100.{index + 1}", **request)
            self.assertEqual([reason.rule for reason in decision.reasons][:1], ["reflex.honeytoken"], request)
        _, decision = pair.request(f"/api/items?key={token[:20]}", ip="198.51.100.99")     # half of one is nothing
        self.assertEqual(decision.reasons, [])
        dumped = pair.finish()
        self.assertFalse(any(token in row["payload"] and "password" in row["payload"] for row in rows(dumped, "events")))

    def test_a_burst_takes_a_client_through_every_stage(self):
        pair = Pair(self)
        for _ in range(75):                                     # 60 in ten seconds is what a person produces
            pair.advance(0.05)
            pair.request("/projects/1")
        for name in ("reflex.burst", "stage.quarantine", "stage.blocked", "stage:watch", "stage:quarantine", "stage:blocked"):
            self.assertIn(name, pair.seen)
        _, decision = pair.request("/projects/1", ip="203.0.113.50", headers=PHONE, rate=500)   # counted by an edge
        self.assertEqual([reason.rule for reason in decision.reasons], ["reflex.burst"])
        _, decision = pair.request("/projects/1", ip="203.0.113.51", headers=PHONE, rate=True)
        self.assertEqual(decision.reasons, [])
        dumped = pair.finish()
        self.assertEqual(kinds(dumped), ["stage", "stage"])
        self.assertEqual(len(json.loads(dict(dumped["kv"])["escalations"])), 3)

    def test_probing_is_noticed_from_the_responses(self):
        pair = Pair(self)
        for index in range(15):
            pair.advance(1)
            event, _ = pair.request(f"/guess/{index}")
            pair.feedback(event, status=(404, 403, 401, 400, 405, 410)[index % 6])
        _, decision = pair.request("/guess/again")
        self.assertEqual([reason.rule for reason in decision.reasons], ["reflex.probing"])
        _, decision = pair.request("/guess/again")              # said once within the window
        self.assertEqual(decision.reasons, [])
        pair.advance(61)
        _, decision = pair.request("/guess/later")              # and the misses are forgotten after it
        self.assertEqual(decision.reasons, [])
        for index in range(15):
            event, _ = pair.request(f"/guess/more/{index}")
            pair.feedback(event, status=404)
            pair.feedback(event, status=500)                    # reported twice: the second finds the stored event
        pair.request("/guess/again")
        self.assertEqual(pair.seen["reflex.probing"], 2)
        dumped = pair.finish()
        self.assertIn("500", [row["outcome"] for row in rows(dumped, "events")])

    def test_quarantine_slows_down_guards_what_is_sensitive_and_refuses_what_is_suspicious(self):
        pair = Pair(self)
        who = "203.0.113.90"
        pair.outside(lambda control: control.escalate(f"ip:{who}", stage="quarantine", reason="the defender"))
        _, decision = pair.request("/projects/1", ip=who)
        self.assertEqual((decision.action, decision.stage, decision.delay_ms), ("allow", "quarantine", 1500))
        _, decision = pair.request("/login", ip=who)
        self.assertEqual([reason.rule for reason in decision.reasons], ["stage.quarantine-sensitive"])
        _, decision = pair.request("/fetch?url=http://127.0.0.1:6379/", ip=who)     # a built-in refusal
        self.assertEqual([reason.rule for reason in decision.reasons], ["innate.srv.ssrf-internal"])
        _, decision = pair.request(SQLI, ip=who)                                    # the refusal already blocks it
        self.assertEqual([reason.rule for reason in decision.reasons], ["stage.blocked"])
        self.assertEqual(decision.stage, "blocked")
        dumped = pair.finish()
        self.assertEqual(len(rows(dumped, "events")), 4)

    def test_a_stage_is_held_while_danger_decays_and_an_incident_ends_after_a_gap(self):
        def prepare(control):
            (control.home / "rules" / "site.json").write_text(json.dumps([
                {"id": "site.odd-export", "title": "Export of everything", "surface": "server", "action": "tag",
                 "danger": 26, "match": {"all": [{"field": "route", "value": "/api/everything"}]}},
                {"id": "site.never", "title": "Never here", "surface": "server", "action": "deny", "danger": 12.5,
                 "match": {"all": [{"field": "path_clean", "op": "startswith", "value": "/internal/"}]}},
            ]))

        pair = Pair(self, prepare=prepare)
        # A time exactly halfway between two numbers of seventeen digits: Python writes the even one.
        pair.advance(245 / 256)
        _, first = pair.request("/api/everything")
        self.assertEqual((first.stage, first.danger), ("watch", 26.0))
        written = pair.engine.store._all("SELECT labels FROM principals WHERE key = ?", ("ip:203.0.113.7",))[0][0]
        self.assertEqual(written, '{"_hold_watch": 1797000900.9570312}')
        pair.advance(300)                                       # the danger is below the threshold, the hold is not over
        _, held = pair.request("/projects/1")
        self.assertEqual((held.stage, held.incident), ("watch", first.incident))
        self.assertLess(held.total, 25)
        pair.advance(700)
        _, later = pair.request("/projects/1")
        self.assertEqual((later.stage, later.incident), ("normal", ""))
        pair.advance(1500)
        _, again = pair.request("/internal/metrics")            # an operator's rule that refuses: a new incident
        self.assertEqual(again.action, "deny")
        self.assertNotIn(again.incident, ("", first.incident))
        pair.advance(10)
        _, more = pair.request("/internal/metrics?x=1")
        self.assertEqual(more.incident, again.incident)
        self.assertEqual(more.total, pair.stored("ip:203.0.113.7")["danger"])
        dumped = pair.finish()
        self.assertEqual([row["events"] for row in rows(dumped, "incidents")], [2, 2])
        self.assertIn("_strong", json.loads(rows(dumped, "principals")[1]["labels"]))

    def test_enough_escalations_start_a_fever(self):
        pair = Pair(self, prepare=lambda control: antibody(control, "ab_export", EXPORT))
        for index in range(5):
            pair.advance(20)
            pair.request(SQLI, ip=f"198.51.100.{index + 1}", headers=SCRIPT)
        self.assertNotIn("fever", pair.seen)                    # the request that starts it is judged without it
        _, decision = pair.request(SQLI, ip="198.51.100.20")
        self.assertEqual((decision.fever, decision.danger, decision.stage), (True, 60.0, "quarantine"))
        _, decision = pair.request("/fetch?url=http://10.0.0.8/", ip="198.51.100.21")   # 40 becomes 60: quarantine
        self.assertEqual((decision.danger, decision.stage), (60.0, "quarantine"))
        _, decision = pair.request(f"/x?k={TOKENS[0]}", ip="198.51.100.23")             # no more than 100 all the same
        self.assertEqual(decision.danger, 100.0)
        for _ in range(2):                                      # learned rules alone stay below the lowered threshold
            _, decision = pair.request("/api/export?fmt=raw", ip="198.51.100.24")
        self.assertEqual((decision.danger, decision.total, decision.stage), (45.0, 39.0, "watch"))
        pair.advance(901)
        _, decision = pair.request(SQLI, ip="198.51.100.22")
        self.assertEqual((decision.fever, decision.danger, decision.stage), (False, 40.0, "watch"))
        dumped = pair.finish()
        self.assertEqual(kinds(dumped).count("fever"), 1)

    def test_a_fever_started_by_another_process(self):
        pair = Pair(self)
        pair.request("/projects/1")
        for index in range(5):
            pair.outside(lambda control, index=index: control.escalate(f"ip:198.51.100.{index}", stage="watch"))
        _, decision = pair.request("/projects/2", ip="203.0.113.30")    # not heard of yet
        self.assertFalse(decision.fever)
        pair.advance(1.9)
        _, decision = pair.request("/projects/2", ip="203.0.113.30")    # the store is looked at every two seconds
        self.assertFalse(decision.fever)
        pair.advance(0.1)
        _, decision = pair.request(SQLI, ip="203.0.113.31")
        self.assertEqual((decision.fever, decision.danger), (True, 60.0))
        dumped = pair.finish()
        self.assertEqual(kinds(dumped).count("fever"), 1)       # started once, by the other process

    def test_a_learned_rule_a_client_in_good_standing_and_the_quorum(self):
        pair = Pair(self, prepare=lambda control: antibody(control, "ab_export", EXPORT))
        raw = "/api/export?fmt=raw&part=1"
        for who in ("203.0.113.1", "203.0.113.2", "203.0.113.3"):
            pair.establish(who, PHONE if who.endswith("2") else None)
        pair.advance(900)
        _, decision = pair.request(raw, ip="198.51.100.1", headers=SCRIPT)      # no standing: refused, and it counts
        self.assertEqual((decision.action, decision.danger, decision.disputed), ("deny", 30.0, []))
        _, decision = pair.request(raw, ip="203.0.113.1")                       # good standing: refused, not held against it
        self.assertEqual((decision.action, decision.danger, decision.disputed), ("deny", 0.0, ["ab_export"]))
        pair.request(raw, ip="203.0.113.1")                                     # the same client again is no second voice
        _, decision = pair.request(raw + "%27+union+select+1", ip="203.0.113.1")    # something else objects as well
        self.assertEqual((decision.disputed, decision.danger), ([], 70.0))
        _, decision = pair.request(raw, ip="203.0.113.2", headers=PHONE)        # the second client: the rule is narrowed
        self.assertEqual((decision.action, decision.spared, decision.reasons), ("allow", ["ab_export"], []))
        for _ in range(5):
            pair.advance(30)
            _, decision = pair.request(raw, ip="203.0.113.3")
            self.assertEqual((decision.action, decision.spared), ("allow", ["ab_export"]))
        _, decision = pair.request(raw, ip="203.0.113.3")                       # the passes of a day are used up
        self.assertEqual((decision.action, decision.danger, decision.spared), ("deny", 30.0, []))
        pair.advance(86400)
        _, decision = pair.request(raw, ip="203.0.113.3")
        self.assertEqual((decision.action, decision.spared), ("allow", ["ab_export"]))
        dumped = pair.finish()
        self.assertEqual([json.loads(line)["state"] for line in dumped["alerts"] if '"antibody"' in line], ["disputed", "scoped"])
        record = rows(dumped, "antibodies")[0]
        self.assertEqual(json.loads(record["rule"])["scope"], "untrusted")
        self.assertEqual((record["hits"], record["hostile_matches"], record["benign_matches"]), (13, 3, 10))

    def test_learned_rules_alone_do_not_quarantine_and_are_forgiven(self):
        def prepare(control):
            antibody(control, "ab_export", EXPORT, origin="defender")
            antibody(control, "ab_dump", DUMP, origin="vaccine", danger=45)

        pair = Pair(self, {"learning": {"clean_pass_budget": 0}}, prepare)
        who = "198.51.100.7"
        for index in range(4):
            pair.advance(5)
            _, decision = pair.request(f"/api/export?fmt=raw&n={index}", ip=who, headers=SCRIPT)
            self.assertEqual((decision.action, decision.stage), ("deny", "watch"))
        self.assertEqual(pair.stored(f"ip:{who}")["danger"], 59.0)
        _, decision = pair.request("/api/dump?all=1&fmt=raw", ip=who, headers=SCRIPT)
        self.assertEqual((decision.danger, decision.total), (45.0, 59.0))
        soft = pair.stored(f"ip:{who}")["labels"]["_soft"]
        self.assertEqual(soft, decision.incident)
        pair.establish(who, SCRIPT, 8)
        pair.advance(7200)                                      # back to normal: the incident is not held against it
        _, decision = pair.request("/api/export?fmt=raw", ip=who, headers=SCRIPT)
        self.assertEqual((decision.disputed, decision.danger), (["ab_export"], 0.0))
        pair.advance(10)
        _, decision = pair.request(SQLI, ip=who, headers=SCRIPT)                # a rule that shipped: held against it
        self.assertNotIn("_soft", pair.stored(f"ip:{who}")["labels"])
        pair.advance(7200)
        _, decision = pair.request("/api/export?fmt=raw", ip=who, headers=SCRIPT)
        self.assertEqual((decision.disputed, decision.danger), ([], 30.0))
        pair.establish("203.0.113.4")
        pair.advance(900)
        _, decision = pair.request("/api/export?fmt=raw", ip="203.0.113.4")     # the second voice narrows the rule,
        self.assertEqual((decision.action, decision.disputed, decision.spared), ("deny", ["ab_export"], []))  # with no pass
        # With no passes to give, a narrowed rule refuses a client in good standing too. (The version of the
        # rules is the time they changed: a second change needs a later time to be one.)
        pair.advance(5)
        pair.outside(lambda control: (antibody(control, "ab_scoped", {"all": [{"field": "route", "value": "/api/scoped"}]},
                                               scope="untrusted"), control.bump_rules()))
        pair.establish("203.0.113.5", PHONE)
        pair.advance(900)
        _, decision = pair.request("/api/scoped", ip="203.0.113.5", headers=PHONE)
        self.assertEqual((decision.action, decision.spared, decision.danger), ("deny", [], 30.0))
        pair.finish()

    def test_a_rule_that_observes(self):
        def prepare(control):
            antibody(control, "ob_export", EXPORT, state="observing", origin="defender")
            antibody(control, "ob_dump", DUMP, state="observing", origin="learned", evidence=())

        pair = Pair(self, prepare=prepare)
        raw = "/api/export?fmt=raw"
        pair.establish("203.0.113.1")
        pair.advance(900)
        unknown, decision = pair.request(raw, ip="198.51.100.1", headers=SCRIPT)    # an unknown client: proves nothing
        self.assertEqual((decision.action, decision.observed, decision.reasons), ("allow", ["ob_export"], []))
        known, _ = pair.request(raw, ip="203.0.113.1")                              # good standing: speaks against the rule
        pair.feedback(known, status=200)
        event, _ = pair.request(raw, ip="203.0.113.1")                              # and the response has to be a good one
        pair.feedback(event, status=500)
        event, _ = pair.request(raw, ip="203.0.113.1")
        pair.feedback(event, ok=True)
        _, decision = pair.request(raw + "&q=1%27+union+select+1", ip="198.51.100.2", headers=SCRIPT)  # refused by another rule
        self.assertEqual((decision.action, decision.observed), ("deny", ["ob_export"]))
        event, decision = pair.request("/api/dump?all=1", ip="198.51.100.2", headers=SCRIPT)    # under watch, and let through
        self.assertEqual((decision.action, decision.stage, decision.observed), ("allow", "watch", ["ob_dump"]))
        pair.feedback(event, status=200)
        pair.feedback(unknown, status=200)
        dumped = pair.finish()
        records = {row["id"]: (row["hits"], row["hostile_matches"], row["benign_matches"]) for row in rows(dumped, "antibodies")}
        self.assertEqual(records, {"ob_export": (5, 1, 2), "ob_dump": (1, 1, 0)})
        self.assertEqual(len(rows(dumped, "corpus")), 2)        # the two requests of the client in good standing that went well

    def test_an_outcome_that_arrives_after_the_decision_was_forgotten(self):
        pair = Pair(self, {"server": {"burst": {"requests": 10 ** 6, "seconds": 10}}},
                    lambda control: antibody(control, "ob_export", EXPORT, state="observing", origin="defender"))
        pair.establish("203.0.113.1")
        pair.advance(900)
        observed, _ = pair.request("/api/export?fmt=raw", ip="203.0.113.1")     # leaves an event behind
        first, _ = pair.request("/projects/first", ip="203.0.113.1")            # these two do not
        second, _ = pair.request("/projects/second", ip="203.0.113.1")
        answered = [pair.request(f"/projects/{index}", ip="203.0.113.1")[0] for index in range(50)]
        for event in answered[::2]:             # an outcome that arrived makes room: these no longer wait
            pair.feedback(event, status=200)
        for _ in range(10000 + 25 - 53 + 2):    # 10,000 are remembered; this pushes out the first two that waited
            pair.request("/projects/1", ip="203.0.113.1")
        pair.feedback(observed, status=200)     # read from its event: a client in good standing disputes the rule
        pair.feedback(first, status=200)        # nothing to go by any more
        pair.feedback(second, status=200)       # the oldest that is still remembered
        pair.feedback(answered[1], status=200)
        pair.feedback(answered[0], status=200)  # and an outcome reported twice is nothing new
        dumped = pair.finish()
        self.assertEqual([row["event"] for row in rows(dumped, "corpus")][-3:], [observed.id, second.id, answered[1].id])
        self.assertEqual(rows(dumped, "antibodies")[0]["benign_matches"], 1)

    def test_a_proven_rule_that_contains_while_it_observes(self):
        def prepare(control):
            antibody(control, "ob_export", EXPORT, state="observing", origin="defender")
            antibody(control, "ob_dump", DUMP, state="observing", origin="learned", evidence=())

        pair = Pair(self, {"learning": {"contain_while_observing": True}}, prepare)
        pair.establish("203.0.113.1")
        pair.advance(900)
        _, decision = pair.request("/api/export?fmt=raw", ip="198.51.100.1", headers=SCRIPT)
        self.assertEqual((decision.action, decision.observed, decision.danger), ("deny", ["ob_export"], 30.0))
        _, decision = pair.request("/api/dump?all=1", ip="198.51.100.3", headers=SCRIPT)    # not written from an attack here
        self.assertEqual((decision.action, decision.observed), ("allow", ["ob_dump"]))
        event, decision = pair.request("/api/export?fmt=raw", ip="203.0.113.1")             # good standing: only observed
        self.assertEqual((decision.action, decision.observed), ("allow", ["ob_export"]))
        pair.feedback(event, status=204)
        pair.finish()

    def test_the_sample_of_normal_traffic(self):
        pair = Pair(self, SMALL_SAMPLE)
        clients = [("203.0.113.%d" % (index + 1), (BROWSER, PHONE, SCRIPT)[index % 3]) for index in range(7)]
        for ip, headers in clients[:3]:
            pair.establish(ip, headers)
        pair.advance(900)
        sent = 0
        for window in range(3):
            for index in range(330 if window == 1 else 40):     # the middle window sees enough to be asked about again
                ip, headers = clients[(index * 5 + window) % len(clients)]
                event, _ = pair.request(f"/shop/{index % 17}?page={window}", ip=ip, headers=headers)
                pair.feedback(event, status=(200, 200, 302, 200, 500)[index % 5])
                sent += 1
                if index % 23 == 22:
                    pair.advance(6)                             # a full window is looked at again after five seconds
            pair.advance(100)
        event, _ = pair.request("/shop/1", ip=clients[0][0], headers=clients[0][1])
        pair.feedback(event, ok=False)
        self.assertEqual(len(pair.engine.store._all("SELECT * FROM corpus_seen")), 3)
        pair.advance(100 * 17)                                  # windows that are long over are forgotten
        event, _ = pair.request("/shop/1", ip=clients[0][0], headers=clients[0][1])
        pair.feedback(event, ok=True)
        dumped = pair.finish()
        kept = rows(dumped, "corpus")
        self.assertEqual((len(kept), sorted({row["vouched"] for row in kept})), (7, [0, 1]))
        self.assertEqual(pair.script.sqlite, 78)                # samples were replaced, by SQLite's choice among those kept
        self.assertGreater(pair.script.randoms, sent)
        self.assertEqual([row["seen"] for row in rows(dumped, "corpus_seen")], [1])

    def test_a_busy_window_is_not_asked_about_every_request(self):
        pair = Pair(self, {"server": {"burst": {"requests": 10 ** 6, "seconds": 10}},
                           "learning": {"corpus_size": 6, "corpus_windows": 2, "normal_window_seconds": 10 ** 6}})
        store = pair.engine.store
        with mock.patch.object(store, "count_corpus", wraps=store.count_corpus) as counted, \
                mock.patch.object(store, "add_corpus", wraps=store.add_corpus) as added:
            for index in range(7000):
                event, _ = pair.request(f"/shop/{index % 50}", ip="203.0.113.%d" % (1 + index % 5))
                pair.feedback(event, status=200)
            self.assertLess(counted.call_count, 200)            # the store is not asked once for each of the 7,000
            self.assertGreater(counted.call_count, added.call_count)    # it is told how many there were, in batches
        dumped = pair.finish()
        seen = rows(dumped, "corpus_seen")[0]["seen"]
        self.assertTrue(6500 < seen < 7000, seen)               # all but those that still wait to be reported
        self.assertEqual(len(rows(dumped, "corpus")), 3)

    def test_a_suspect_takes_its_samples_with_it_and_the_cap_of_one_client(self):
        pair = Pair(self, {"learning": {"corpus_size": 40, "corpus_windows": 2, "corpus_per_client": 3, "corpus_sample": 0.7,
                                        "normal_window_seconds": 3600}})
        for index in range(30):
            ip = "203.0.113.%d" % (1 + index % 2)
            event, _ = pair.request(f"/docs/{index}", ip=ip)
            pair.feedback(event, status=200)
        self.assertEqual(len(pair.engine.store.corpus("server")), 6)
        pair.request("/.env", ip="203.0.113.1")                 # strong evidence: what it sent is no longer normal
        self.assertEqual(len(pair.engine.store.corpus("server")), 3)
        event, _ = pair.request("/docs/1", ip="203.0.113.1")
        pair.feedback(event, status=200)                        # nothing a suspect sends is sampled
        dumped = pair.finish()
        self.assertEqual({row["principal"] for row in rows(dumped, "corpus")}, {"ip:203.0.113.2"})
        # What it got through before is kept for whoever writes the next rule.
        passed = [row for row in rows(dumped, "events") if "passed:" in row["rules"]]
        incident = pair.stored("ip:203.0.113.1")["incident"]
        self.assertEqual([(row["principal"], row["kind"], row["action"], row["stage"], row["flagged"], row["incident"], row["rules"]) for row in passed],
                         [("ip:203.0.113.1", "http.request", "allow", "normal", 0, "", json.dumps(["passed:" + incident]))] * 3)

    def test_how_long_an_answer_was_and_how_a_value_was_spelled(self):
        pair = Pair(self, {"learning": {"corpus_per_client": 100}})
        form = {**BROWSER, "Content-Type": "application/x-www-form-urlencoded"}
        typed = {**BROWSER, "Content-Type": "application/json"}
        many = "&".join("p%02d=A" % n for n in range(30))
        for index, (method, target, headers, body, size, names) in enumerate((
                ("GET", "/loans?stage=OPEN&reach=own", BROWSER, b"", 403, ["stage"]),
                ("GET", "/loans?stage=open%09&reach=own", BROWSER, b"", 0, ["stage"]),
                ("GET", "/loans?stage=%EF%BD%8Fpen", BROWSER, b"", None, ["stage"]),
                ("GET", "/loans?stage=open&note=two+words", BROWSER, b"", 2**40, []),
                ("GET", "/loans?" + many, BROWSER, b"", 5, ["p%02d" % n for n in range(20)]),
                ("POST", "/loans", form, b"stage=Open&stage=open&Reach[]=own", 7, ["stage"]),
                ("POST", "/loans", typed, '{"n": 1.50, "yes": true, "b\u00e9": "\u00c9", "say \\"hi\\"": "A", "x": "a"}'.encode(), 8, ["b\u00e9", 'say "hi"']),
                ("GET", "/loans?q=" + "a" * 200 + "B", BROWSER, b"", 9, []),
        )):
            event, _ = pair.request(target, ip="203.0.113.%d" % (index + 1), headers=headers, method=method, body=body)
            self.assertEqual(event.respelled, names, target)
            pair.feedback(event, status=200, size=size)
        event, _ = pair.request(SQLI + "&Stage=OPEN", ip="198.51.100.1")
        pair.advance(9000)                                      # let through again, but not forgotten
        event, _ = pair.request("/loans?stage=OPEN", ip="198.51.100.1")
        pair.feedback(event, status=200, size=9000)
        dumped = pair.finish()
        kept = [json.loads(row["payload"]) for row in rows(dumped, "corpus")]
        self.assertEqual([sample.get("answer") for sample in kept][:8], [403, 0, None, 2**40, 5, 7, 8, 9])
        self.assertEqual([len(sample.get("respelled", [])) for sample in kept][:8], [1, 1, 1, 0, 20, 1, 2, 0])
        self.assertTrue(any(json.loads(row["payload"]).get("respelled") == ["stage"] for row in rows(dumped, "events")))

    def test_what_the_firewall_behind_the_engine_refused(self):
        pair = Pair(self, None, lambda control: antibody(control, "ob_export", EXPORT, state="observing", origin="defender"))
        ordinary, _ = pair.request("/projects/1")                   # leaves no event behind
        pair.not_forwarded(ordinary)
        observed, _ = pair.request("/api/export?fmt=raw")
        pair.not_forwarded(observed)
        pair.not_forwarded(observed)                                # reported twice is nothing new
        caught, _ = pair.request(SQLI, ip="198.51.100.1")
        pair.advance(30)
        watched, decision = pair.request("/loans?stage=open", ip="198.51.100.1")
        self.assertEqual((decision.action, decision.stage), ("allow", "watch"))
        pair.not_forwarded(watched)
        dumped = pair.finish()
        self.assertEqual({row["id"]: row["outcome"] for row in rows(dumped, "events")},
                         {observed.id: "refused", caught.id: "", watched.id: "refused"})
        self.assertEqual((rows(dumped, "corpus"), rows(dumped, "antibodies")[0]["benign_matches"]), ([], 0))

    def test_samples_without_windows_and_without_learning(self):
        for learning, expected in (({"normal_window_seconds": 0, "corpus_size": 5, "corpus_per_client": 4}, 5),
                                   ({"enabled": False}, 0), ({"corpus_sample": 0.0}, 0)):
            with self.subTest(learning=learning):
                pair = Pair(self, {"learning": learning})
                for index in range(9):
                    event, _ = pair.request(f"/docs/{index}", ip="203.0.113.%d" % (1 + index // 6))
                    pair.feedback(event, status=200)
                self.assertEqual(len(rows(pair.finish(), "corpus")), expected)

    def test_rules_an_operator_wrote_and_rules_nobody_keeps_a_record_of(self):
        def prepare(control):
            (control.home / "rules" / "site.json").write_text(json.dumps([
                {"id": "site.ask", "title": "Would ask a person", "surface": "server", "action": "ask", "danger": 5,
                 "match": {"all": [{"field": "method", "op": "in", "value": ["PUT", "DELETE"]}, {"field": "length", "op": "gt", "value": 3}]}},
                {"id": "pack.reports", "title": "From a pack of rules", "surface": "any", "action": "deny", "danger": 15, "origin": "vaccine",
                 "match": {"any": [{"field": "path_clean", "op": "endswith", "value": "/reports.xml"},
                                   {"field": "headers.x-debug", "op": "exists"},
                                   {"not": {"field": "host", "op": "ne", "value": "old.app.test"}}]}},
                {"id": "site.agent-only", "title": "Not for servers", "surface": "agent", "action": "deny", "danger": 90,
                 "match": {"all": [{"field": "path_clean", "op": "contains", "value": "/projects"}]}},
            ] + [{"id": f"site.part{index}", "title": "A little", "surface": "server", "action": "tag", "danger": index / 10,
                  "match": {"all": [{"field": "route", "value": "/parts"}]}} for index in PARTS]
              + [{"id": f"site.many{index:02d}", "title": "One of many", "surface": "server", "action": "tag", "danger": 0.25,
                  "match": {"all": [{"field": "route", "value": "/many"}]}} for index in range(45)]))

        pair = Pair(self, prepare=prepare)
        pair.establish("203.0.113.1")
        pair.advance(900)
        _, decision = pair.request("/projects/1", ip="198.51.100.9", method="PUT", body=b"name=x")
        self.assertEqual((decision.action, decision.danger), ("deny", 5.0))        # nobody to ask on a server
        for target, headers in (("/a/reports.xml", BROWSER), ("/b", {**BROWSER, "X-Debug": "1"}), ("/c", {**BROWSER, "Host": "old.app.test"})):
            _, decision = pair.request(target, ip="203.0.113.1", headers=headers)
            self.assertEqual((decision.action, decision.disputed), ("deny", ["pack.reports"]), target)
        _, decision = pair.request("/a/reports.xml", ip="198.51.100.1", headers=SCRIPT)
        self.assertEqual((decision.action, decision.danger, decision.disputed), ("deny", 15.0, []))
        if PARTS:
            _, decision = pair.request("/parts", ip="198.51.100.2", headers=SCRIPT)
            self.assertEqual(decision.danger, 0.6)              # 0.1 + 0.2 + 0.3 is that only if added with care
        _, decision = pair.request("/many", ip="198.51.100.1", headers=SCRIPT)     # an incident names at most 40 rules
        self.assertEqual((len(decision.reasons), decision.danger), (45, 11.25))
        dumped = pair.finish()
        self.assertEqual(kinds(dumped), [])                     # a rule without a record is not disputed anywhere
        self.assertIn(40, [len(json.loads(row["rules"])) for row in rows(dumped, "incidents")])

    def test_blocks_of_a_second_and_an_engine_that_waits_as_long_as_it_takes(self):
        pair = Pair(self, {"stages": {"block_seconds": 1, "block_max_seconds": 3}, "server": {"max_wait_ms": 0}})
        ends = []
        for offence in range(4):
            pair.request(f"/x?k={TOKENS[0]}")
            ends.append(pair.stored("ip:203.0.113.7")["blocked_until"] - pair.script.now)
            pair.advance(0.4)
            _, decision = pair.request("/projects/1")
            self.assertEqual(decision.stage, "blocked")
            pair.advance(ends[-1])                              # over, and the store was not looked at since
            _, decision = pair.request("/projects/1")
            self.assertEqual(decision.stage, "quarantine")
            pair.advance(1900)
        self.assertEqual(ends, [1.0, 2.0, 3.0, 3.0])            # doubled each time, up to the longest there is
        pair.finish()

    def test_more_voices_and_more_escalations_than_are_kept(self):
        pair = Pair(self, {"fever": {"window_seconds": 10 ** 6, "trigger": 10 ** 6}, "notify": {"min_stage": "watch"}},
                    lambda control: antibody(control, "ob_export", EXPORT, state="observing", origin="defender"))
        clients = ["203.0.%d.%d" % (index // 200, index % 200 + 1) for index in range(205)]
        for ip in clients[:53]:
            pair.establish(ip, requests=5)
        pair.advance(900)
        for ip in clients[:53]:                                 # 53 clients in good standing speak against one rule
            event, _ = pair.request("/api/export?fmt=raw", ip=ip)
            pair.feedback(event, status=200)
        for ip in clients:                                      # and 205 clients come under watch
            pair.advance(1)
            pair.request(SQLI, ip=ip)
        dumped = pair.finish()
        voices = json.loads(rows(dumped, "antibodies")[0]["rule"])["disputed_by"]
        self.assertEqual((len(voices), voices[-1]), (50, "ip:" + clients[52]))
        self.assertEqual(len(json.loads(dict(dumped["kv"])["escalations"])), 200)
        self.assertEqual((kinds(dumped).count("antibody"), kinds(dumped).count("stage")), (53, 205))

    def test_a_hold_another_process_set_for_longer_and_alerts_that_cannot_be_written(self):
        pair = Pair(self, {"notify": {"min_stage": "sometime"}})
        for home in pair.homes:
            (home / "alerts.jsonl").mkdir()                     # nothing can be appended to this
        pair.outside(lambda control: control.escalate("ip:203.0.113.7", stage="watch"), {"stages": {"hold_seconds": 5000}})
        held = pair.stored("ip:203.0.113.7")["labels"]["_hold_watch"]
        pair.request(SQLI)
        pair.request(SQLI)
        labels = pair.stored("ip:203.0.113.7")["labels"]
        self.assertEqual((labels["_hold_watch"], labels["_hold_quarantine"]), (held, pair.script.now + 900))
        dumped = pair.finish()
        self.assertEqual(dumped["alerts"], [])

    @unittest.skipUnless(os.environ.get("IMMUNITY_ENGINE_LONG"), "takes a minute: IMMUNITY_ENGINE_LONG=1")
    def test_what_is_kept_in_memory_has_a_limit(self):
        # 50,000 clients is where the engine starts over with what it only keeps in memory.
        pair = Pair(self, {"learning": {"established_requests": 1, "established_seconds": 0, "enabled": False},
                           "stages": {"block_seconds": 30}})
        clients = ["10.%d.%d.%d" % (index // 65536, index // 256 % 256, index % 256) for index in range(50003)]
        for ip in clients:                                      # more rates and more misses than are remembered
            event, _ = pair.request("/projects/1", ip=ip)
            pair.feedback(event, status=404)
        pair.request(f"/x?k={TOKENS[0]}", ip="198.51.100.1", headers=SCRIPT)
        for _ in range(40):
            pair.request("/projects/1", ip="198.51.100.1", headers=SCRIPT)
        for ip in clients[:50000]:                              # more counts waiting to be written than are remembered:
            pair.request("/projects/1", ip=ip)
        pair.request("/projects/1", ip="198.51.100.1", headers=SCRIPT)     # ... found by a refusal from memory
        for ip in clients:
            pair.request("/projects/1", ip=ip)                  # ... and found by a request that is only counted
        pair.advance(61)
        pair.request("/projects/1", ip=clients[0])
        for ip in clients[:50002]:                              # more blocked clients than are remembered
            pair.advance(0.001)
            pair.request(f"/x?k={TOKENS[0]}", ip=ip, headers=SCRIPT)
        dumped = pair.finish()
        self.assertEqual(len(rows(dumped, "principals")), 50003 + 3)

    def test_observe_mode_records_and_refuses_nothing(self):
        pair = Pair(self, {"mode": "observe"})
        for _ in range(5):
            pair.advance(0.5)
            _, decision = pair.request(SQLI)
            self.assertEqual((decision.action, decision.enforced), ("deny", False))
        self.assertEqual(decision.stage, "blocked")
        pair.advance(3)
        for _ in range(40):
            pair.advance(0.01)
            _, decision = pair.request("/projects/1")
        self.assertEqual(pair.engine.counters, {"judged": 45, "refused": 0, "refused_from_memory": 0, "not_judged": 0})
        _, decision = pair.request("/projects/1", op="not_judged")
        self.assertEqual((decision.action, decision.enforced, decision.shed), ("allow", False, True))
        dumped = pair.finish()
        self.assertEqual(len(rows(dumped, "events")), 45)

    def test_a_request_there_is_no_time_for(self):
        for overload in ("allow", "deny"):
            with self.subTest(overload=overload):
                pair = Pair(self, {"server": {"overload": overload}})
                _, decision = pair.request("/projects/1", op="not_judged")
                self.assertEqual((decision.action, decision.shed), (overload, True))
                for _ in range(70):                             # whoever floods the guard is the one turned away
                    pair.advance(0.01)
                    _, decision = pair.request("/projects/1", ip="198.51.100.1", op="not_judged")
                self.assertEqual((decision.action, [reason.rule for reason in decision.reasons]), ("deny", ["guard.overload"]))
                pair.request(f"/x?k={TOKENS[0]}", ip="198.51.100.2")
                _, decision = pair.request("/projects/1", ip="198.51.100.2", op="not_judged")   # known to be blocked
                self.assertEqual((decision.stage, decision.shed), ("blocked", False))
                pair.advance(61)
                pair.request("/projects/1", op="not_judged")
                dumped = pair.finish()
                self.assertEqual(kinds(dumped).count("guard-overload"), 2)

    def test_what_is_kept_of_a_body_has_no_credentials(self):
        pair = Pair(self, {"learning": {"corpus_per_client": 50}})
        form = {**BROWSER, "Content-Type": "application/x-www-form-urlencoded"}
        typed = {**BROWSER, "Content-Type": "Application/JSON"}
        bodies = (
            (form, b"user=alice&password=correct-horse&remember=1"),
            (form, b"user=alice&new_password=a%26b&api_key=k1&q=" + b"x" * 5000),
            (typed, json.dumps({"user": "alice", "password": "correct-horse", "n": 1}).encode()),
            (typed, json.dumps({"note": 'she said "hi"', "password": 'a "quoted" pass\\', "x": [1, 2]}).encode()),
            (typed, json.dumps({"credentials": {"user": "a", "pass": ["x", "}"], "deep": {"k": "]"}}, "token": 12345, "b": 1}).encode()),
            (typed, b'{"user": "alice", "password": "never closed'),
            (typed, b'{"user": "alice", "password" : "s3cret word" , "n": 1}'),
            (form, b'filter={"token": "k1"}&password=correct-horse'),      # the one that comes first decides
            (BROWSER, 'secret=caf\u00e9 \u2603&name=\U0001f600'.encode()),
            ({**BROWSER, "Content-Type": "multipart/form-data; boundary=XyZ"},
             b'--XyZ\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n--XyZ\r\n'
             b'Content-Disposition: form-data; name="upload"; filename="a.txt"\r\n\r\nsecret=1\r\n--XyZ--\r\n'),
        )
        for index, (headers, body) in enumerate(bodies):          # ordinary logins: samples of normal traffic
            event, decision = pair.request("/login", ip=f"203.0.113.{index + 1}", headers=headers, method="POST", body=body)
            self.assertEqual(decision.action, "allow", body)
            pair.feedback(event, status=200)
        for index, (headers, body) in enumerate(bodies):          # the same bodies on requests that are refused
            _, decision = pair.request(SQLI, ip=f"198.51.100.{index + 1}", headers=headers, method="POST", body=body)
            self.assertEqual(decision.action, "deny", body)
        # The word alone is no credential: a quotation mark that is never closed names nothing.
        pair.request(SQLI, ip="198.51.100.77", method="POST", body=b'she said "my password is safe')
        dumped = pair.finish()
        kept = [json.loads(row["payload"])["view"]["body"] for row in rows(dumped, "corpus") + rows(dumped, "events")]
        self.assertEqual(kept.pop(), 'she said "my password is safe')
        self.assertEqual(len(kept), 2 * len(bodies))
        for body in kept:
            for word in ("correct-horse", "hunter2", "never closed", "quoted", "12345", "k1", "caf", "a&b", "s3cret", "remember"):
                self.assertNotIn(word, body)
        self.assertEqual(sum("<redacted>" in body for body in kept), 2 * len(bodies))
        self.assertIn('{"credentials": <redacted>', kept)        # nothing from where the first such value begins
        self.assertIn('filter={"token": <redacted>', kept)

    def test_events_whose_principals_are_not_a_client_and_its_fingerprint(self):
        pair = Pair(self)
        who = "ip:203.0.113.7"
        pair.establish("203.0.113.7")
        fingerprint = http_event("GET", "/", BROWSER, b"", "203.0.113.7").principals[1]
        shapes = ([fingerprint, who], [who, who], [who, fingerprint, fingerprint], [fingerprint], ["session:abc", who],
                  [who, "ip:203.0.113.8", fingerprint])
        for round in range(3):
            for index, principals in enumerate(shapes):
                event = http_event("GET", SQLI if (round + index) % 4 == 3 else f"/projects/{index}", BROWSER, b"", "203.0.113.7")
                event.principals = list(principals)
                _, decision = pair.judge(event)
                self.assertEqual(decision.principal, principals[0])
                pair.advance(0.5)
                pair.request(f"/projects/{index}?usual=1")      # and the usual shape in between, from what the edge kept
            pair.advance(700)
        dumped = pair.finish()
        self.assertEqual({row["key"] for row in rows(dumped, "principals")}, {who, fingerprint, "session:abc", "ip:203.0.113.8"})

    def test_a_request_that_could_not_be_read(self):
        pair = Pair(self)
        unreadable = http_event(None, "/x", BROWSER, b"", "203.0.113.7")
        self.assertIn("unreadable", unreadable.view)
        _, decision = pair.judge(unreadable)
        self.assertEqual([reason.rule for reason in decision.reasons], ["reflex.unreadable"])
        _, decision = pair.request("/café/K?q=ü&x=%F0%9F%98%80", headers={**BROWSER, "X-Note": "naïve \U0001f600"},
                                   method="TRACE", body="café   \x7f".encode())
        self.assertEqual([reason.rule for reason in decision.reasons], ["innate.srv.method"])
        dumped = pair.finish()
        self.assertIn("é", rows(dumped, "events")[1]["payload"])

    def test_random_sequences(self):
        chosen = os.environ.get("IMMUNITY_ENGINE_SEEDS")
        seeds = [int(seed) for seed in (chosen or "11,12,13").split(",")]
        steps = int(os.environ.get("IMMUNITY_ENGINE_OPS", "2500"))
        for seed in seeds:
            with self.subTest(seed=seed):
                pair = random_sequence(self, seed, steps)
                pair.finish()
                if os.environ.get("IMMUNITY_ENGINE_SEEN"):
                    print(seed, pair.steps, sorted(pair.seen.items()))
                if not chosen and steps >= 2500:        # the sequences that are run every time get everywhere
                    for name in ("reflex.decoy", "reflex.honeytoken", "reflex.burst", "stage.blocked", "stage:quarantine",
                                 "action:deny", "action:decoy", "observe:ob_dump", "dispute:ab_export", "spared:ab_export"):
                        self.assertIn(name, pair.seen, (seed, sorted(pair.seen)))


ORDINARY = ("/", "/projects/{n}", "/projects/{n}?tab=activity", "/shop/{n}?page={m}", "/api/search?q=red+shoes&page={m}",
            "/static/app.{n}.js", "/docs/intro", "/api/export?fmt=csv", "/login", "/admin/users/{n}", "/api/dump?part={m}")
LEARNED = ("/api/export?fmt=raw", "/api/export?fmt=raw&n={n}", "/api/dump?all=1", "/api/dump?all=1&fmt=raw", "/guess/{n}",
           "/api/everything", "/api/new/{m}")
HOSTILE = (SQLI, "/files?name=../../etc/passwd", "/page?x=<script>alert(1)</script>", "/fetch?url=http://169.254.169.254/latest/",
           "/fetch?url=http://127.0.0.1:6379/", "/ping?host=a;cat+/etc/passwd", "/render?tpl={{7*7}}", "/.git/HEAD", "/.env",
           "/backup.sql", "/wp-login.php", "/x?k=" + TOKENS[0], "/log?m=${jndi:ldap://x.invalid/a}", "/caf\u00e9?q=\u212a%27+or+%271%27=%271")
AGENTS = (BROWSER, PHONE, SCRIPT, {**BROWSER, "User-Agent": "sqlmap/1.8"})
# From milliseconds to days; mostly short, so that rates, windows and allowances are all crossed.
PAUSES = (0.001, 0.004, 0.02, 0.02, 0.1, 0.1, 0.5, 0.5, 1.0, 2.5, 2.5, 7.0, 20.0, 61.0, 61.0, 130.0, 400.0, 950.0, 1900.0, 7300.0,
          30000.0, 90000.0, 200000.0)
STATUSES = (200, 200, 200, 200, 204, 301, 404, 404, 403, 401, 500, None)


def random_sequence(case, seed, steps):
    """Regular clients and a few hostile ones, outcomes, clock steps, and now and then an operator or the defender."""
    rng = random.Random(seed)
    sizes = random.Random(seed + 1)     # apart, so that the rest of a sequence stays what it was

    def prepare(control):
        antibody(control, "ab_export", EXPORT)
        antibody(control, "ob_dump", DUMP, state="observing", origin="defender", danger=45)
        antibody(control, "ab_guess", {"all": [{"field": "path_template", "value": "/guess/{n}"}]}, origin="survey", danger=12)
        (control.home / "rules" / "site.json").write_text(json.dumps([
            {"id": "site.everything", "title": "Export of everything", "surface": "server", "action": "tag", "danger": 26.5,
             "match": {"all": [{"field": "route", "value": "/api/everything"}]}}]))

    overrides = merged(SMALL_SAMPLE, {
        # Rules do not run out here: when one does is decided where the rules are read, in Python.
        "learning": {"antibody_ttl_seconds": 10 ** 9, "contain_while_observing": seed % 2 == 1, "corpus_sample": 0.9,
                     "established_requests": 4, "established_seconds": 120, "clean_pass_budget": 2,
                     "standing_recovery_seconds": 3600, "clean_pass_window_seconds": 1800},
        "server": {"burst": {"requests": 25, "seconds": 10}, "probe": {"misses": 6, "seconds": 60},
                   "blocked_recorded_per_minute": 8, "touch_seconds": 30},
        "stages": {"hold_seconds": 300, "block_seconds": 120},
        "fever": {"trigger": 4, "window_seconds": 120, "duration_seconds": 200},
    })
    pair = Pair(case, overrides, prepare)
    regulars = [("203.0.113.%d" % (1 + index), AGENTS[index % 2]) for index in range(7)]
    others = [("198.51.100.%d" % (1 + index), AGENTS[2 + index % 2]) for index in range(4)]
    recent, added = [], 0

    def spell(target):
        return target.replace("{n}", str(rng.randrange(40))).replace("{m}", str(rng.randrange(5)))

    while pair.steps < steps:
        roll = rng.random()
        ip, headers = rng.choice(regulars) if rng.random() < 0.8 else rng.choice(others)
        if roll < 0.24:
            pair.advance(rng.choice(PAUSES) * (0.5 + rng.random()))
        elif roll < 0.62:
            event, _ = pair.request(spell(rng.choice(ORDINARY)), ip=ip, headers=headers,
                                    method=rng.choice(("GET", "GET", "GET", "POST", "HEAD")), rate=rng.choice((None,) * 30 + (3, 80)))
            recent.append(event.id)
        elif roll < 0.68:                                       # what the learned rules are about, from anybody
            event, _ = pair.request(spell(rng.choice(LEARNED)), ip=ip, headers=headers)
            recent.append(event.id)
        elif roll < 0.72:                                       # attacks, mostly from the same few addresses
            ip, headers = rng.choice(others) if rng.random() < 0.9 else rng.choice(regulars)
            body = rng.choice((b"", b"", b'{"q": "1 union select 2"}', TOKENS[1].encode()))
            event, _ = pair.request(spell(rng.choice(HOSTILE)), ip=ip, headers=headers, method="POST" if body else "GET", body=body)
            recent.append(event.id)
        elif roll < 0.74:                                       # a run of requests without a pause
            for _ in range(rng.randrange(5, 45)):
                pair.advance(rng.choice((0.0, 0.01, 0.05, 0.3)))
                event, _ = pair.request(spell(rng.choice(ORDINARY)), ip=ip, headers=headers)
                recent.append(event.id)
        elif roll < 0.975:
            if recent:
                event_id = recent.pop(rng.randrange(len(recent))) if rng.random() < 0.8 else rng.choice(recent)
                status = rng.choice(STATUSES)
                pair.feedback(event_id, status=status, ok=None if status is not None else rng.choice((True, False, None)),
                              size=sizes.choice((None, 0, sizes.randrange(10 ** 7))))
        elif roll < 0.98:
            pair.request(spell(rng.choice(ORDINARY)), ip=ip, headers=headers, op="not_judged")
        elif roll < 0.992:                                      # an operator, a sensor
            ip, headers = rng.choice(others) if rng.random() < 0.7 else rng.choice(regulars)
            key = rng.choice((f"ip:{ip}", f"ip:{ip}", http_event("GET", "/", headers, b"", ip).principals[1]))
            action = rng.choice(("watch", "quarantine", "blocked", "release", "release", "danger"))
            amount, seconds = rng.choice((10.0, 45.5, 120.0)), rng.choice((None, 30, 500))
            if action == "release":
                pair.outside(lambda control: control.release(key))
            elif action == "danger":
                pair.outside(lambda control: control.add_danger(key, amount, "a sensor"))
            else:
                pair.outside(lambda control: control.escalate(key, stage=action, seconds=seconds))
        else:                                                   # the defender: a new rule, or one that stops observing
            added += 1
            name, flip = f"ab_new_{added}", rng.random() < 0.5

            def change(control):
                record = control.store.antibody("ob_dump")
                if flip and record["state"] == "observing":
                    record["state"] = "active"
                    control.store.save_antibody(record)
                else:
                    antibody(control, name, {"all": [{"field": "route", "value": f"/api/new/{added % 5}"}]},
                             origin=("learned", "defender", "cve")[added % 3], danger=20 + added)
                control.bump_rules()

            pair.outside(change)
        del recent[:-400]
    return pair


if __name__ == "__main__":
    unittest.main()
