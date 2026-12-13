"""Pinned extensions, binary declarations, native callback formats and role separation."""
import copy
import io
import json
import os
import secrets
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import arena, model
from dynamic_immunity.demo.extensions import body, examples, framed, specification
from dynamic_immunity.onboarding import discovery, kit, native, plugins, trial, wire


class Manifests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "a.json"
        self.content = framed()
        self.path.write_bytes(model.canonical(self.content))
        self.pin = model.digest(self.content)

    def test_new_plugin_requires_correct_pin_and_cannot_change_in_place(self):
        registry = self.root / "installed"
        with self.assertRaises(model.Refused):
            plugins.install(self.path, registry, "0"*64)
        self.assertFalse(registry.exists())
        receipt = plugins.install(self.path, registry, self.pin)
        self.assertFalse(receipt["active"])
        self.assertEqual(plugins.catalog(registry)[0]["id"], self.content["id"])
        with self.assertRaises(FileExistsError):
            plugins.install(self.path, registry, self.pin)
        old = plugins.pin(receipt["path"], self.pin)
        self.content["transport"]["order"] = "big"
        Path(receipt["path"]).write_bytes(model.canonical(self.content))
        with self.assertRaises(model.Refused):
            plugins.catalog(registry)
        with self.assertRaises(model.Refused):
            plugins.pin(receipt["path"], self.pin)
        self.assertEqual(old["manifest"]["transport"]["order"], "little")

    def test_unknown_code_duplicate_methods_and_privileged_targets_are_rejected(self):
        for change in ({"module": "anything"}, {"format": "unknown"}, {"version": "../x"},
                       {"id": "git-receive"}, {"license": ""}, {"kind": "shell"}):
            with self.assertRaises(model.Refused):
                plugins.inspect(dict(self.content, **change))
        for change in ({"target": "recovery.restore"}, {"target": "backup.delete"},
                       {"opcode": self.content["collector"]["opcode"]}, {"opcode": 999},
                       {"fields": [["a", "exec"]]}, {"fields": [["x", "text"], ["x", "bool"]]}):
            bad = copy.deepcopy(self.content)
            bad["operations"]["exportBatch"].update(change)
            with self.assertRaises(model.Refused):
                plugins.inspect(bad)

    def test_embedded_manifest_binding_and_scope_are_mandatory(self):
        spec = specification("framed")
        spec["plugin"]["manifest"]["transport"]["magic"] = "fa00"
        with self.assertRaises(model.Refused):
            discovery.contract(spec)
        spec["plugin"]["sha256"] = model.digest(spec["plugin"]["manifest"])
        spec["targets"] = ["service.write"]
        with self.assertRaises(model.Refused):
            discovery.contract(spec)

    def test_all_native_kits_and_hooks_qualify_on_paired_examples(self):
        for name, (filename, op, _) in plugins.NATIVES.items():
            spec = specification(name)
            kit.generate(spec, self.root / name)
            self.assertTrue((self.root / name / filename).is_file())
            sdk = (self.root / name / "product.py").read_text()
            self.assertIn("before_" + op, sdk)
            self.assertNotIn("call_" + op, sdk)
            policy = trial.inspect_candidate(spec, examples(name, "training"))[0]
            self.assertTrue(trial.good(policy["holdout"]))
            if name == "jenkins-deploy":
                groovy = (self.root / name / "vars/diDeploy.groovy").read_text()
                self.assertLess(groovy.index("withCredentials"), groovy.index("approvedWork()"))

    def test_archived_model_projection_maps_the_binary_layout(self):
        path = Path(__file__).parents[1] / "benchmarks/results/framed-author.json"
        saved = json.loads(path.read_bytes())
        writer = Mock()
        writer.name = saved["provider"]
        writer.complete.return_value = json.dumps({"code": saved["projection"]["exportBatch"]["code"]})
        # The archived wizard inferred its projection from all eligible event columns.
        spec = {"tenant": "lab", "system": "vault", "mode": "observe", "targets": ["service.export"],
                "plugin": plugins.pin(self.path, self.pin)}
        candidate, _ = trial.inspect_candidate(spec, examples("framed", "dev"), provider=writer)
        policy = candidate["policy"]
        self.assertEqual(writer.complete.call_count, saved["calls"])
        self.assertEqual(policy["projection"], saved["projection"])
        self.assertEqual(arena.replay_adapter(policy, examples("framed", "held")), saved["review_panel"])
        self.assertNotIn("exportBatch", writer.complete.call_args.args[1])

    def test_no_plugin_import_or_shell_selection(self):
        generic = {"format": plugins.FORMAT, "id": "alpha", "version": "1.2.0", "license": "MIT",
                   "kind": "hook", "operations": {"publish": {"target": "service.write"}}}
        self.assertEqual(plugins.inspect(generic)["capabilities"], ["before"])
        generic["operations"] = {"name()": {"target": "service.write"}}
        with self.assertRaises(model.Refused):
            plugins.inspect(generic)

    def test_trusted_server_arguments(self):
        old, new = "a"*40, "b"*40
        lines = f"{old} {new} refs/heads/main\n{new} {'0'*40} refs/heads/feature\n"
        first, second = native.git_updates(io.BytesIO(lines.encode()))
        self.assertEqual((first["category"], first["change"]), ("protected", "update"))
        self.assertEqual(second["change"], "delete")
        flags = ["--uploader-username", "owner", "--uploader", "Person", "--project", "ledger",
                 "--refname", "refs/heads/main", "--oldrev", old, "--newrev", new]
        self.assertEqual(native.gerrit(flags)[0], "owner")
        with self.assertRaises(model.Refused):
            native.gerrit(flags + ["--uploader-username", "other"])
        with self.assertRaises(ValueError):
            native.git_updates(io.BytesIO(b"partial"))
        with self.assertRaises(KeyError):
            native.deployment({"BUILD_NUMBER": "1"})


class Framing(unittest.TestCase):
    def setUp(self):
        self.binding = kit.manifest(specification("framed"))
        self.action = self.binding["interface"]["operations"]["exportBatch"]
        self.nonce = secrets.token_bytes(16)
        self.env = patch.dict(os.environ, DI_WIRE_TEST=secrets.token_hex(32))
        self.env.start()
        self.addCleanup(self.env.stop)
        self.key = model.secret("DI_WIRE_TEST")
        self.event = body("framed", True, False)

    def encode(self):
        return wire.frame(self.binding, self.action, self.nonce, [self.event], self.key)

    def test_fixed_binary_decoding_both_byte_orders(self):
        fields = [["uid", "u16"], ["ok", "bool"], ["name", "text"], ["payload", "hex"], ["n", "u64"]]
        row = {"uid": 258, "ok": True, "name": "한글", "payload": "1000", "n": 2**62}
        for order in ("little", "big"):
            raw = wire.encode(fields, row, order)
            self.assertEqual(raw[:2], b"\x02\x01" if order == "little" else b"\x01\x02")
            self.assertEqual(wire.Reader(raw, order).row(fields), row)
        raw = self.encode()
        self.assertEqual(wire.decode(self.binding, self.action, raw, self.key), (self.nonce, [self.event]))

    def test_signatures_nonces_direction_and_clock(self):
        raw = self.encode()
        for data in (raw[:-1], raw + b"x", raw[:16] + bytes([raw[16] ^ 1]) + raw[17:]):
            with self.assertRaises(model.Refused):
                wire.decode(self.binding, self.action, data, self.key)
        with self.assertRaises(model.Refused):
            wire.decode(self.binding, self.action, raw, self.key, reply_to=self.nonce)
        with self.assertRaises(model.Refused):
            wire.decode(dict(self.binding, contract="0"*64), self.action, raw, self.key)
        reply = wire.frame(self.binding, self.action, self.nonce, [{"accepted": True, "count": 0}],
                           self.key, response=True)
        with self.assertRaises(model.Refused):
            wire.decode(self.binding, self.action, reply, self.key, reply_to=secrets.token_bytes(16))
        with patch.object(wire.time, "time", return_value=0), self.assertRaises(model.Refused):
            wire.decode(self.binding, self.action, raw, self.key)

    def test_bridge_cannot_process_the_same_request_twice(self):
        engine, _ = make_engine()
        self.addCleanup(engine.store.close)
        args = (engine.store, self.binding, self.action, self.encode(), "DI_WIRE_TEST")
        self.assertEqual(wire.accept(*args)[1], self.event)
        with self.assertRaises(model.Refused):
            wire.accept(*args)

    def test_truncation_and_target_restrictions(self):
        for url in ("tcp://corp.invalid:1", "tls://127.0.0.1:2/path", "tcp://127.0.0.1:0", "https://x:1"):
            with self.assertRaises(model.Refused):
                wire.origin(url)
        a, b = socket.socketpair()
        with a, b:
            b.sendall(b"\x40\x00cut")
            b.shutdown(socket.SHUT_WR)
            with self.assertRaises(model.Refused):
                wire.receive(a, self.binding["interface"]["transport"])

    def test_field_limits_and_no_implicit_casting(self):
        for name, value in (("approved", 1), ("size", -1), ("size", 2**32), ("scope", "x"*1025)):
            with self.assertRaises(model.Refused):
                wire.encode(self.action["fields"], {**self.event, name: value}, "big")
        with self.assertRaises(model.Refused):
            wire.encode(self.action["fields"], dict(self.event, additional=True), "big")
