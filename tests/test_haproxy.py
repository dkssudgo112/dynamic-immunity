"""An SPOP agent sees two trusted HAProxy fields and never application payloads."""
import io
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from dynamic_immunity.control.model import canonical, digest
from dynamic_immunity.onboarding import haproxy, kit, spoe


def hello():
    return spoe.frame(1, 0, 0, spoe.string("supported-versions") + b"\x08" + spoe.string("2.0") +
                      spoe.string("max-frame-size") + b"\x03" + spoe.number(16380) +
                      spoe.string("capabilities") + b"\x08" + spoe.string("pipelining"))


def notify(cert="e"*64, name="authorize"):
    return spoe.frame(3, 42, 1024, spoe.string(name) + b"\x02" +
                      spoe.string("route") + b"\x08" + spoe.string("di_archive") +
                      spoe.string("cert") + b"\x08" + spoe.string(cert))


class Protocol(unittest.TestCase):
    def test_integer_boundaries_and_bounded_decoding(self):
        for value in (0, 1, 239, 240, 255, 256, 2287, 2288, 264431, 264432, 2**32-1):
            reader = spoe.Reader(spoe.number(value))
            self.assertEqual(reader.number(), value)
            self.assertFalse(reader.more())
        for data in (b"\xff", b"\xf0\xff", b"\xff"*12):
            with self.assertRaises(ValueError):
                spoe.Reader(data).number()
        with self.assertRaises(ValueError):
            spoe.number(2**32)

    def test_one_scope_approval_and_missing_client_grant(self):
        outputs = []
        def check(route, peer):
            return route == "di_archive" and peer == "e"*64
        spoe.serve(io.BytesIO(hello() + notify() + notify("c"*64)), outputs.append, check)
        self.assertEqual(outputs[0][4], 101)
        for result, value in zip(outputs[1:], (17, 1)):
            self.assertEqual(result, spoe.frame(103, 42, 1024, b"\x01\x03\x01" + spoe.string("permit") + bytes([value])))

    def test_no_implicit_decision_on_unrecognized_or_partial_protocol(self):
        for value in (notify(), hello()+notify(name="other"), hello()+notify()[:-1], hello()+hello(),
                      struct.pack("!I", spoe.LIMIT+1), hello()+notify()[:5] + b"\x00"*4 + notify()[9:]):
            check = Mock()
            with self.assertRaises(ValueError):
                spoe.serve(io.BytesIO(value), lambda _: None, check)
            check.assert_not_called()


class Binding(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root / "routes.json"
        for filename in ("one.pem", "ca.pem", "bundle.pem"):
            p = self.root / filename
            p.write_text("placeholder")
            p.chmod(0o600)
        identities = patch.object(haproxy, "_fingerprint", side_effect=lambda p: digest(p.name))
        identities.start()
        self.addCleanup(identities.stop)
        self.data = {"tenant": "lab", "system": "gateway", "client_ca": "ca.pem", "server_pem": "bundle.pem",
                     "services": {"archive": {"listen": "127.0.0.1", "port": 9100,
                                              "local_port": 19000, "sensitive": True}},
                     "clients": [{"cert": "one.pem", "managed": True, "services": ["archive"]}]}

    def routes(self):
        self.file.write_bytes(canonical(self.data))
        return haproxy.Routes(self.file)

    def test_contract_change_requires_new_binding_and_never_includes_user_paths(self):
        route = self.routes()
        initial = route.specification(True)
        self.assertEqual(kit.manifest(initial)["contract"], digest(initial))
        self.assertNotIn(str(self.root), json.dumps(initial))
        self.assertNotIn("one.pem", json.dumps(initial))
        self.data["clients"][0]["managed"] = False
        self.assertNotEqual(initial, self.routes().specification(True))
        self.data["clients"][0]["managed"] = True
        self.data["services"]["archive"]["local_port"] = 19001
        self.assertNotEqual(initial, self.routes().specification(True))

    def test_invalid_destinations_and_unknown_settings(self):
        original = self.data["services"]["archive"]
        for patching in ({"listen": "example.invalid"}, {"local_port": 9100}, {"port": False},
                         {"sensitive": "true"}, {"local_port": "1\ninvalid"}, {"mode": "http"}):
            self.data["services"]["archive"] = dict(original, **patching)
            with self.assertRaises(ValueError):
                self.routes()
        self.data["services"] = {"other": original}
        with self.assertRaises(ValueError):
            self.routes()

    def test_portable_contract_does_not_relax_generated_path_validation(self):
        ref = self.root / "private key.pem"
        (self.root / "bundle.pem").rename(ref)
        self.data["server_pem"] = ref.name
        routes = self.routes()
        self.assertNotIn(ref.name, json.dumps(routes.specification(True)))
        with self.assertRaisesRegex(ValueError, "simple absolute"):
            routes.generate(self.root / "edge")
        self.assertFalse((self.root / "edge").exists())

    @unittest.skipUnless(os.name == "posix", "HAProxy uses a private Unix socket")
    def test_socket_ownership_and_unknown_client(self):
        if len(str(self.root.resolve())) > 74 or " " in str(self.root):
            self.skipTest("short Unix socket path required")
        route = self.routes()
        directory = self.root / "edge"
        result = route.generate(directory)
        self.assertFalse(result["active"])
        cfg = (directory / "haproxy.cfg").read_text()
        self.assertIn("verify required", cfg)
        self.assertIn("reject unless", cfg)
        with patch.dict(os.environ, {"DI_SITE_CLIENT": "a"*34}), \
                route.endpoint(directory, 9000, "DI_SITE_CLIENT") as node:
            with patch.object(kit.client, "permits_operation", return_value=True) as check:
                self.assertFalse(node.authorize("di_archive", "a"*64))
                check.assert_not_called()
                self.assertTrue(node.authorize("di_archive", digest("one.pem").upper()))
                self.assertEqual(check.call_args.args[1]["target"], "network.connect")
                self.assertEqual(check.call_args.args[1]["body"], {"managed": True, "sensitive": True})
            self.assertEqual((directory / "check.sock").stat().st_mode & 0o777, 0o600)
        self.assertFalse((directory / "check.sock").exists())
        marker = directory / "check.sock"
        marker.write_bytes(b"unrelated")
        with patch.dict(os.environ, {"DI_SITE_CLIENT": "a"*34}), self.assertRaises(ValueError), \
                route.endpoint(directory, 9000, "DI_SITE_CLIENT"):
            self.fail("existing file must not be replaced")
        self.assertEqual(marker.read_bytes(), b"unrelated")
