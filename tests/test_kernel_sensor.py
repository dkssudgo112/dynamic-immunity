"""The driver ABI is replayable on any OS. Actual module tests run in a Linux guest."""
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import adapters, model, stream
from dynamic_immunity.onboarding import file_gate, kernel


def sample(cursor=2, epoch="0123456789abcdef"):
    return (f"DI1 {epoch} {cursor} 2\n{cursor-1} 999999 L 66697874757265\n"
            f"{cursor} 1000000 U 66697874757265\n").encode()


class Sensor(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "needs POSIX descriptors")
    def test_registration_uses_a_readable_regular_file_and_closes_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "document"
            path.write_bytes(b"fixture")
            api = Mock()
            api.fanotify_init.return_value = os.open(os.devnull, os.O_RDONLY)
            def inspect(group, flags, mask, descriptor, pathname):
                self.assertIsNone(pathname)
                self.assertEqual(os.read(descriptor, 7), b"fixture")
                return -1
            api.fanotify_mark.side_effect = inspect
            with patch.object(file_gate.sys, "platform", "linux"), patch.object(file_gate.ctypes, "CDLL", return_value=api):
                gate = file_gate.Gate(path)
                with self.assertRaisesRegex(OSError, "fanotify_mark"):
                    gate.__enter__()
                self.assertEqual((gate.handle, gate.group), (-1, -1))
                with self.assertRaises(ValueError):
                    file_gate.Gate(path.parent).__enter__()

    def test_bounded_ring_loss_reload_and_deduplication(self):
        first = kernel.events(sample())
        self.assertEqual(first["events"][0]["module"], "fixture")
        self.assertEqual(kernel.events(sample(), first)["events"], [])
        recent = kernel.events(sample(6), first)
        self.assertEqual(recent["lost"], 2)
        self.assertTrue(kernel.events(sample(epoch="a"*16), recent)["reset"])
        for bad in (sample(2), sample(7)[:-1], sample(7).replace(b" U ", b" X "),
                    sample(7).replace(b"DI1", b"DI2"), sample(7).replace(b" 2\n", b" 1\n")):
            with self.assertRaises(ValueError):
                kernel.events(bad, recent)

    def test_only_reviewable_events_can_become_signed_minimal_evidence(self):
        e, clock = make_engine()
        self.addCleanup(e.store.close)
        inbox = Mock()
        config = {"tenant": "office", "audience": "control", "identity_env": "LAB_ID",
                  "sources": {"sensor": {"zone": "server", "format": "json", "domain": "host",
                                         "key_env": "LAB_SIGN", "map": {"unknown_module": "host.module"}}}}
        settings = {"source": "sensor", "asset": "node", "approved_modules": ["di_watch"], "destination": config}
        with patch.dict(os.environ, LAB_ID=secrets.token_hex(32), LAB_SIGN=secrets.token_hex(32)):
            report = kernel.monitor(e, inbox, settings, sample())
            self.assertEqual(report["alerts"], 1)
            inbox.notify.assert_called_once()
            frame, = report["frames"]
            self.assertNotIn("fixture", str(frame))
            self.assertEqual(adapters.verify(config, frame, clock())["fact"], "host.module")
            self.assertEqual(stream.accept(e.store, config, [frame], clock())["accepted"], 1)
            self.assertEqual(kernel.monitor(e, inbox, settings, sample())["alerts"], 0)
            settings["approved_modules"].append("fixture")
            self.assertEqual(kernel.monitor(e, inbox, settings, sample(4))["alerts"], 0)

    def test_only_reviewed_driver_source_can_be_generated(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(__file__).parents[1] / "drivers" / "linux"
            kit = Path(tmp) / "kit"
            report = kernel.generate(kit, src, 32)
            self.assertFalse(report["loaded"])
            self.assertIn("DI_CAPACITY=32", (kit/"Kbuild").read_text())
            (kit/"di_watch.c").write_text("wrong")
            with self.assertRaises(model.Refused):
                kernel.generate(Path(tmp)/"bad", kit)
            with self.assertRaises(model.Refused):
                kernel.generate(Path(tmp)/"bad", src, "32")
