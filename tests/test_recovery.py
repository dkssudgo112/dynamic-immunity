"""Quarantine only. Signature binding, independent decisions, crash handling and single durable claims."""
import os
import secrets
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from test_backup_store import ID, NOW, SAMPLE, group, row
from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import model, node, recovery, release
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.onboarding import backup_store, backups
from dynamic_immunity.outbox import Outbox
from dynamic_immunity.store import Store


@unittest.skipUnless(os.name == "posix" and release.signing_tool(), "POSIX and OpenSSH signing support required")
class Recovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.private = {k: Path(temp.name) / k for k in release.ROLES}
        for key in cls.private.values():
            subprocess.run([release.signing_tool(), "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f", str(key)],
                           capture_output=True, check=True, timeout=10)
        cls.public = {k: " ".join(path.with_suffix(".pub").read_text().split()[:2]) for k, path in cls.private.items()}

    def setUp(self):
        self.engine, self.clock = make_engine()
        self.addCleanup(self.engine.store.close)
        self.clock.now = NOW
        self.root = self.engine.home.parent.resolve()
        self.exchange = self.root / "exchange"
        self.dest = self.root / "output"
        for path in (self.exchange, self.dest, self.root / "repo"):
            path.mkdir(mode=0o700)
        key = patch.dict(os.environ, DI_IDENTITY=secrets.token_hex(32))
        key.start()
        self.addCleanup(key.stop)
        self.manifest = self.root / "inventory.json"
        self.manifest.write_bytes(model.canonical({"tenant": "lab", "catalogs": [group()]}))
        fix = patch.object(backup_store, "Repository")
        self.repo = fix.start().return_value.__enter__.return_value
        self.addCleanup(fix.stop)
        self.repo.identity = ID
        self.repo.list.return_value = [row("a", NOW - 120), row("b")]
        self.repo.read.return_value = b"test"
        self.asset, = backups.latest(self.repo, "lab", group(), NOW)[0]
        self.job = {"asset": self.asset, "catalog": "vault", "max_age": 3600, "files": {"orders": dict(SAMPLE)}}
        self.cfg = {"tenant": "lab", "node": "dr", "canary": "pilot", "targets": ["backup.restore"],
                    "keys": self.public, "audience": "dr", "identity_env": "DI_IDENTITY",
                    "restore": {"inventory": "inventory.json", "jobs": {"ledger": self.job},
                                "directory": "output", "exchange": "exchange"}}
        self.worker = self.start()
        self.store = self.worker.store
        self.outbox = self.worker.outbox

    def start(self):
        store = Store(self.root / "state.db")
        self.addCleanup(store.close)
        site = node.Node(store, self.cfg, self.clock)
        outbox = Outbox(self.engine.home, self.engine.config, store, clock=self.clock)
        return recovery.Worker(site, outbox, self.root, lambda: True)

    def request(self, snapshot=None):
        return self.worker.request("ledger", {"actor": "private-operator"}, snapshot)["id"]

    def ticket(self, identifier, approved=True):
        if approved:
            self.assertTrue(self.outbox.decide(identifier, "approved", "reviewer"))
        packet = self.worker.review(identifier)
        proof = recovery.sign(self.cfg, packet["statement"], packet["digest"], self.private["recovery"], NOW)
        (self.exchange / (identifier + ".json")).write_bytes(model.canonical(proof))
        return proof

    def check(self, state):
        self.assertEqual(self.worker.tick()["requests"][0]["state"], state)

    def test_older_explicit_point_one_time_replayed_after_restart(self):
        self.assertEqual(self.worker.points("ledger")["points"][0]["snapshot"], "b"*64)
        identifier = self.request("a"*64)
        self.ticket(identifier)
        resolved, = self.outbox.pump()
        defender = Defender(self.engine, outbox=self.outbox)
        self.assertFalse(defender.execute_approval(resolved)["done"])
        self.assertNotIn("private-operator", str(self.worker.review(identifier)))
        self.assertNotIn("private.sql", str(self.worker.review(identifier)))
        self.repo.list.return_value.append(row("c", NOW + 1))
        self.check("verified")
        self.repo.read.assert_called_once_with("a"*64, SAMPLE["path"], 4, SAMPLE["sha256"])
        released = self.dest / identifier / "orders"
        self.assertEqual(released.read_bytes(), b"test")
        self.assertEqual(released.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.start().tick()["requests"])
        self.assertEqual(self.worker.status()["totals"], {"verified": 1})

    def test_declined_pending_approved_and_concurrent_workers(self):
        declined = self.request()
        self.check("pending")
        self.assertTrue(self.outbox.decide(declined, "denied", "reviewer"))
        self.check("declined")
        identifier = self.request()
        self.assertTrue(self.outbox.decide(identifier, "approved", "reviewer"))
        self.check("awaiting_signature")
        self.assertFalse(self.repo.read.called)
        self.ticket(identifier, approved=False)
        workers = (self.worker, self.start())
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda worker: worker.tick(), workers))
        attempts = [r["state"] for result in results for r in result["requests"]]
        self.assertEqual(attempts.count("verified"), 1)
        self.assertEqual(self.repo.read.call_count, 1)

    def test_offline_signer_refuses_modified_statement_wrong_digest_or_key(self):
        identifier = self.request()
        self.outbox.decide(identifier, "approved", "reviewer")
        review = self.worker.review(identifier)
        for role, token in (("approval", review["digest"]), ("recovery", "f"*64)):
            with self.assertRaises(model.Refused):
                recovery.sign(self.cfg, review["statement"], token, self.private[role], NOW)
        review["statement"]["plan"]["snapshot"] = "c"*64
        with self.assertRaises(model.Refused):
            recovery.sign(self.cfg, review["statement"], review["digest"], self.private["recovery"], NOW)

    def test_expired_permission_or_ticket_never_retrieves_data(self):
        self.ticket(self.request())
        self.clock.now += 120
        self.check("refused")
        self.request()
        self.clock.now += 1801
        self.check("expired")
        self.assertFalse(self.repo.read.called)

    def test_no_ticket_reuse_across_requests_or_with_admin_authorization(self):
        original = self.ticket(self.request())
        self.check("verified")
        common = node.recovery_ticket(self.cfg, {"actor": "private-operator", "target": "backup.restore",
                                                "asset": self.asset}, self.private["recovery"], NOW)
        for proof in (common, original):
            other = self.request()
            self.outbox.decide(other, "approved", "reviewer")
            (self.exchange / (other + ".json")).write_bytes(model.canonical(proof))
            self.check("refused")
        self.assertEqual(self.repo.read.call_count, 1)

    def test_tamper_with_payload_or_change_grant(self):
        original = self.request()
        self.ticket(original)
        self.store._run("UPDATE outbox_approvals SET payload='{}' WHERE id=?", (original,))
        self.check("refused")
        self.ticket(self.request())
        self.job["files"]["orders"]["path"] = "/other"
        self.check("refused")
        self.assertFalse(self.repo.read.called)

    def test_no_overwrite_or_partial_release_on_bad_later_file(self):
        identifier = self.request()
        self.ticket(identifier)
        (self.dest / identifier).mkdir()
        prior = self.dest / identifier / "orders"
        prior.write_bytes(b"keep")
        self.check("failed")
        self.assertEqual(prior.read_bytes(), b"keep")
        self.job["files"]["second"] = dict(SAMPLE)
        identifier = self.request()
        self.ticket(identifier)
        self.repo.read.side_effect = [b"test", ValueError("corrupted")]
        self.check("failed")
        self.assertFalse((self.dest / identifier).exists())
        self.assertFalse(self.worker.tick()["requests"])

    def test_crash_after_claim_is_visible_without_retry(self):
        self.ticket(self.request())
        with patch.object(recovery, "_write", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.worker.tick()
        next_worker = self.start()
        self.assertFalse(next_worker.tick()["requests"])
        self.assertEqual(next_worker.status()["totals"], {"claimed": 1})
        self.assertFalse(list(self.dest.iterdir()))

    def test_missing_snapshot_or_change_during_read(self):
        self.ticket(self.request())
        self.repo.list.return_value.pop()
        self.check("failed")
        self.assertFalse(self.repo.read.called)
        self.ticket(self.request())
        def slow(*_):
            self.clock.now += 121
            return b"test"
        self.repo.read.side_effect = slow
        self.check("failed")
        self.assertFalse(list(self.dest.iterdir()))

    def test_prevent_directory_replacement_or_symlink_proof(self):
        identifier = self.request()
        self.ticket(identifier)
        path = self.exchange / (identifier + ".json")
        path.rename(self.root / "untrusted")
        path.symlink_to(self.root / "untrusted")
        self.check("refused")
        self.ticket(self.request())
        self.dest.rename(self.root / "old")
        self.dest.mkdir(0o700)
        self.check("failed")
        self.assertFalse(list(self.dest.iterdir()))

    def test_scope_and_filename_validation(self):
        with self.assertRaises(model.Refused):
            self.request("latest")
        with self.assertRaises(model.Refused):
            self.worker.request("ledger", {"actor": "private-operator", "target": "backup.delete"})
        self.job["files"]["../data"] = dict(SAMPLE)
        with self.assertRaises(model.Refused):
            self.request()
        self.dest.chmod(0o755)
        with self.assertRaises(model.Refused):
            self.start()

    def test_existing_unapproved_scope_cannot_gain_a_restore_job(self):
        site = self.root / "base.json"
        inputs = self.root / "grants.json"
        check = self.root / "checked.json"
        copy = self.root / "dr.json"
        grant = dict(self.job, hostname=row()["hostname"], paths=row()["paths"], sample="orders", interval=600)
        del grant["asset"]
        inputs.write_bytes(model.canonical({"orders": grant}))
        base = {k: v for k, v in self.cfg.items() if k != "restore"}
        for bad in (self.cfg, dict(base, targets=["backup.write"]), dict(base, tenant="other")):
            site.write_bytes(model.canonical(bad))
            with self.assertRaises(model.Refused):
                backups.prepare(self.manifest, inputs, check, (site, copy))
            self.assertFalse(copy.exists() or check.exists())
        site.write_bytes(model.canonical(base))
        report = backups.prepare(self.manifest, inputs, check, (site, copy))
        self.assertEqual(report["assets"]["orders"], self.asset)
        self.assertEqual(site.read_bytes(), model.canonical(base))
        self.assertEqual(copy.stat().st_mode & 0o777, 0o600)
