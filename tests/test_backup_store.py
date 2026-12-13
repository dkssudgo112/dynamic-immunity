"""Repository isolation, monotonic inventory, backup verification and Kubernetes status projection."""
import hashlib
import json
import os
import secrets
import unittest
from datetime import datetime, timezone
from http.client import HTTPConnection
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import model
from dynamic_immunity.onboarding import backup_store, backups, catalogs, inventory, velero

NOW = 1700000000
ID = "1" * 64
SAMPLE = {"path": "/private.sql", "size": 4, "sha256": hashlib.sha256(b"test").hexdigest()}
SOURCE = {"id": ID, "repository": "repo", "password_env": "DI_PRODUCT_REPO"}


def stamp(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def row(sid="a", ts=NOW, host="private-host"):
    return {"id": sid * 64, "short_id": sid * 8, "time": stamp(ts), "hostname": host,
            "tags": ["managed"], "paths": ["/private/ledger", "/data"]}


def group():
    return {"id": "vault", "kind": "restic", "source": SOURCE, "max_age": 3600, "tag": "managed"}


class Fixture(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.addCleanup(self.engine.store.close)
        self.clock.now = NOW
        self.root = self.engine.home.parent.resolve()
        self.manifest = self.root / "inventory.json"
        self.group = group()

    def poll(self, **kw):
        self.manifest.write_bytes(model.canonical({"tenant": "lab", "catalogs": [self.group]}))
        report = inventory.reconcile(self.engine, self.manifest, **kw)
        saved = str([entry["value"] for entry in self.engine.store._all("SELECT value FROM kv")])
        for raw in ("private-host", "private.sql", "private/ledger", "private-name", "private-spec",
                    "raw-status", "private-controller", "private-token"):
            self.assertNotIn(raw, saved)
            self.assertNotIn(raw, json.dumps(report))
        return report


class Backups(Fixture):
    def setUp(self):
        super().setUp()
        fix = patch.object(backup_store, "Repository")
        self.repo = fix.start().return_value.__enter__.return_value
        self.addCleanup(fix.stop)
        self.repo.identity = ID
        self.repo.list.return_value = [row()]

    def test_workload_grouping_independent_of_order_and_different_paths(self):
        self.repo.list.return_value += [dict(row("b", NOW - 1), paths=list(reversed(row()["paths"]))),
                                        dict(row("c"), paths=["/data"]), row("d", host="other")]
        result = self.poll()
        self.assertEqual((result["total"], result["catalog_metrics"], result["backup_verified"]), (3, 3, 0))
        self.assertTrue(all(s["format"] == "restic" and s["latest"] == NOW for s in result["systems"]))
        self.assertEqual(self.poll(require_gates=True)["stages"], {"gate_unverified": 3})
        self.assertFalse(self.repo.read.called)
        self.clock.now += 3600
        self.assertEqual(self.poll()["stages"], {"stale": 3})

    def test_missing_failed_and_regressed_are_distinct_even_after_config_change(self):
        self.repo.list.return_value = [dict(row(), time=stamp(NOW).replace("Z", ".120000009Z"))]
        key = self.poll()["systems"][0]["id"]
        self.repo.list.return_value = []
        self.assertEqual(self.poll()["backup_missing"], 1)
        self.repo.list.side_effect = OSError
        self.assertEqual(self.poll()["stages"], {"catalog_error": 1})
        self.repo.list.side_effect = None
        self.group.update(checks={key: dict(SAMPLE, interval=3600)})
        self.repo.list.return_value = [dict(row("c"), time=stamp(NOW).replace("Z", ".120000008Z"))]
        self.assertEqual(self.poll()["backup_regressed"], 1)
        self.assertFalse(self.repo.read.called)
        self.repo.list.return_value = [row("b", NOW + 1)]
        self.assertEqual(self.poll()["backup_verified"], 1)

    def test_untrusted_and_ambiguous_results_do_not_reset_watermark(self):
        self.poll()
        for rows in ([row(), row("b")], [dict(row(), tags=[])], [row("c", NOW + 10)], [dict(row(), id="latest")],
                     [dict(row(), time="2020-01-01")], [row(), row()]):
            self.repo.list.return_value = rows
            self.assertEqual(self.poll()["stages"], {"catalog_error": 1})
        self.repo.list.return_value = [row("b", NOW - 1)]
        self.assertEqual(self.poll()["backup_regressed"], 1)

    def test_checks_expire_and_only_apply_to_one_version(self):
        key = self.poll()["systems"][0]["id"]
        self.group["checks"] = {key: dict(SAMPLE, interval=60)}
        self.assertEqual(self.poll()["backup_verified"], 1)
        self.assertEqual(self.poll()["backup_attempts"], 0)
        self.repo.read.assert_called_once_with("a" * 64, SAMPLE["path"], 4, SAMPLE["sha256"])
        self.clock.now += 60
        self.assertEqual(inventory.status(self.engine)["backup_verified"], 0)
        self.repo.read.side_effect = ValueError("private-token")
        self.assertEqual(self.poll()["stages"], {"sample_failed": 1})
        self.assertEqual(self.poll()["backup_attempts"], 0)
        self.repo.read.side_effect = None
        self.repo.list.return_value = [row("b", NOW + 50)]
        self.assertEqual(self.poll()["backup_verified"], 1)
        self.assertEqual(inventory.status(self.engine, history=True)["daily"][0]["backup_attempts"], 3)
        self.group["checks"][key]["sha256"] = "0" * 64
        self.assertEqual(self.poll()["backup_attempts"], 1)

    def test_bounded_checks_rotate_over_members_and_missing_binding_is_visible(self):
        self.repo.list.return_value = [row(str(n), host=str(n)) for n in range(4)]
        members = self.poll()["systems"]
        self.group["checks"] = {s["id"]: dict(SAMPLE, interval=3600) for s in members}
        self.group["checks"]["vault." + "f"*24] = dict(SAMPLE, interval=3600)
        self.assertEqual(self.poll()["stages"], {"observing": 2, "sample_pending": 2, "snapshot_missing": 1})
        self.assertEqual(self.poll()["backup_verified"], 4)
        self.assertEqual(self.repo.read.call_count, 4)


class Reader(Fixture):
    def test_offline_profiles_are_private_and_missing_registrations_are_visible(self):
        self.manifest.write_bytes(model.canonical({"tenant": "lab", "catalogs": [self.group]}))
        grant = {"hostname": row()["hostname"], "paths": list(reversed(row()["paths"])), "catalog": "vault",
                 "files": {"ledger": SAMPLE}, "sample": "ledger", "max_age": 86400, "interval": 60}
        inputs = self.root / "grants.json"
        inputs.write_bytes(model.canonical({"reviewed": grant}))
        target = self.root / "observation.json"
        with patch.dict(os.environ, {}, clear=True):
            result = backups.prepare(self.manifest, inputs, target)
        self.assertEqual(result["recovery_jobs"], 0)
        self.assertNotIn("private-host", target.read_text())
        self.assertNotIn("private/ledger", target.read_text())
        self.assertNotIn("private.sql", str(result))
        with self.assertRaises(model.Refused):
            backups.prepare(self.manifest, inputs, target)
        with patch.object(backup_store, "Repository") as repo:
            store = repo.return_value.__enter__.return_value
            store.list.return_value = []
            store.identity = ID
            report = inventory.reconcile(self.engine, target)
            self.assertEqual(report["backup_missing"], 1)
            store.list.return_value = [row()]
            report = inventory.reconcile(self.engine, target)
            self.assertEqual(report["systems"][0]["id"], result["assets"]["reviewed"])
            self.assertEqual(report["backup_verified"], 1)

    def test_disallow_paths_and_unspecified_credentials(self):
        for path in ("", "/", "/../secret", "./ledger", "/a/./b", "/path\\a", "/a//b", "/a\nb", "--latest"):
            with self.assertRaises(model.Refused):
                backup_store.file_path(path)
        with self.assertRaises(model.Refused):
            backup_store.credential("OPENAI_API_KEY")
        with self.assertRaises(model.Refused):
            backup_store.Repository(self.root, dict(SOURCE, command="run"))
        for tag in ("", "one,two", "--flag", "../"):
            with self.assertRaises(model.Refused):
                backups.profile(dict(group(), tag=tag))

    def test_binary_pin_and_unexpected_repository_id(self):
        (self.root / "repo").mkdir()
        binary = self.root / "restic"
        binary.write_bytes(b"fixture")
        with patch.dict(os.environ, DI_RESTIC_BIN=str(binary), DI_RESTIC_SHA256="0"*64,
                        DI_PRODUCT_REPO=secrets.token_hex(32)):
            with self.assertRaises(model.Refused):
                backup_store.binary()
            os.environ["DI_RESTIC_SHA256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
            with patch.object(backup_store, "_run", return_value=model.canonical({"id": "a"*64})) as run:
                with self.assertRaises(model.Refused), backup_store.Repository(self.root, SOURCE):
                    self.fail()
                self.assertNotIn("PATH", run.call_args.args[1])
                self.assertNotIn("DI_PRODUCT_REPO", run.call_args.args[1])

    def test_only_regular_file_with_exact_checksum(self):
        repo = backup_store.Repository(self.root, SOURCE)
        repo.program, repo.cwd, repo.env = "", "", {}
        info = {"type": "file", "path": SAMPLE["path"], "size": 4}
        sid = "a"*64
        for body, file, output in ((sid, info, b"test"), ("b"*64, info, b"test"),
                                   (sid, dict(info, type="symlink"), b"test"), (sid, info, b"bad!"),
                                   (sid, dict(info, size=8), b"test")):
            rows = model.canonical({"id": body}) + b"\n" + model.canonical(file)
            with patch.object(backup_store, "_run", side_effect=[rows, output]):
                if body == sid and file == info and output == b"test":
                    self.assertEqual(backups.read(repo, sid, SAMPLE), b"test")
                else:
                    with self.assertRaises(model.Refused):
                        backups.read(repo, sid, SAMPLE)

    def test_remote_denies_writes_off_prefix_redirects_and_external_locations(self):
        cfg = dict(SOURCE, origin="https://storage.invalid", key_env="DI_PRODUCT_BACKUP")
        with patch.dict(os.environ, DI_PRODUCT_REPO=secrets.token_hex(32), DI_PRODUCT_BACKUP="user:"+secrets.token_hex(32)):
            for setting in (dict(cfg, repository="../escape"), dict(cfg, origin="http://127.0.0.1"),
                            dict(cfg, origin="https://storage.invalid/?follow=1")):
                with self.assertRaises(model.Refused), backup_store.remote(self.root, setting):
                    self.fail()
            with patch.object(backup_store, "HTTPSConnection") as upstream, backup_store.remote(self.root, cfg) as url:
                host = urlsplit(url.removeprefix("rest:"))
                for verb, path in (("PUT", "config"), ("DELETE", "config"), ("POST", "data/"), ("GET", "../other"),
                                   ("GET", "config?endpoint=bad"), ("GET", "/vault/")):
                    conn = HTTPConnection(host.hostname, host.port, timeout=2)
                    try:
                        conn.request(verb, host.path + path)
                        self.assertGreaterEqual(conn.getresponse().status, 400)
                    finally:
                        conn.close()
                upstream.assert_not_called()
                upstream.return_value.getresponse.return_value.__enter__.return_value.status = 302
                conn = HTTPConnection(host.hostname, host.port, timeout=2)
                try:
                    conn.request("GET", host.path + "config")
                    self.assertEqual(conn.getresponse().status, 403)
                    self.assertEqual(upstream.call_count, 1)
                finally:
                    conn.close()


class Velero(Fixture):
    def setUp(self):
        super().setUp()
        self.group = {"id": "dr", "kind": "velero", "namespace": "dr", "max_age": 600,
                      "source": {"origin": "https://example.invalid", "key_env": "DI_PRODUCT_DR"}}
        self.schedules = [self.item("Schedule", "Enabled", 0)]
        self.jobs = [self.item("Backup", "Completed", 30)]
        self.restores = []
        self.reader = Mock(side_effect=self.fetch)
        grant = patch.object(catalogs, "_reader", return_value=self.reader)
        grant.start()
        self.addCleanup(grant.stop)

    def item(self, kind, phase, offset):
        status = {"phase": phase, "completionTimestamp": stamp(NOW - 10), "expiration": stamp(NOW + 20),
                  "failureReason": "raw-status"}
        meta = {"uid": str(offset), "name": "private-name" + str(offset), "namespace": "dr",
                "creationTimestamp": stamp(NOW - 60 + offset), "labels": {velero.LABEL: "private-name0"}}
        return {"metadata": meta, "status": status, "spec": {"hooks": "private-spec"},
                "kind": kind, "apiVersion": "velero.io/v1"}

    def fetch(self, path, params):
        self.assertTrue(path.startswith("/apis/velero.io/v1/namespaces/dr/"))
        kind, items = {"schedules": ("Schedule", self.schedules), "backups": ("Backup", self.jobs),
                       "restores": ("Restore", self.restores)}[path.split("/")[-1]]
        return {"kind": kind + "List", "apiVersion": "velero.io/v1", "metadata": {"resourceVersion": "1"},
                "items": items}

    def test_schedule_missing_disabled_failed_expired_and_old_generation(self):
        self.assertEqual(self.poll()["expires"], NOW + 20)
        self.schedules[0]["spec"]["paused"] = True
        self.assertEqual(self.poll()["stages"], {"schedule_paused": 1})
        self.schedules[0]["spec"]["paused"] = False
        self.jobs.append(self.item("Backup", "PartiallyFailed", 31))
        self.assertEqual(self.poll()["backup_job_failures"], 1)
        self.jobs.pop()
        self.assertEqual(self.poll()["backup_regressed"], 1)
        self.jobs[0]["metadata"]["ownerReferences"] = [{"kind": "Schedule", "uid": "different"}]
        self.assertEqual(self.poll()["backup_missing"], 1)
        self.jobs.append(self.item("Backup", "Completed", 32))
        self.clock.now += 20
        self.assertEqual(self.poll()["backup_expired"], 1)
        self.schedules.clear()
        self.assertEqual(self.poll()["stages"], {"schedule_missing": 1})

    def test_restore_completeness_count_and_untrusted_phase(self):
        self.group["kind"] = "velero-restores"
        self.restores = [self.item("Restore", phase, i) for i, phase in
                         enumerate(["Completed", "Unknown", "Failed", "Completed", "Completed"])]
        self.restores[3]["status"]["errors"] = 1
        self.restores[4]["status"]["warnings"] = 1
        result = self.poll()
        self.assertEqual(result["stages"], {"restore_pending": 1, "restore_failed": 2, "observing": 1,
                                             "restore_warnings": 1})
        self.assertEqual(result["backup_verified"], 0)

    def test_lost_page_or_wrong_namespace_revokes_observation(self):
        self.poll()
        self.jobs[0]["metadata"]["namespace"] = "other"
        self.assertEqual(self.poll()["stages"], {"catalog_error": 1})
        self.reader.side_effect = None
        page = self.fetch("/apis/velero.io/v1/namespaces/dr/schedules", {})
        page["metadata"]["continue"] = "opaque"
        self.reader.return_value = page
        self.assertEqual(self.poll()["stages"], {"catalog_error": 1})
