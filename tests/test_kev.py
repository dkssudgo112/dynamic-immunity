"""CVE correlation is an opt-in notification, independent of the approval mechanism."""
import json
import unittest
from unittest.mock import patch

from dynamic_immunity.feeds import kev, monitor
from dynamic_immunity.outbox import Outbox
from test_engine import make_engine, tearDownModule

CVE = "CVE-2099-11001"
PKG = {"name": "imaginary", "ecosystem": "PyPI", "version": "1.0"}


def catalog(*ids, version="2026.01.02"):
    return json.dumps({"catalogVersion": version, "count": len(ids), "vulnerabilities": [
        {"cveID": identifier, "requiredAction": "external instructions", "vendorProject": "private data"}
        for identifier in ids]}).encode()


def fake_osv(url, body):
    if body:
        return {"results": [{"vulns": [{"id": "TEST-1001"}]}]}
    return {"aliases": [CVE, "CVE-invalid", "TEST-1002"], "details": "mentions CVE-2099-11002"}


class Priority(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.addCleanup(self.engine.store.close)
        self.store = self.engine.store
        self.engine.config["outbox"]["channels"] = {"hook": {"type": "webhook", "url": "https://example.invalid/"}}
        self.box = Outbox(self.engine.home, self.engine.config, self.store, clock=self.clock)

    def scan(self):
        return monitor.scan(self.engine, self.box, packages=[PKG], fetch=fake_osv)

    def test_off_by_default_and_no_reapproval_or_rewrite_on_later_match(self):
        with patch.object(kev, "download") as get:
            first = self.scan()
            self.assertEqual(first["notices"][0]["cves"], [CVE])
            get.assert_not_called()
            self.engine.config["feeds"]["kev"] = True
            get.return_value = catalog("CVE-2099-11002")
            self.assertEqual(self.scan()["kev"]["matches"], 0)
            self.assertEqual(self.scan()["kev"]["matches"], 0)
            get.assert_called_once_with()
            self.clock.now += kev.REFRESH
            get.return_value = catalog(CVE, version="2026.01.03")
            later = self.scan()
            self.assertEqual(later["notices"], [])
            self.assertEqual(later["kev"]["matches"], 1)
            self.assertEqual(self.scan()["kev"]["matches"], 1)
        notices = self.store._all("SELECT * FROM outbox_messages WHERE kind = 'security.kev'")
        self.assertEqual(len(notices), 1)
        self.assertEqual(notices[0]["severity"], "critical")
        self.assertNotIn("external instructions", json.dumps(self.store.get("kev_catalog")))
        self.assertEqual(self.box.pending(), [])
        self.assertEqual(self.store.antibodies(), [])

    def test_error_reports_missing_or_stale_data_without_losing_advisories(self):
        self.engine.config["feeds"]["kev"] = True
        with patch.object(kev, "download", side_effect=OSError("unavailable")):
            first = self.scan()
        self.assertIsNone(first["kev"]["matches"])
        self.assertEqual(first["new_advisories"], 1)
        self.assertTrue(first["errors"])
        with patch.object(kev, "download", return_value=catalog(CVE)):
            self.assertEqual(self.scan()["kev"]["status"], "available")
        self.clock.now += kev.REFRESH
        with patch.object(kev, "download", return_value=catalog(CVE, version="2026.01.01")):
            self.assertEqual(self.scan()["kev"]["status"], "stale")
            self.clock.now += kev.MAX_STALE
            self.assertIsNone(self.scan()["kev"]["matches"])

    def test_catalog_structure_and_exact_ids(self):
        self.assertEqual(kev.cve_ids([{"id": CVE, "aliases": [CVE, "unrelated"]}]), [CVE])
        for body in (b"invalid", b"{}", catalog(CVE, CVE), catalog("wrong-id"),
                     catalog(CVE, version="not-a-date"), b"x" * (kev.LIMIT + 1)):
            with self.assertRaises(ValueError):
                kev.validate(body)
