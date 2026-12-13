"""The shipped skill prepares real inventories in a separate project. Only authorized reads can supply events."""
import io
import json
import os
import secrets
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.control.model import canonical
from dynamic_immunity.demo.onboarding import panel
from dynamic_immunity.onboarding import skills


class ConnectSkill(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.bundle = self.root / "product"
        self.manifest = self.bundle / "inventory.json"
        self.sample = self.root / "sample.json"
        self.row = {"detail": {"opCode": "sensitive-task"}, "principal": {"ref": "sensitive-person"},
                    "clock": {"utcMs": int(time.time()) * 1000}, "access_token": "secret-value"}
        self.sample.write_bytes(canonical([self.row]))
        self.mapping = ["--event", "/detail/opCode", "--actor", "/principal/ref", "--time", "/clock/utcMs",
                        "--milliseconds"]
        self.prepare = ["adapter", "corp", "office", self.bundle, "--sample", self.sample]
        self.connect = ["connect", self.manifest]

    def call(self, *args, code=0):
        with redirect_stdout(io.StringIO()) as output:
            result = cli.main(["--home", str(self.root / "observer"), "onboard", *map(str, args)])
        for value in ("sensitive-task", "sensitive-person", "secret-value"):
            self.assertNotIn(value, output.getvalue())
        self.assertEqual(result, code, output.getvalue()[:300])
        return json.loads(output.getvalue())

    def test_installs_all_references_and_preserves_changes_in_the_application(self):
        for agent, folder in (("codex", ".agents"), ("agy", ".agents"), ("claude", ".claude")):
            command = ("skill", self.root, "--agent", agent)
            response = self.call(*command)
            path = self.root / folder / "skills" / skills.NAME
            self.assertEqual(path, self.root / response["location"])
            for file in skills.FILES:
                self.assertEqual((path/file).read_bytes(), (skills._source()/file).read_bytes())
            self.assertEqual(self.call(*command)["stage"], "unchanged")
        (path/"SKILL.md").write_text("local changes")
        self.assertEqual(self.call(*command, code=2)["stage"], "review_required")
        self.assertEqual((path/"SKILL.md").read_text(), "local changes")
        self.assertFalse((self.root/"observer").exists())

    def test_fields_and_replay_do_not_copy_samples_or_open_network(self):
        with patch("dynamic_immunity.onboarding.sources.request") as request:
            result = self.call("fields", "--sample", self.sample)
            self.assertEqual(result["types"], {"/detail/opCode": {"str": 1}, "/principal/ref": {"str": 1},
                                               "/clock/utcMs": {"int": 1}})
            audit = self.call(*self.prepare, *self.mapping, "--url", "https://example.org/events",
                              "--key-env", "DI_PRODUCT_AUDIT")
            self.assertEqual(list(self.bundle.iterdir()), [self.manifest])
            self.assertNotIn("sensitive", self.manifest.read_text())
            self.assertFalse(audit["active"] or audit["read_once"])
            self.assertEqual(self.call("adapter-test", self.manifest, self.sample)["adapter"], audit["adapter"])
            self.sample.write_bytes(canonical([dict(self.row, detail={"opCode": 17})]))
            self.call("adapter-test", self.manifest, self.sample, code=2)
            self.call(*self.prepare, *self.mapping, code=2)
            request.assert_not_called()
        self.assertFalse((self.root/"observer").exists())

    def test_file_adapter_counts_new_events_and_recovers_from_invalid_snapshot(self):
        result = self.call(*self.prepare, *self.mapping, "--file", "current.json")
        self.assertEqual(self.call(*self.connect, code=2)["stages"], {"source_error": 1})
        target = self.bundle / "current.json"
        target.write_bytes(canonical(self.row))
        first, = self.call(*self.connect)["systems"]
        self.assertEqual(first["adapter"], result["adapter"])
        self.assertEqual(first["activity"]["new_records"], 1)
        self.assertEqual(self.call(*self.connect)["systems"][0]["activity"]["new_records"], 0)
        target.write_bytes(canonical([self.row, {"clock": {"utcMs": 42}}]))
        self.assertEqual(self.call(*self.connect, code=2)["stages"], {"schema_drift": 1})
        target.write_bytes(canonical([self.row, dict(self.row, detail={"opCode": "updated"})]))
        latest = self.call(*self.connect)
        self.assertEqual(latest["systems"][0]["activity"]["new_records"], 1)
        self.assertEqual((latest["recent_gate_checks"], latest["systems"][0]["emitted"]), (0, 0))
        target.write_bytes(canonical(dict(self.row, clock={"utcMs": int(time.time()-900)*1000})))
        self.assertEqual(self.call(*self.connect, code=2)["stages"], {"stale": 1})

    def test_refuses_unsafe_fields_paths_clocks_and_credential_sources(self):
        for flags in (["--actor", "/access_token"], ["--event", "/principal/ref"], ["--time", "/clock/bad"],
                      ["--file", "../audit.json"], ["--file", "inventory.json"], ["--url", "http://example.org/events"],
                      ["--url", "https://example.org/logs?api_key=bad"], ["--url", "https://example.org/logs",
                       "--key-env", "OPENAI_API_KEY"], ["--key-env", "DI_PRODUCT_UNUSED"]):
            self.call(*self.prepare, *self.mapping, *flags, code=2)
        self.call(*self.prepare, *self.mapping[:-1], code=2)
        self.assertFalse(self.bundle.exists())
        bad = self.root / "bad.jsonl"
        bad.write_bytes(canonical(self.row)+b"\n"+canonical(self.row))
        self.call("fields", "--sample", bad, code=2)
        bad.write_bytes(canonical(self.row)+b"\ninvalid\n")
        self.call("fields", "--sample", bad, code=2)

    def test_read_only_api_receives_new_events_and_declines_schema_drift(self):
        token = secrets.token_urlsafe(36)
        calls, rows = [], [self.row]
        class Product(BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append((self.path, self.headers.get("Authorization") == "Bearer "+token))
                self.send_response(200 if all((self.path == "/history", calls[-1][1])) else 403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(canonical({"data": {"items": rows}}))

            def log_message(self, *_args):
                pass

        api = self.root / "contract.json"
        def contract(path, method):
            api.write_bytes(canonical({"openapi": "3.1.0", "servers": [{"url": "https://ignored.example.org"}],
                                       "paths": {path: {method: {"operationId": "listHistory"}}}}))
        with ThreadingHTTPServer(("127.0.0.1", 0), Product) as http, patch.dict(os.environ, {"DI_PRODUCT_TEST": token}):
            worker = threading.Thread(target=http.serve_forever, args=(.01,), daemon=True)
            worker.start()
            try:
                options = ["--url", f"http://127.0.0.1:{http.server_port}/history", "--key-env", "DI_PRODUCT_TEST",
                           "--envelope", "/data/items", "--openapi", api, "--operation", "listHistory"]
                for method, path in (("post", "/history"), ("get", "/other")):
                    contract(path, method)
                    self.call("fields", "--read", *options, code=2)
                self.assertEqual(calls, [])
                contract("/history", "get")
                self.sample.write_bytes(canonical({"data": {"items": rows}}))
                self.call(*self.prepare, *self.mapping, *options)
                self.assertEqual(calls, [])
                self.assertEqual(self.call("fields", "--read", *options)["records"], 1)
                self.assertEqual(self.call(*self.connect)["systems"][0]["records"], 1)
                rows.append(dict(self.row, detail={"opCode": "close"}))
                self.assertEqual(self.call(*self.connect)["systems"][0]["activity"]["new_records"], 1)
                rows.append({"unknown": 1})
                self.assertEqual(self.call(*self.connect, code=2)["stages"], {"schema_drift": 1})
                self.assertEqual(calls, [("/history", True)]*4)
                for path in self.root.rglob("*.json"):
                    self.assertNotIn(token, path.read_text(encoding="utf-8"))
            finally:
                http.shutdown()
                worker.join(timeout=3)

    def test_unfamiliar_product_can_progress_to_shadow_defense_with_reviewed_cases(self):
        start = int(time.time()) - 100
        training, live = (panel(tag, start=start) for tag in ("reviewed", "fresh"))
        for row in training+live:
            # The operator supplies the product's unique field names. Use the original labels only for review.
            event = row["event"]
            trace = event.pop("trace")[0]
            event["accounting"] = {"ref": trace["member"], "created": trace["at_ms"]}
        self.sample.write_bytes(canonical([r["event"] for r in training[:4]]))
        self.call(*self.prepare, "--file", "live.json", "--event", "/task/verb", "--actor", "/accounting/ref",
                  "--time", "/accounting/created", "--milliseconds")
        (self.bundle / "live.json").write_bytes(canonical([r["event"] for r in live]))
        first, = self.call(*self.connect)["systems"]
        self.assertNotIn("design", first)
        reviewed = self.root / "reviewed"
        reviewed.mkdir()
        (reviewed / "office.json").write_bytes(canonical(training))
        result = self.call(*self.connect, "--reviewed", reviewed)
        item, = result["systems"]
        self.assertEqual(item["design"]["mode"], "observe")
        self.assertEqual(item["shadow"]["decoded"], len(live))
        self.assertEqual(item["shadow"]["would_deny"], sum(row["label"] == "incident" for row in live))
        self.assertEqual(result["recent_gate_checks"], 0)
        self.assertEqual(item["emitted"], 0)
