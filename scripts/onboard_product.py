"""Disposable product API for the registration lab. Binds only to IPv4 loopback."""
from __future__ import annotations

import importlib.util
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from dynamic_immunity.control.model import canonical, parse, require
from dynamic_immunity.onboarding import kit


def exercise(root, spec, port, gate_key, generation):
    reader, service = secrets.token_hex(32), secrets.token_hex(32)
    operations = []
    sample = {"auditId": 71, "status": "recorded"}

    class API(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, obj):
            blob = canonical(obj)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)

        def do_GET(self):
            if self.path == "/api/changes" and self.headers.get("X-API-Key") == reader:
                self.reply({"entries": [sample]})
            elif self.path == "/api/readLedger" and self.headers.get("Authorization") == "Bearer " + service:
                self.reply({"ok": True})
            else:
                self.send_error(403)

        def do_POST(self):
            if self.path != "/api/exportReport" or self.headers.get("Authorization") != "Bearer " + service:
                self.send_error(403)
                return
            operations.append(parse(self.rfile.read(int(self.headers["Content-Length"]))))
            self.reply({"ok": True})

    module = importlib.util.spec_from_file_location("lab_product", root / "sdk" / "product.py")
    package = importlib.util.module_from_spec(module)
    module.loader.exec_module(package)
    with ThreadingHTTPServer(("127.0.0.1", 0), API) as server, patch.dict(
            os.environ, LAB_READ=reader, LAB_SERVICE=service, LAB_GATE=gate_key):
        thread = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        try:
            origin = "http://127.0.0.1:" + str(server.server_port)
            product = package.Product(origin, read_env="LAB_READ", service_env="LAB_SERVICE",
                                      authorize=lambda actor, op, body: actor == "member",
                                      port=port, gate_env="LAB_GATE")
            require(product.collect_auditEvents() == [sample])
            captured = kit.snapshot(spec, origin, "LAB_READ", root / "audit")
            require(captured["records"] == 1)
            require(product.call_readLedger("member", {})["ok"])
            standard = {"report": {"range": "own", "approval": "approved"}, "size": "one", "window": "open"}
            forbidden = {**standard, "report": {"range": "wide", "approval": "manual"}}
            new = {**standard, "size": "many", "window": "closed"}
            require(product.call_exportReport("member", standard)["ok"])
            require(product.before_exportReport("member", new) == (generation == 1))
            for who, body in [("other", standard), ("member", forbidden), ("member", {})]:
                try:
                    product.call_exportReport(who, body)
                except PermissionError:
                    continue
                raise AssertionError("unapproved operation reached product")
            require(operations == [standard], "a denied request reached the product")
            return {"collected": 1, "delivered": len(operations), "denied_before_dispatch": 3,
                    "new_pattern_allowed": generation == 1}
        finally:
            server.shutdown()
            thread.join(timeout=3)
