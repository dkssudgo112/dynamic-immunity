"""Encrypted local and authenticated HTTPS backup recovery with isolated artifacts and test data."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from extension_lab import keys
from infrastructure_lab import environment
from kubernetes_lab import certificates
from vendor_lab import available_port, fetch, running, wait_for

import dynamic_immunity
from dynamic_immunity.control.model import canonical, require


@contextmanager
def endpoint(root, server):
    certificates(root)
    access = secrets.token_hex(32)
    subprocess.run(["htpasswd", "-ciB", "htpasswd", "fixture"], input=(access + "\n").encode(), cwd=root,
                   capture_output=True, check=True, timeout=10)
    port = available_port()
    cmd = [str(server), "--tls", "--tls-cert", "server.pem", "--tls-key", "server.key", "--htpasswd-file",
           str(root / "htpasswd"), "--append-only", "--path", str(root / "archives"), "--log", "access.log",
           "--listen", f"127.0.0.1:{port}"]
    def ready():
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    with running(root, cmd, environment(root)) as proc:
        wait_for(proc, ready)
        yield {"origin": f"https://127.0.0.1:{port}", "repository": "vault", "ca": "ca.pem",
               "key_env": "DI_PRODUCT_REST"}, "fixture:" + access
    log = (root / "access.log").read_text()
    require(log and all('"GET /vault/' in line or '"HEAD /vault/' in line for line in log.splitlines()))


class Lab:
    def __init__(self, root, restic):
        self.root = root
        self.restic = restic
        self.data = root / "live"
        self.data.mkdir()
        self.repo = root / "archives" / "vault"
        self.repo.parent.mkdir()
        self.env = dict(environment(root), DI_RESTIC_BIN=str(restic),
                        DI_RESTIC_SHA256=hashlib.sha256(restic.read_bytes()).hexdigest(),
                        DI_PRODUCT_BACKUP=secrets.token_hex(32), DI_LAB_IDENTITY=secrets.token_hex(32),
                        PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(Path(dynamic_immunity.__file__).resolve().parents[1]))
        self.run("init")
        self.original = self.data / "ledger.sqlite"
        with closing(sqlite3.connect(self.original)) as db:
            db.execute("CREATE TABLE orders(number INTEGER PRIMARY KEY, amount INTEGER)")
            db.executemany("INSERT INTO orders VALUES (?, ?)", [(n, n + 1) for n in range(100)])
            db.commit()
        self.sample = {"path": "/ledger.sqlite", "size": self.original.stat().st_size,
                       "sha256": hashlib.sha256(self.original.read_bytes()).hexdigest()}

    def run(self, *args):
        env = dict(environment(self.root), RESTIC_PASSWORD=self.env["DI_PRODUCT_BACKUP"],
                   RESTIC_REPOSITORY=str(self.repo))
        proc = subprocess.run([str(self.restic), "--no-cache", "--json", *args], env=env, cwd=self.data,
                              capture_output=True, check=True, timeout=45)
        return json.loads(proc.stdout.splitlines()[-1])

    def backup(self, host, tag="managed"):
        return self.run("backup", "--host", host, "--tag", tag, self.original.name)["snapshot_id"]

    def cli(self, *args, data=None, code=0, home="collector"):
        proc = subprocess.run([sys.executable, "-m", "dynamic_immunity", "--home", home, *args],
                              env=self.env, cwd=self.root, input=canonical(data) if data else b"",
                              timeout=120, capture_output=True, check=False)
        if proc.returncode != code:
            raise RuntimeError(f"lab step {args[0:1]} returned {proc.returncode}, expected {code}")
        require(not any(v.encode() in proc.stdout + proc.stderr for k, v in self.env.items()
                        if k.startswith(("DI_PRODUCT_", "DI_LAB_"))))
        return json.loads(proc.stdout) if proc.stdout and args[0] != "approvals" else {}

    def inventory(self, prefix, source):
        path = self.root / (prefix + ".json")
        source["password_env"] = "DI_PRODUCT_BACKUP"
        (self.root / "source.json").write_bytes(canonical(source))
        result = self.cli("onboard", "restic-draft", "lab", "vault", "source.json", path.name, "--tag", "managed")
        require(result["stage"] == "draft" and path.stat().st_mode & 0o077 == 0)
        return path

    def check(self, path, code=0):
        return self.cli("onboard", "connect", path.name, code=code, home=path.stem + "-observer")

    def verify(self, path, asset, *, restore=False):
        spec = {"catalog": "vault", "hostname": "ledger", "paths": [str(self.original)], "max_age": 3600,
                "sample": "ledger.sqlite", "interval": 3600, "files": {"ledger.sqlite": self.sample}}
        (self.root / "grants.json").write_bytes(canonical({"orders": spec}))
        options = []
        if restore:
            trust = dict(keys(self.root), node="dr", targets=["backup.restore"])
            template = dict(trust, identity_env="DI_LAB_IDENTITY", audience="dr")
            (self.root / "template.json").write_bytes(canonical(template))
            (self.root / "trust.json").write_bytes(canonical(trust))
            options = ["--restore-site", "template.json", "site.json"]
        output = path.with_name(path.stem + "-checked.json")
        response = self.cli("onboard", "restic-config", path.name, "grants.json", output.name, *options)
        require(response["assets"] == {"orders": asset} and response["recovery_jobs"] == int(restore))
        path = output
        result = self.check(path)
        require(result["backup_attempts"] == result["backup_verified"] == 1)
        again = self.check(path)
        require(again["backup_attempts"] == 0 and again["backup_verified"] == 1)
        return again["catalogs"][0]["backup"]["listed"]

    def control(self, *args, **options):
        return self.cli("control", "--config", "site.json", *args, home="recovery", **options)

    def recover(self):
        release = self.root / "quarantine"
        exchange = self.root / "exchange"
        release.mkdir(0o700)
        exchange.mkdir(0o700)
        points = self.control("restore-points", "orders")
        require(points["count"] == 2)

        def request(decision):
            response = self.control("restore-request", "orders", data={"actor": "operator"})
            identifier = response["id"]
            self.cli("approvals", decision, identifier, "--by", "reviewer", home="recovery")
            return identifier

        def sign(identifier, corrupt=False):
            review = self.control("restore-review", identifier)
            require(review["statement"]["plan"]["snapshot"] == points["points"][0]["snapshot"])
            (self.root / "review.json").write_bytes(canonical(review))
            proof = self.cli("control", "--config", "trust.json", "restore-sign", "review.json", "recovery.key",
                             "--digest", review["digest"], home="offline")
            if corrupt:
                proof["body"]["nonce"] = secrets.token_hex(32)
            (exchange / (identifier + ".json")).write_bytes(canonical(proof))

        request("deny")
        require(self.control("restore-worker")["requests"][0]["state"] == "declined")
        sign(request("approve"), corrupt=True)
        require(self.control("restore-worker", code=1)["requests"][0]["state"] == "refused")
        identifier = request("approve")
        require(self.control("restore-worker")["requests"][0]["state"] == "awaiting_signature")
        require(not list(release.iterdir()))
        # A different newest snapshot must not change the approved point in time.
        with closing(sqlite3.connect(self.original)) as db:
            db.execute("DELETE FROM orders")
            db.commit()
        self.backup("ledger")
        self.original.unlink()
        sign(identifier)
        require(self.control("restore-worker")["requests"] == [{"id": identifier, "state": "verified"}])
        require(not self.control("restore-worker")["requests"] and len(list(release.iterdir())) == 1)
        totals = self.control("restore-status")["totals"]
        require(totals == {"verified": 1, "declined": 1, "refused": 1})
        output = release / identifier / "ledger.sqlite"
        require(output.stat().st_mode & 0o777 == 0o600)
        require(hashlib.sha256(output.read_bytes()).hexdigest() == self.sample["sha256"])
        return {"outcomes": totals, "pinned_snapshot": True, "duplicate_writes": 0, "readback": readback(output)}


def readback(output):
    """Only this isolated fixture opens the restored database. The worker never interprets content."""
    class Orders(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            with closing(sqlite3.connect(output.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
                require(db.execute("PRAGMA integrity_check").fetchone() == ("ok",))
                count, total = db.execute("SELECT count(*), sum(amount) FROM orders").fetchone()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(canonical({"rows": count, "sum": total}))

    with HTTPServer(("127.0.0.1", 0), Orders) as app:
        thread = threading.Thread(target=app.serve_forever, args=(.05,), daemon=True)
        thread.start()
        try:
            data = json.loads(fetch(app.server_port, "/orders"))
            require(data == {"rows": 100, "sum": 5050})
            return data
        finally:
            app.shutdown()
            thread.join(timeout=3)


def exercise(root, restic, server):
    lab = Lab(root, restic)
    lab.backup("ledger")
    local = lab.inventory("local", {"repository": "archives/vault"})
    first = lab.check(local)
    require(first["observing"] == 1 and first["catalog_metrics"] == 1)
    asset = first["systems"][0]["id"]
    lab.backup("standby")
    lab.backup("excluded", "different")
    lab.backup("ledger")
    require(lab.check(local)["observing"] == 2)
    require(lab.verify(local, asset) == 3)
    with endpoint(root, server) as (source, access):
        lab.env["DI_PRODUCT_REST"] = access
        remote = lab.inventory("remote", source)
        require(lab.verify(remote, asset, restore=True) == 3)
        recovery = lab.recover()
    return {"observed_workloads": 2, "tagged_snapshots": 3, "excluded_by_tag": 1,
            "verified_sample": ["local", "authenticated-https"], "remote_requests": "GET/HEAD",
            "recovery": recovery}


def main():
    parser = argparse.ArgumentParser()
    for tool in ("restic", "rest-server"):
        parser.add_argument("--" + tool, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as path:
        result = exercise(Path(path).resolve(), args.restic.resolve(strict=True), args.rest_server.resolve(strict=True))
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
