"""Release independently verified backup files to a fresh quarantine directory after two approvals."""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import sqlite3
import stat
import subprocess

from ..onboarding import backup_store, backups, discovery, sources
from . import release
from .model import HEX, canonical, digest, exact, name, parse, require, secret, subject

TARGET = "backup.restore"
PURPOSE = "restic-quarantine-v1"
APPROVAL = re.compile(r"apr_[0-9a-f]{10}")
FAILURES = discovery.UNSAFE + (subprocess.SubprocessError, RecursionError)
PENDING = ("pending", "awaiting_signature")


def _claims(review):
    plan = review["plan"]
    return {"actor": plan["actor"], "session": "", "asset": digest([PURPOSE, review])}


def sign(config, review, expected, key, now):
    """Offline. The independent signer only needs the pinned public trust, site name and reviewed statement."""
    exact(review, {"id", "decision", "plan"})
    plan = review["plan"]
    exact(plan, {"purpose", "tenant", "node", "target", "job", "actor", "asset", "snapshot", "snapshot_at",
                 "profile", "files", "issued", "expires", "nonce"})
    require(digest(review) == expected and APPROVAL.fullmatch(review["id"]) and HEX.fullmatch(review["decision"]))
    require(plan["purpose"] == PURPOSE and plan["tenant"] == config["tenant"] and plan["node"] == name(config["node"])
            and plan["node"] != config["canary"] and plan["target"] == TARGET and TARGET in config["targets"])
    for k in ("actor", "snapshot", "profile", "nonce"):
        require(HEX.fullmatch(plan[k]))
    name(plan["asset"])
    name(plan["job"])
    require(isinstance(plan["files"], dict) and 1 <= len(plan["files"]) <= 8)
    for label, file in plan["files"].items():
        name(label)
        exact(file, {"size", "sha256"})
        require(HEX.fullmatch(file["sha256"]) and type(file["size"]) is int and 0 <= file["size"] <= backup_store.MAX_FILE)
    require(all(type(plan[k]) is int for k in ("issued", "expires", "snapshot_at")) and
            0 < plan["snapshot_at"] <= plan["issued"] + 5 and plan["issued"] <= now < plan["expires"]
            and plan["expires"] - plan["issued"] <= 1800)
    body = {"context": digest([TARGET, _claims(review)]), "node": plan["node"], "tenant": plan["tenant"],
            "issued": int(now), "expires": min(plan["expires"], int(now) + 120), "nonce": secrets.token_hex(32)}
    signature = release.sign("recovery", body, key)
    release.verify("recovery", body, signature, config)
    return {"body": body, "signature": signature}


def _private(root, entry):
    require(os.name == "posix" and re.fullmatch("[a-z][a-z0-9_-]{0,62}", entry),
            "use a private POSIX subdirectory")
    directory = sources.local(root, entry, directory=True)
    info = directory.stat()
    require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0, "use an owner-only directory")
    return directory, (info.st_dev, info.st_ino)


def _open(directory):
    path, pin = directory
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    info = os.fstat(fd)
    if (info.st_dev, info.st_ino) != pin or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        os.close(fd)
        raise ValueError("private directory changed")
    return fd


def _ticket(directory, identifier):
    parent = _open(directory)
    try:
        try:
            fd = os.open(identifier + ".json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            return parse(stream.read(8193), 8192)
    finally:
        os.close(parent)


def _write(directory, identifier, data, files):
    """All bytes have already been checked. No archive paths or snapshot metadata reach the filesystem."""
    parent = _open(directory)
    try:
        os.mkdir(identifier, mode=0o700, dir_fd=parent)
        dest = os.open(identifier, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            for label, content in data.items():
                flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                with os.fdopen(os.open(name(label), flags, 0o600, dir_fd=dest), "w+b") as file:
                    file.write(content)
                    file.flush()
                    os.fsync(file.fileno())
                    file.seek(0)
                    actual = hashlib.sha256()
                    for chunk in iter(lambda: file.read(65536), b""):
                        actual.update(chunk)
                    require(actual.hexdigest() == files[label]["sha256"])
            os.fsync(dest)
        finally:
            os.close(dest)
        os.fsync(parent)
    finally:
        os.close(parent)


class Worker:
    def __init__(self, site, outbox, root, pinned):
        self.site, self.store, self.cfg, self.clock = site, site.store, site.cfg, site.clock
        self.outbox, self.root, self.pinned = outbox, root, pinned
        require(TARGET in self.cfg["targets"] and self.cfg["node"] != self.cfg["canary"])
        spec = self.cfg["restore"]
        exact(spec, {"inventory", "directory", "exchange", "jobs"})
        self.destination = _private(root, spec["directory"])
        self.exchange = _private(root, spec["exchange"])
        require(self.destination[1] != self.exchange[1] and isinstance(spec["jobs"], dict)
                and 1 <= len(spec["jobs"]) <= 64)
        self.store._run("""CREATE TABLE IF NOT EXISTS backup_releases(
            id TEXT PRIMARY KEY, plan BLOB NOT NULL, state TEXT NOT NULL, changed INTEGER, receipt TEXT)""")

    def _profile(self, job):
        require(self.pinned(), "restart with the current site settings")
        spec = self.cfg["restore"]
        grant = spec["jobs"][name(job)]
        exact(grant, {"catalog", "asset", "files", "max_age"})
        backups.check_files(grant["files"], grant["max_age"])
        folder, settings = sources.inventory(sources.local(self.root, spec["inventory"]), self.cfg["tenant"])
        matches = [g for g in settings["catalogs"] if g["id"] == grant["catalog"]]
        require(len(matches) == 1)
        catalog = matches[0]
        backups.profile(catalog)
        require(name(grant["asset"]).startswith(catalog["id"] + "."))
        if "origin" not in catalog["source"]:
            repo = sources.local(folder, catalog["source"]["repository"], directory=True).resolve()
            for path, _ in (self.destination, self.exchange):
                require(not path.is_relative_to(repo) and not repo.is_relative_to(path))
        pin = digest([self.cfg, catalog, str(folder), self.destination[1], self.exchange[1],
                      os.environ.get("DI_RESTIC_SHA256")])
        return grant, catalog, folder, pin

    def _points(self, grant, catalog, repo):
        now = int(self.clock())
        asset = grant["asset"]
        history = {asset: []}
        backups.latest(repo, self.cfg["tenant"], catalog, now, history=history)
        return sorted([s for s in history[asset] if now - s["time"] < grant["max_age"]],
                      key=lambda s: s["order"], reverse=True)

    def points(self, job):
        grant, catalog, folder, _ = self._profile(job)
        with backup_store.Repository(folder, catalog["source"]) as repo:
            points = self._points(grant, catalog, repo)
        return {"asset": grant["asset"], "count": len(points),
                "points": [{"snapshot": p["snapshot"], "time": p["time"]} for p in points[:100]]}

    def request(self, job, identity, snapshot=None):
        exact(identity, {"actor"})
        actor = subject(secret(self.cfg["identity_env"]), self.cfg["tenant"], "actor", identity["actor"])
        require(actor)
        grant, catalog, folder, pin = self._profile(job)
        with backup_store.Repository(folder, catalog["source"]) as repo:
            points = self._points(grant, catalog, repo)
        point = next((s for s in points if snapshot is None or s["snapshot"] == snapshot), None)
        require(point is not None and self._profile(job)[3] == pin, "no eligible snapshot or grant changed")
        now = int(self.clock())
        plan = {"purpose": PURPOSE, "tenant": self.cfg["tenant"], "node": self.cfg["node"], "target": TARGET,
                "job": job, "asset": grant["asset"], "profile": pin, "actor": actor, "snapshot": point["snapshot"],
                "snapshot_at": point["time"], "issued": now, "expires": min(now + 1800, point["time"] + grant["max_age"]),
                "nonce": secrets.token_hex(32), "files": {k: {"size": v["size"], "sha256": v["sha256"]}
                                                         for k, v in grant["files"].items()}}
        require(plan["expires"] > now)
        with self.store.atomic():
            active = self.store._all("SELECT id FROM backup_releases WHERE state IN ('pending','awaiting_signature')")
            require(len(active) < 64, "too many pending recovery requests")
            identifier = self.outbox.request_approval(
                "control", "Quarantine restore requested",
                f"Review job {job}, asset {plan['asset']}, snapshot time {plan['snapshot_at']}. "
                f"{len(plan['files'])} files. Plan {digest(plan)}. A separate recovery signature is required.",
                {"action": "restore-plan", "binding": digest(plan)}, timeout_seconds=plan["expires"] - now)
            self.store._run("INSERT INTO backup_releases VALUES (?,?,'pending',?,NULL)",
                            (identifier, canonical(plan), now))
            self.site._record(0, "restore-request", digest(plan))
        return {"id": identifier, "plan_digest": digest(plan), "expires": plan["expires"]}

    def _approval(self, identifier):
        require(APPROVAL.fullmatch(identifier))
        rows = self.store._all("SELECT * FROM backup_releases WHERE id=?", (identifier,))
        require(rows and rows[0]["state"] in PENDING)
        plan = parse(rows[0]["plan"])
        approval = self.outbox.get(identifier)
        require(approval and self.outbox.verify(approval) and approval["kind"] == "control"
                and approval["payload"] == {"action": "restore-plan", "binding": digest(plan)})
        return plan, approval

    def review(self, identifier):
        plan, approval = self._approval(identifier)
        require(plan["issued"] <= self.clock() < plan["expires"] and self._profile(plan["job"])[3] == plan["profile"])
        result = {"id": identifier, "plan": plan}
        if approval["status"] == "approved":
            result["decision"] = digest([approval[k] for k in ("id", "payload_sha256", "by", "via", "resolved_at")])
        return {"statement": result, "digest": digest(result), "status": approval["status"]}

    def _transition(self, identifier, state, before, receipt=None):
        sql = "UPDATE backup_releases SET state=?, changed=?, receipt=? WHERE id=? AND state IN (?,?)"
        with self.store.atomic():
            require(self.store._run(sql, (state, int(self.clock()), receipt, identifier, before[0], before[-1])).rowcount)
            if state not in PENDING:
                self.site._record(0, "restore-" + state, receipt or digest(identifier))
                if state != "claimed":
                    self.outbox.withdraw(identifier)
                    self.outbox.notify("control", "Backup recovery result", f"Request {identifier} is {state}.",
                                       severity="info" if state == "verified" else "warning",
                                       dedupe="restore-" + identifier)
        return state

    def _process(self, identifier):
        try:
            plan, approval = self._approval(identifier)
            if self.clock() >= plan["expires"]:
                return self._transition(identifier, "expired", PENDING)
            if approval["status"] == "pending":
                return "pending"
            if approval["status"] != "approved":
                return self._transition(identifier, "declined", PENDING)
            review = self.review(identifier)["statement"]
            proof = _ticket(self.exchange, identifier)
            if proof is None:
                return self._transition(identifier, "awaiting_signature", PENDING)
            with self.store.atomic():
                # Serialize separate worker processes before reading the decision in this transaction.
                updated = self.store._run("UPDATE backup_releases SET state=state WHERE id=? "
                                          "AND state IN ('pending','awaiting_signature')", (identifier,))
                require(updated.rowcount)
                require(self.review(identifier)["statement"] == review)
                self.site.sync()
                require(self.site._decide(TARGET, _claims(review), proof)["decision"] == "pass")
                self._transition(identifier, "claimed", PENDING)
        except FAILURES:
            return self._transition(identifier, "refused", PENDING)
        # Durable claim precedes any plaintext retrieval. A crash remains visible and is never retried.
        try:
            grant, catalog, folder, pin = self._profile(plan["job"])
            require(pin == plan["profile"])
            sid = plan["snapshot"]
            with backup_store.Repository(folder, catalog["source"]) as repo:
                require(any(p["snapshot"] == sid and p["time"] == plan["snapshot_at"]
                            for p in self._points(grant, catalog, repo)))
                data = {k: backups.read(repo, sid, spec) for k, spec in grant["files"].items()}
            require(self._profile(plan["job"])[3] == pin and proof["body"]["issued"] <= self.clock() <
                    min(plan["expires"], proof["body"]["expires"]))
            _write(self.destination, identifier, data, plan["files"])
        except FAILURES:
            return self._transition(identifier, "failed", ("claimed",))
        return self._transition(identifier, "verified", ("claimed",), digest([review, proof]))

    def tick(self):
        require(self.pinned())
        rows = self.store._all("SELECT id FROM backup_releases WHERE state IN ('pending','awaiting_signature') "
                               "ORDER BY rowid LIMIT 64")
        result, errors = [], 0
        for row in rows:
            try:
                status = self._process(row["id"])
            except FAILURES + (sqlite3.Error,):
                status = "check_status"
            errors += status in ("failed", "refused", "check_status")
            result.append({"id": row["id"], "state": status})
        return {"requests": result, "errors": errors}

    def status(self):
        rows = self.store._all("SELECT id, state, changed, receipt FROM backup_releases ORDER BY rowid DESC LIMIT 100")
        totals = self.store._all("SELECT state, count(*) AS n FROM backup_releases GROUP BY state")
        return {"requests": [dict(row) for row in rows], "totals": {r["state"]: r["n"] for r in totals}}
