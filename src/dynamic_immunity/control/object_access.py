"""Object and credential checks at an authenticated, pre-operation boundary.

The caller supplies stable, non-secret identifiers. Only the authority supplies
ownership, delegation, credential status and validity. A pass is never a grant.
"""
from __future__ import annotations

import hashlib
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Callable

from .model import HEX, IMMUTABLE, RECOVERY, digest, exact, mac, name, parse, require, secret

CREDENTIAL = ("tenant", "system", "issuer", "ref", "actor", "issued", "expires", "state")
OBJECT = ("tenant", "system", "target", "resource", "action")
FIELDS = ("tenant", "system", "resource", "action", "credential")
SLOT = "control_object_release"


@dataclass(frozen=True)
class Source:
    """Trusted application callbacks. Read in the operation's transaction; use a fresh read after writes."""
    module: Path
    credential: Callable
    grant: Callable
    revoke_if_current: Callable | None = None


class Directory:
    """An existing issuer's live SQLite tables or views. Never use a periodically copied export."""

    def __init__(self, path):
        self.path = Path(path)
        require(self.path.is_absolute(), "an absolute authority path is required")

    def _open(self, mode):
        require(not self.path.is_symlink() and self.path.is_file(), "authority unavailable")
        db = sqlite3.connect(self.path.as_uri() + "?mode=" + mode, uri=True, timeout=.15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        return closing(db)

    @staticmethod
    def _one(db, table, fields, where):
        # Both column lists are fixed locally. A view may contain ambiguous rows.
        sql = "SELECT " + ",".join(fields) + " FROM " + table + " WHERE " + " AND ".join(
            k + " COLLATE BINARY=?" for k in where)
        rows = db.execute(sql + " LIMIT 2", tuple(where.values())).fetchall()
        require(len(rows) == 1, "missing or ambiguous authority record")
        return dict(rows[0])

    def credential(self, tenant, system, issuer, ref):
        with self._open("ro") as db:
            return self._one(db, "di_credentials", CREDENTIAL,
                             dict(tenant=tenant, system=system, issuer=issuer, ref=ref))

    def lookup(self, credential, scope):
        # Read both records from a single authoritative snapshot.
        with self._open("ro") as db:
            db.execute("BEGIN")
            item = self._one(db, "di_credentials", CREDENTIAL, dict(zip(CREDENTIAL, credential)))
            result = self._one(db, "di_object_grants", (*OBJECT, "owner", "delegates", "expires"),
                               dict(zip(OBJECT, scope)))
            result["delegates"] = parse(result["delegates"].encode())
            return item, result

    def revoke_if_current(self, record, deadline, clock):
        with self._open("rw") as db, db:
            db.execute("BEGIN IMMEDIATE")
            require(clock() < deadline, "expired credential action")
            current = self._one(db, "di_credentials", CREDENTIAL, {k: record[k] for k in CREDENTIAL[:4]})
            require(current == record, "ambiguous or changed issuance")
            where = " AND ".join(k + " COLLATE BINARY=?" for k in CREDENTIAL)
            count = db.execute("UPDATE di_credentials SET state='revoked' WHERE " + where,
                               tuple(record[f] for f in CREDENTIAL)).rowcount
            require(count == 1 and clock() < deadline, "issuance changed")
        return True


def identifier(value):
    require(type(value) is str and 0 < len(value) <= 256 and value.isprintable()
            and value == value.strip(), "invalid object context")
    return value


def _time(value):
    return type(value) is int and 0 < value < 2**53


class Access:
    def __init__(self, site, source):
        self.site = site
        config = site.cfg
        spec = config["object_access"]
        self.mode = spec["mode"]
        require(self.mode in ("source", "gateway"))
        exact(spec, ("mode", "system", "issuer", "actions", "revision",
                     "directory" if self.mode == "gateway" else "source_sha256"))
        self.tenant = config["tenant"]
        self.system, self.issuer = name(spec["system"]), name(spec["issuer"])
        require(_time(spec["revision"]))
        targets = spec["actions"]
        require(isinstance(targets, dict) and 1 <= len(targets) <= 32)
        for target, actions in targets.items():
            require(target in config["targets"] and target not in IMMUTABLE + RECOVERY
                    and type(actions) is list and 1 <= len(actions) <= 16
                    and actions == sorted(set(name(a) for a in actions)), "invalid object scope")
        self.actions = MappingProxyType({t: tuple(actions) for t, actions in targets.items()})
        if self.mode == "source":
            require(isinstance(source, Source) and HEX.fullmatch(spec["source_sha256"]),
                    "supply trusted source callbacks")
            require(hashlib.sha256(source.module.read_bytes()).hexdigest() == spec["source_sha256"],
                    "source integration changed")
            self.directory = source
        else:
            require(source is None, "a gateway cannot take application callbacks")
            self.directory = Directory(spec["directory"])
        self.key = secret(config["identity_env"])
        self.binding = self._binding()
        self._verified = None
        site.store._run("""CREATE TABLE IF NOT EXISTS control_credential_actions(
            issuance TEXT PRIMARY KEY, ticket TEXT NOT NULL UNIQUE, binding TEXT NOT NULL,
            state TEXT NOT NULL, updated INTEGER NOT NULL, expires INTEGER NOT NULL)""")
        site.store._run("""CREATE TABLE IF NOT EXISTS control_object_incidents(
            issuance TEXT PRIMARY KEY, actor TEXT NOT NULL, resource TEXT NOT NULL, target TEXT NOT NULL,
            action TEXT NOT NULL, ts INTEGER NOT NULL, attempts INTEGER NOT NULL)""")

    def _binding(self):
        cfg = self.site.cfg
        return mac(secret(cfg["identity_env"]), ["di.objects.v1", cfg["tenant"], cfg["node"],
                                                 cfg["object_access"], cfg["keys"], cfg.get("clients", {})])

    def pinned(self):
        require(self.binding == self._binding(), "object configuration changed")

    def active(self):
        self.pinned()
        installed = self.site.store.get(SLOT)
        if not installed:
            return False
        fingerprint = digest(installed)
        if fingerprint != self._verified:
            from .credential_response import verify_signed
            body = verify_signed(self, installed, installed=True)
            require(body["operation"] == "enable", "wrong object approval")
            self._verified = fingerprint
        return True

    def credential(self, ref):
        args = self.tenant, self.system, self.issuer, identifier(ref)
        return self._credential(args, self.directory.credential(*args))

    def _credential(self, args, item):
        exact(item, CREDENTIAL)
        require(tuple(item[k] for k in CREDENTIAL[:4]) == args and identifier(item["actor"])
                and _time(item["issued"]) and _time(item["expires"]) and item["issued"] < item["expires"]
                and item["state"] in ("active", "revoked", "suspended", "expired"), "invalid issuer reply")
        return dict(item)

    def issuance(self, item):
        return mac(self.key, ["issuance-v1", *[item[k] for k in CREDENTIAL[:6]]])

    def current(self, ref):
        item = self.credential(ref)
        require(item["state"] == "active" and item["issued"] <= self.site.clock() < item["expires"],
                "credential not active")
        return item

    def inspect(self, context):
        """Return a verdict only after verifying the actor, issuance and a real object in the same scope."""
        require(set(FIELDS) | {"target", "actor"} <= set(context)
                and set(context) <= set(FIELDS) | {"actor", "session", "asset", "target"})
        require(context["tenant"] == self.tenant and context["system"] == self.system)
        target, action = context["target"], context["action"]
        require(target in self.actions and action in self.actions[target], "unknown object operation")
        actor = identifier(context["actor"])
        identifier(context["resource"])
        scope = tuple(context[k] for k in OBJECT)
        if self.mode == "gateway":
            args = self.tenant, self.system, self.issuer, identifier(context["credential"])
            credential, row = self.directory.lookup(args, scope)
            self._credential(args, credential)
            require(credential["state"] == "active" and credential["issued"] <= self.site.clock())
        else:
            credential = self.current(context["credential"])
            row = self.directory.grant(*scope)
        require(actor == credential["actor"], "credential actor mismatch")
        ref = self.issuance(credential)
        require(not self.site.store._all("SELECT 1 FROM control_credential_actions WHERE issuance=?", (ref,)),
                "credential isolated")
        exact(row, (*OBJECT, "owner", "delegates", "expires"))
        delegates = row["delegates"]
        require(tuple(row[k] for k in OBJECT) == scope and identifier(row["owner"])
                and type(delegates) is list and len(delegates) <= 256 and all(identifier(x) for x in delegates)
                and _time(row["expires"]) and self.site.clock() < min(row["expires"], credential["expires"]),
                "invalid or stale object grant")
        return actor == row["owner"] or actor in delegates, ref

    def decide(self, context):
        try:
            require(context and self.active(), "object guard unavailable")
            allowed, ref = self.inspect(context)
            if allowed:
                return {"decision": "pass", "reason": "continue native authorization"}
            # Only a valid issuance against a real object can open a case. A case cannot revoke anything.
            now = int(self.site.clock())
            actor = mac(self.key, ["actor-v1", self.tenant, context["actor"]])
            resource = mac(self.key, ["resource-v1", *[context[k] for k in OBJECT]])
            self.site.store._run("""INSERT INTO control_object_incidents VALUES(?,?,?,?,?,?,1)
                ON CONFLICT(issuance) DO UPDATE SET resource=excluded.resource, target=excluded.target,
                action=excluded.action, ts=excluded.ts, attempts=attempts+1""",
                (ref, actor, resource, context["target"], context["action"], now))
            return {"decision": "deny", "reason": "object access denied"}
        except Exception:
            # A producer error must neither leak object existence nor grant the operation.
            return {"decision": "deny", "reason": "object authorization unavailable"}
