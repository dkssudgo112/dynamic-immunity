"""Fail-closed HTTPS client for a product's trusted pre-operation hook."""
from __future__ import annotations

import os
import secrets
import ssl
from contextlib import closing
from http.client import HTTPException, HTTPSConnection

from ..onboarding import oauth, sources
from .model import TARGETS, canonical, digest, exact, name, parse, require


class Client:
    def __init__(self, root, config):
        exact(config, ("tenant", "node", "channel", "origin", "cert", "key", "ca"))
        self.base = {k: name(config[k]) for k in ("tenant", "node", "channel")}
        self.origin = oauth.origin(config["origin"])
        require(self.origin.scheme == "https")
        cert, key, ca = (sources.local(root, config[k]) for k in ("cert", "key", "ca"))
        require(os.name == "nt" or not key.stat().st_mode & 0o077, "use an owner-only client key")
        self.tls = ssl.create_default_context(cafile=str(ca))
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(cert, key, password=lambda: b"")

    def _post(self, endpoint, data):
        payload = {**self.base, **data, "nonce": secrets.token_hex(32)}
        body = canonical(payload)
        require(len(body) <= 8192)
        with closing(HTTPSConnection(self.origin.hostname, self.origin.port, context=self.tls, timeout=2)) as conn:
            conn.request("POST", endpoint, body, {"Content-Type": "application/json"})
            with conn.getresponse() as response:
                require(response.status in (200, 403) and response.headers.get_content_type() == "application/json")
                result = parse(response.read(2049), 2048)
                require(result["request"] == digest(payload) and
                        (response.status == 200) == (result["decision"] != "deny"))
                return result

    def check(self, target, *, actor=None, session=None, expected_member=None):
        require(target in TARGETS)
        request = {"target": target, "actor": actor, "session": session}
        if expected_member is not None:
            request["expected_member"] = expected_member
        result = self._post("/v1/check", request)
        exact(result, ("decision", "revision", "request"))
        require(result["decision"] in ("pass", "deny") and type(result["revision"]) is int and result["revision"] > 0)
        return result

    def permits(self, target, *, actor=None, session=None, expected_member=None):
        try:
            return self.check(target, actor=actor, session=session, expected_member=expected_member)["decision"] == "pass"
        except (ValueError, OSError, TypeError, KeyError, AttributeError, HTTPException):
            return False

    def signal(self, member, record):
        result = self._post("/v1/evidence", {"member": member, "record": record})
        exact(result, ("decision", "accepted", "request"))
        require(result["decision"] == "recorded" and result["accepted"] in (0, 1))
        return result

    def hypervisor(self, binding, actor, member, permission):
        answer = self._post("/v1/libvirt", {"binding": binding, "actor": actor,
                                           "member": member, "permission": permission})
        exact(answer, ("decision", "request", "revision"))
        require(answer["decision"] in ("pass", "deny")
                and type(answer["revision"]) is int and answer["revision"] > 0)
        return answer

    def sql_window(self, member, actors, write, plan, applied):
        result = self._post("/v1/sql-window", {"expected_member": member, "actors": actors, "write": write,
                                                "plan": plan, "applied": applied})
        exact(result, ("decision", "revision", "from_ms", "until_ms", "levels", "request"))
        require(result["decision"] == "projected" and type(result["revision"]) is int and result["revision"] > 0)
        require(type(result["from_ms"]) is int and type(result["until_ms"]) is int
                and 0 < result["until_ms"] - result["from_ms"] <= 5000)
        require(isinstance(result["levels"], list) and len(result["levels"]) == len(actors))
        require(all(type(n) is int and 0 <= n <= (2 if write else 1) for n in result["levels"]))
        return result

    def database(self, path, actor):
        """Attach to an application-owned SQLite connection. No database credentials leave the application."""
        from .gates import _authorized_database
        require(type(actor) in (int, str) and str(actor).strip())
        return _authorized_database(path, lambda target: self.permits(target, actor=actor))

    def sqlalchemy(self, root, connection, statements, actor):
        """Create a SQLAlchemy 2 engine scoped to one authorized PostgreSQL or MySQL database generation."""
        from .sql_gate import guarded_engine
        return guarded_engine(self, root, connection, statements, actor)
