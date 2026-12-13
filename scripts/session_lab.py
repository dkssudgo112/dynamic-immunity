"""Disposable Keycloak SSO and a real local approval loop. No existing identities or management grants."""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sqlite3
import tempfile
import time
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from unittest.mock import patch
from urllib.parse import urlencode, urlsplit
from wsgiref.simple_server import WSGIRequestHandler, make_server

from extension_lab import keys
from infrastructure_lab import api, keycloak

from dynamic_immunity import config
from dynamic_immunity.control import adapters, node, policy, release, sessions, stream
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.control.session_api import SessionAPI
from dynamic_immunity.control.session_products import Directory
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import inventory
from dynamic_immunity.outbox import Outbox
from dynamic_immunity.store import Store

REALM = "test-office"


@contextmanager
def identity(root, distribution):
    """Separate realm, two application clients, separate reader and responder service accounts."""
    with keycloak(root, distribution) as service:
        port = urlsplit(service["url"]).port
        path = "/admin/realms/" + REALM
        admin = {"Authorization": "Bearer " + os.environ["DI_PRODUCT_IDENTITY"],
                 "Content-Type": "application/json"}
        def put(endpoint, body):
            return api(port, "POST", path + endpoint, canonical(body), admin)

        def get(endpoint):
            return api(port, "GET", path + endpoint, headers=admin)

        api(port, "POST", "/admin/realms", canonical({"realm": REALM, "enabled": True,
            "accessTokenLifespan": 600, "eventsEnabled": True}), admin)
        management, = get("/clients?clientId=realm-management")
        scope, = (s for s in get("/client-scopes") if s["name"] == "kc-admin-api")
        grants = {}
        clients = {}
        for name in ("reader", "responder", "office-app", "office-other"):
            password = secrets.token_hex(32)
            service_account = not name.startswith("office-")
            put("/clients", {"clientId": name, "enabled": True, "protocol": "openid-connect",
                "publicClient": False, "secret": password, "standardFlowEnabled": False,
                "directAccessGrantsEnabled": not service_account, "serviceAccountsEnabled": service_account})
            record, = get("/clients?clientId=" + name)
            if service_account:
                api(port, "PUT", path + "/clients/" + record["id"] + "/default-client-scopes/" + scope["id"],
                    headers=admin)
                account = get("/clients/" + record["id"] + "/service-account-user")
                roles = ("view-users", "view-clients") if name == "reader" else ("manage-users",)
                values = [get("/clients/" + management["id"] + "/roles/" + role) for role in roles]
                put("/users/" + account["id"] + "/role-mappings/clients/" + management["id"], values)
                grants["DI_PRODUCT_" + name.upper()] = password
            else:
                put("/clients/" + record["id"] + "/protocol-mappers/models", {
                    "name": "fixture-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                    "config": {"included.client.audience": name, "access.token.claim": "true"}})
                clients[name] = password
        logins = {}
        for user in ("first", "second"):
            password = secrets.token_hex(32)
            put("/users", {"username": user, "enabled": True, "firstName": "Demo", "lastName": user,
                           "email": user + "@example.invalid", "emailVerified": True,
                           "credentials": [{"type": "password", "value": password, "temporary": False}]})
            logins[user] = password
        def token(client, endpoint, data):
            secret = base64.b64encode((client + ":" + clients[client]).encode()).decode()
            return api(port, "POST", "/realms/" + REALM + "/protocol/openid-connect/" + endpoint,
                       urlencode(data), {"Content-Type": "application/x-www-form-urlencoded",
                                         "Authorization": "Basic " + secret})
        def login(user, client):
            return token(client, "token", {"grant_type": "password", "username": user,
                                           "password": logins[user]})
        def active(client, session):
            return token(client, "token/introspect", {"token": session["access_token"]})["active"]

        catalog = {"id": "sso", "kind": "keycloak", "realm": REALM, "client_prefix": "office-",
                   "source": {"origin": f"http://127.0.0.1:{port}", "client_id": "reader",
                              "secret_env": "DI_PRODUCT_READER"}}
        with patch.dict(os.environ, grants):
            yield catalog, login, active


def panel(name, domain):
    facts = ["web.anomaly", domain + ".active"]
    return [{"id": name + str(i), "owner": name + str(i), "time": 1000+i,
             "facts": facts if i < 4 else [facts[i % 2]], "label": "incident" if i < 4 else "normal"}
            for i in range(8)]


@contextmanager
def deployed(root, catalog, writer, domain):
    trust = keys(root)
    offset = -62
    def clock():
        return time.time() + offset
    def site_config(name):
        return {**trust, "node": name, "audience": name, "targets": [domain + ".session"],
                "identity_env": "DI_LAB_ID", "sources": {
                    "web": {"format": "json", "domain": "web", "key_env": "DI_LAB_WEB", "zone": "public",
                            "map": {"flag": "web.anomaly"}},
                    catalog["id"]: {"format": "json", "domain": domain, "key_env": "DI_LAB_ACTIVE",
                                    "zone": "private", "map": {"active": domain + ".active"}}}}
    with ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, {key: secrets.token_hex(32) for key in
                                                   ("DI_LAB_ID", "DI_LAB_WEB", "DI_LAB_ACTIVE")}))
        def database():
            store = Store(":memory:")
            stack.callback(store.close)
            return store
        def inbox(home, store):
            path = root / home
            return Outbox(path, config.init_home(path), store, clock=clock)
        approvals = inbox("approvals", database())
        candidate = policy.learn("lab", panel("train", domain), [domain + ".session"], 1)
        packet = release.validate(candidate, panel("independent", domain), trust, root / "validation.key", clock())
        ticket = release.request(packet, trust, approvals, clock())
        require(approvals.decide(ticket, "approved", "synthetic-reviewer"))
        signed = release.approve(packet, trust, approvals, ticket, root / "approval.key", clock())
        pilot = node.Node(database(), site_config("pilot"), clock)
        pilot.install(release.publish(signed, trust, root / "publication.key", clock()))
        pilot.probe(panel("pilot", domain))
        offset += 31
        pilot.probe(panel("pilot", domain))
        proof = pilot.attest(root / "witness.key")
        settings = site_config("office")
        settings["session_response"] = {"directories": [{"catalog": catalog, "writer": writer, "mode": "approval"}]}
        site = node.Node(database(), settings, clock)
        site.install(release.publish(signed, trust, root / "publication.key", clock(), proof))
        site.probe(panel("prod", domain))
        offset += 31
        require(site.probe(panel("prod", domain))["status"]["healthy"])
        yield site, inbox("site", site.store)


def risk(site, actor):
    record = {"event": "flag", "time": int(site.clock()), "actor": actor}
    frame = adapters.seal(site.cfg, adapters.normalize(site.cfg, "web", record))
    stream.accept(site.store, site.cfg, [frame], site.clock())


def exercise(root, distribution):
    with identity(root, distribution) as (cfg, login, active):
        first = login("first", "office-app")
        parallel = login("first", "office-other")
        other = login("second", "office-other")
        require(active("office-app", first) and active("office-other", parallel) and active("office-other", other),
                "inactive test identity")
        directory = Directory(root, cfg)
        apps, online = directory.list()
        require(len(apps) == 2 and len(online) == 3)
        target, = [v for v in online if v.sid == first["session_state"]]
        manifest = root / "inventory.json"
        manifest.write_bytes(canonical({"tenant": "lab", "catalogs": [cfg]}))
        home = root / "observer"
        observer = Engine(home, config=config.init_home(home))
        try:
            initial = inventory.reconcile(observer, manifest)
            require(initial["observing"] == 2 and initial["catalogs"][0]["session_count"] == 3)
            writer = {"client_id": "responder", "secret_env": "DI_PRODUCT_RESPONDER"}
            with deployed(root, cfg, writer, "iam") as (site, outbox):
                require(not sessions.tick(site, outbox, root)["errors"])
                require(not site.pending() and not outbox.pending(), "presence alone triggered an action")
                risk(site, target.actor)
                first_poll = sessions.tick(site, outbox, root)
                choices = first_poll["directories"][0]["results"]
                require(len(choices) == 2 and all(c["state"] == "waiting" for c in choices))
                require(active("office-app", first) and active("office-other", parallel))
                local = {"actor": target.actor, "application": "office-app", "session": target.sid}
                request, = [r for r in choices if sessions.review(site, outbox, r["ticket"], local)["matches"]]
                unrelated, = [r for r in choices if r != request]
                require(outbox.decide(unrelated["ticket"], "denied", "fixture-reviewer"))
                require(outbox.decide(request["ticket"], "approved", "fixture-reviewer"))
                action = sessions.tick(site, outbox, root)
                require({r["state"] for r in action["directories"][0]["results"]} == {"verified", "declined"},
                        "logout not verified")
                require(not active("office-app", first) and active("office-other", other)
                        and active("office-other", parallel), "wrong token state")
                require(not sessions.tick(site, outbox, root)["errors"])
                require(len(sessions.status(site.store)) == 2 and not outbox.pending())
                latest = inventory.reconcile(observer, manifest)
                require(latest["catalogs"][0]["session_count"] == 2)
                reports = canonical([initial, first_poll, action, latest, sessions.status(site.store), outbox.history()])
                for private in (target.actor, target.sid, first["access_token"], "office-app",
                                os.environ["DI_PRODUCT_RESPONDER"]):
                    require(private.encode() not in reports)
            return {"scope": "loopback Keycloak, synthetic users, risk, approvals and soak, real signed policy",
                    "discovered_apps": 2, "sessions_before": 3, "sessions_after": 2, "pending_before_approval": True,
                    "parallel_session_same_user_active": True, "account_wide_logout": False,
                    "target_token_active": False, "unrelated_token_active": True, "repeated_actions": 0}
        finally:
            observer.store.close()


class Quiet(WSGIRequestHandler):
    def log_message(self, *args):
        pass


def application(root):
    """Owner-managed SQLite sessions. Management references never authorize a protected request."""
    root.mkdir()
    db = root / "product.db"
    cookies = [secrets.token_hex(32) for _ in range(3)]
    refs = [secrets.token_hex(16) for _ in range(3)]
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("CREATE TABLE logins(cookie TEXT PRIMARY KEY,ref TEXT UNIQUE,actor TEXT,started TEXT,state TEXT)")
        conn.executemany("INSERT INTO logins VALUES(?,?,?,?,'active')", [
            (cookies[i], refs[i], "user-one" if i < 2 else "user-two", f"2026-06-01T00:00:0{i}Z") for i in range(3)])

    def snapshot():
        with closing(sqlite3.connect(db)) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute("SELECT ref,actor,started,state FROM logins")]

    def disconnect_if_current(row):
        with closing(sqlite3.connect(db)) as conn, conn:
            result = conn.execute("UPDATE logins SET state='disconnected' WHERE ref=:ref AND actor=:actor "
                                  "AND started=:started AND state=:state AND state='active'", row)
            return result.rowcount == 1

    endpoint = SessionAPI("app-pam", "console", "DI_PRODUCT_READ", snapshot,
                          writer_env="DI_PRODUCT_RESPOND", disconnect_if_current=disconnect_if_current)

    def app(env, respond):
        if env["PATH_INFO"] != "/work":
            return endpoint(env, respond)
        with closing(sqlite3.connect(db)) as conn:
            ok = conn.execute("SELECT 1 FROM logins WHERE cookie=? AND state='active'",
                              (env.get("HTTP_X_LAB_COOKIE"),)).fetchone()
        respond("200 OK" if ok else "403 Forbidden", [("Content-Length", "0")])
        return [b""]

    with make_server("127.0.0.1", 0, app, handler_class=Quiet) as server, patch.dict(
            os.environ, {k: secrets.token_hex(32) for k in ("DI_PRODUCT_READ", "DI_PRODUCT_RESPOND")}):
        port = server.server_port
        def access(cookie):
            with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as client:
                client.request("GET", "/work", headers={"X-Lab-Cookie": cookie})
                with client.getresponse() as response:
                    return response.status

        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cfg = {"id": "privileged", "kind": "app-pam", "application": "console",
                   "source": {"origin": f"http://127.0.0.1:{port}", "key_env": "DI_PRODUCT_READ"}}
            before = [access(cookie) for cookie in cookies]
            require(before == [200] * 3 and access(refs[0]) == 403)
            with deployed(root, cfg, {"key_env": "DI_PRODUCT_RESPOND"}, "pam") as (site, outbox):
                risk(site, "user-one")
                require(not sessions.tick(site, outbox, root)["errors"])
                requests = outbox.pending()
                require(len(requests) == 2 and access(cookies[0]) == 200)
                for ticket in requests:
                    target = {"actor": "user-one", "session": refs[0]}
                    match = sessions.review(site, outbox, ticket["id"], target)["matches"]
                    require(outbox.decide(ticket["id"], "approved" if match else "denied", "test-approver"))
                require(not sessions.tick(site, outbox, root)["errors"])
                require({r["state"] for r in sessions.status(site.store)} == {"declined", "verified"})
                after = [access(cookie) for cookie in cookies]
                require(after == [403, 200, 200])
                require(not sessions.tick(site, outbox, root)["errors"])
                reports = canonical([sessions.status(site.store), outbox.history()])
                require(all(key.encode() not in reports for key in cookies + refs + ["user-one", "user-two"]))
            return {"scope": "owner-installed local SQLite application and real HTTP, synthetic users and approvals",
                    "before_http": before, "after_http": after, "reference_grants_access": False}
        finally:
            server.shutdown()
            thread.join(timeout=3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("keycloak", type=Path, nargs="?", help="also test a clean Keycloak 26.8.2 distribution")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        report = {"application": application(root / "application")}
        if args.keycloak:
            report["keycloak"] = exercise(root, args.keycloak.resolve(strict=True))
        print(json.dumps(report, indent=2, sort_keys=True))
