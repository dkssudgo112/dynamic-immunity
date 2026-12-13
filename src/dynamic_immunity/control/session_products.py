"""Fixed, operator-authorized session APIs. Native identifiers live only in the local worker's memory."""
from __future__ import annotations

import hmac
import re
import ssl
from contextlib import closing
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPSConnection
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from ..onboarding import oauth, sources
from . import adapters
from .model import digest, exact, name, parse, require, secret

APPLICATIONS = {"app-iam": "iam", "app-pam": "pam", "app-vdi": "vdi"}
KINDS = {"keycloak": "iam", "azure-sessions": "vdi", **APPLICATIONS}
PART = re.compile(r"[A-Za-z0-9_@-][A-Za-z0-9_@.:-]{0,254}")
GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
LIMIT = 4096
VERSION = "2024-04-03"


def part(value):
    require(isinstance(value, str) and PART.fullmatch(value))
    return quote(value, safe="")


def timestamp(value):
    require(isinstance(value, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})",
        value) and adapters._time(value) > 0)
    return value


def arm_path(cfg):
    require(cfg["source"]["origin"].rstrip("/") == "https://management.azure.com")
    require(GUID.fullmatch(cfg["subscription"]))
    for value in (cfg["resource_group"], cfg["pool"]):
        require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_ .()-]{0,88}", value))
    return ("/subscriptions/" + cfg["subscription"] + "/resourceGroups/" + quote(cfg["resource_group"], safe="") +
            "/providers/Microsoft.DesktopVirtualization/hostPools/" + quote(cfg["pool"], safe=""))


def arm_pages(get, path):
    """Rebuild the fixed path on every page. The response can only supply bounded continuation values."""
    params, seen = {"api-version": VERSION}, set()
    for _ in range(32):
        page = get(path, params)
        require(isinstance(page["value"], list))
        yield from page["value"]
        link = page.get("nextLink")
        if not link:
            return
        require(isinstance(link, str) and link not in seen and len(link) <= 4096)
        seen.add(link)
        target = urlsplit(link)
        require(target.scheme == "https" and target.netloc == "management.azure.com" and
                target.path == path and not target.fragment)
        pairs = parse_qsl(target.query, keep_blank_values=True, strict_parsing=True, max_num_fields=8)
        params = dict(pairs)
        require(len(params) == len(pairs) and params.get("api-version") == VERSION and
                set(params) <= {"api-version", "pageSize", "initialSkip", "isDescending", "$skiptoken"})
    raise ValueError("too many session pages")


@dataclass(frozen=True, repr=False)
class Session:
    sid: str
    actor: str
    started: str
    applications: tuple
    state: str
    host: str = ""

    def handle(self, directory):
        # Numeric VDI slots can be reused. Bind the owner and the full, original creation time too.
        return digest(["session-v1", directory.identity, self.host, self.sid, self.actor, self.started])

    def binding(self, directory):
        return digest([self.handle(directory), self.applications, self.state])

    def condition(self, path):
        return '"' + digest(["app-session-v1", path, self.sid, self.actor, self.started, self.state]) + '"'


def application_sessions(path, payload):
    exact(payload, ("scope", "sessions"))
    rows = payload["sessions"]
    require(payload["scope"] == path and isinstance(rows, list) and len(rows) <= LIMIT)
    seen = set()
    for row in rows:
        exact(row, ("ref", "actor", "started", "state"))
        ref = row["ref"]
        require(re.fullmatch("[a-zA-Z0-9_-]{16,128}", ref) and ref not in seen)
        seen.add(ref)
        part(row["actor"])
        require(row["state"] in ("active", "disconnected"))
        app = path.rsplit("/", 1)[1]
        yield Session(ref, row["actor"], timestamp(row["started"]), ((app, app),), row["state"])


def application_path(kind, application):
    return "/v1/immunity/" + APPLICATIONS[kind] + "/" + name(application)


class Directory:
    """Read one realm or host pool. A writer is used only after independent approval at the site."""

    def __init__(self, root, cfg):
        self.cfg, self.kind = cfg, cfg["kind"]
        options = {"keycloak": {"realm", "client_prefix"}, "azure-sessions": {
            "subscription", "resource_group", "pool"}}.get(self.kind, {"application"})
        require(set(cfg) <= {"id", "kind", "source", "domain", "bindings", "max_age"} | options)
        self.group, self.domain = name(cfg["id"]), KINDS[self.kind]
        self.target = self.domain + ".session"
        require(cfg.get("domain", self.domain) == self.domain)
        self.source = cfg["source"]
        self.host = oauth.origin(self.source["origin"])
        self.context = None
        if "ca" in self.source:
            require(self.host.scheme == "https")
            self.context = ssl.create_default_context(cafile=str(sources.local(root, self.source["ca"])))
        self.reader = {k: v for k, v in self.source.items() if k not in ("origin", "ca")}
        self._credentials(self.reader)
        if self.kind == "keycloak":
            self.path = "/admin/realms/" + part(cfg["realm"])
            self.prefix = cfg["client_prefix"]
            require(re.fullmatch("[A-Za-z0-9_-][A-Za-z0-9_.-]{0,95}", self.prefix))
        elif self.kind in APPLICATIONS:
            self.path = application_path(self.kind, cfg["application"])
        else:
            self.path = arm_path(cfg)
        self.identity = digest([self.group, self.kind, self.source["origin"].rstrip("/"), self.path])
        self.token = None

    def _credentials(self, auth):
        if "key_env" in auth:
            exact(auth, ("key_env",))
        else:
            exact(auth, ("client_id", "secret_env", "scope") if "scope" in auth else ("client_id", "secret_env"))
            require(self.kind == "keycloak" and PART.fullmatch(auth["client_id"]))
            require(auth.get("scope", "kc-admin-api") == "kc-admin-api")
        key = auth.get("key_env", auth.get("secret_env"))
        require(oauth.KEY.fullmatch(key), "use a dedicated product credential")
        return key

    def _secret(self, auth):
        value = secret(self._credentials(auth))
        require(all(33 <= c <= 126 for c in value))
        return value

    def _request(self, method, path, token=None, *, form=None, condition=None):
        require(path.startswith(self.path + "/") or (form and self.kind == "keycloak" and
                path == "/realms/" + part(self.cfg["realm"]) + "/protocol/openid-connect/token"))
        headers = {"Accept": "application/json"}
        if condition:
            headers["If-Match"] = condition
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            require(token and token.isascii() and token.isprintable())
            headers["Authorization"] = "Bearer " + token
        if self.host.scheme == "https":
            conn = HTTPSConnection(self.host.hostname, self.host.port, timeout=5, context=self.context)
        else:
            require(self.host.hostname == "127.0.0.1")
            conn = HTTPConnection(self.host.hostname, self.host.port, timeout=5)
        with closing(conn):
            conn.request(method, path, urlencode(form) if form is not None else None, headers)
            with conn.getresponse() as response:
                require(response.status in ((200,) if method == "GET" or form else (200, 204)),
                        "session service declined request")
                if method != "GET" and form is None:
                    return None
                require(response.headers.get_content_type() == "application/json")
                return parse(response.read(sources.LIMIT + 1), sources.LIMIT)

    def _bearer(self, auth):
        credential = self._secret(auth).decode("ascii")
        if "key_env" in auth:
            return credential
        form = {"client_id": auth["client_id"], "grant_type": "client_credentials", "client_secret": credential}
        if "scope" in auth:
            form["scope"] = auth["scope"]
        response = self._request("POST", "/realms/" + part(self.cfg["realm"]) + "/protocol/openid-connect/token",
                                 form=form)
        require(response["token_type"].lower() == "bearer" and isinstance(response["access_token"], str))
        return response["access_token"]

    def get(self, path, params=None):
        if not self.token:
            self.token = self._bearer(self.reader)
        return self._request("GET", path + ("?" + urlencode(params) if params else ""), self.token)

    def pages(self, path, **options):
        seen = set()
        for index in range(32):
            rows = self.get(path, dict(options, first=index * 128, max=128))
            require(isinstance(rows, list) and len(rows) <= 128)
            for row in rows:
                uid = part(row["id"])
                require(uid not in seen, "inconsistent session inventory")
                seen.add(uid)
                yield row
            if len(rows) < 128:
                return
        raise ValueError("session page limit")

    def _login(self, row):
        sid, actor = row["id"], row["userId"]
        part(sid)
        part(actor)
        require(type(row["start"]) is int and row["start"] > 0)
        clients = row["clients"]
        require(isinstance(clients, dict) and 0 < len(clients) <= 64 and all(
            PART.fullmatch(k) and isinstance(v, str) and 0 < len(v) <= 256 for k, v in clients.items()))
        return Session(sid, actor, str(row["start"]), tuple(sorted(clients.items())), "active")

    def _desktop(self, row):
        prefix = self.path + "/sessionHosts/"
        resource = row["id"]
        require(resource.lower().startswith(prefix.lower()))
        host, segment, sid = resource[len(prefix):].split("/")
        require(segment.lower() == "usersessions" and re.fullmatch("[0-9]{1,10}", sid))
        require(re.fullmatch("[A-Za-z0-9][A-Za-z0-9._-]{1,253}", host))
        props = row["properties"]
        require(GUID.fullmatch(props["objectId"]) and timestamp(props["createTime"]))
        require(props["applicationType"] in ("Desktop", "RemoteApp") and PART.fullmatch(props["sessionState"]))
        return Session(sid, props["objectId"].lower(), props["createTime"], ((host, props["applicationType"]),),
                       props["sessionState"].lower(), host)

    def list(self):
        """Return approved application IDs, current sessions and local coverage. Never trust service URLs."""
        apps, sessions = {}, {}
        if self.kind == "keycloak":
            for client in self.pages(self.path + "/clients", briefRepresentation="true"):
                code = client["clientId"]
                if not code.startswith(self.prefix) or client.get("enabled") is False:
                    continue
                require(len(apps) < 128 and code not in apps.values() and PART.fullmatch(code))
                apps[client["id"]] = code
            for uid, code in apps.items():
                for row in self.pages(self.path + "/clients/" + part(uid) + "/user-sessions"):
                    item = self._login(row)
                    require((uid, code) in item.applications)
                    require(sessions.setdefault(item.sid, item) == item and len(sessions) <= LIMIT)
        elif self.kind in APPLICATIONS:
            app = self.cfg["application"]
            return {app: app}, list(application_sessions(self.path, self.get(self.path + "/sessions")))
        else:
            for row in arm_pages(self.get, self.path + "/userSessions"):
                item = self._desktop(row)
                key = (item.host, item.sid)
                require(key not in sessions and len(sessions) < LIMIT)
                sessions[key] = item
                apps[item.host] = item.host
        return apps, list(sessions.values())

    def _desktop_path(self, session):
        return self.path + "/sessionHosts/" + part(session.host) + "/userSessions/" + part(session.sid)

    def resolve(self, expected):
        if self.kind == "keycloak":
            rows = self.get(self.path + "/users/" + part(expected.actor) + "/sessions")
            require(isinstance(rows, list) and len(rows) <= LIMIT)
            found = [self._login(row) for row in rows if row["id"] == expected.sid]
            require(len(found) <= 1)
            return found[0] if found else None
        if self.kind in APPLICATIONS:
            return next((item for item in self.list()[1] if item.sid == expected.sid), None)
        return self._desktop(self.get(self._desktop_path(expected), {"api-version": VERSION}))

    def writer_token(self, writer):
        require(self._credentials(self.reader) != self._credentials(writer)
                and not hmac.compare_digest(self._secret(self.reader), self._secret(writer)),
                "use an independent session response credential")
        if "client_id" in self.reader and "client_id" in writer:
            require(self.reader["client_id"] != writer["client_id"])
        token = self._bearer(writer)
        require(self.token and not hmac.compare_digest(token, self.token))
        return token

    def execute(self, item, token):
        if self.kind == "keycloak":
            self._request("DELETE", self.path + "/sessions/" + part(item.sid), token)
        elif self.kind in APPLICATIONS:
            self._request("POST", self.path + "/disconnect", token, condition=item.condition(self.path))
        else:
            self._request("POST", self._desktop_path(item) + "/disconnect?api-version=" + VERSION, token)

    def verified(self, item):
        live = self.resolve(item)
        if self.kind == "keycloak":
            return live is None
        return live is not None and live.handle(self) == item.handle(self) and live.state == "disconnected"
