"""Product-owned OAuth grants. No managed AI identities, login scraping or automatic discovery."""
from __future__ import annotations

import base64
import contextlib
import os
import re
import stat
import time
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from pathlib import Path
from urllib.parse import quote_plus, urlencode, urlsplit

from ..control import gates
from ..control.model import Refused, canonical, digest, exact, parse, require

SCOPE = re.compile("[A-Za-z0-9_./:-]{1,128}")
KEY = re.compile("DI_PRODUCT_[A-Z][A-Z0-9_]{0,63}")
# The connector is for the operator's product. Official model CLIs own their own sessions.
EXCLUDED = ("openai.com", "chatgpt.com", "anthropic.com", "claude.ai", "claude.com", "antigravity.google")


def origin(value):
    require(type(value) is str and 0 < len(value) <= 300 and value.isascii() and value.isprintable())
    require(re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/?", value), "supply a fixed origin only")
    parsed = urlsplit(value)
    require(parsed.scheme == "https" or parsed.hostname == "127.0.0.1", "plaintext allowed only on IPv4 loopback")
    require(parsed.hostname and (parsed.port is None or 1 <= parsed.port <= 65535))
    return parsed


def endpoint(value):
    require(type(value) is str and value.isascii() and value.isprintable() and len(value) <= 512)
    url = urlsplit(value)
    origin(url.scheme + "://" + url.netloc)
    require(re.fullmatch(r"/[A-Za-z0-9_~-]+(?:/[A-Za-z0-9_~-]+)*/?", url.path)
            and value == url.scheme + "://" + url.netloc + url.path, "expected a fixed token endpoint")
    host = url.hostname.lower().rstrip(".")
    require(not any(host == h or host.endswith("." + h) for h in EXCLUDED), "use official model authentication")
    return url


def scheme(label, scopes, security):
    require(re.fullmatch("[A-Za-z][A-Za-z0-9_.-]{0,63}", label))
    flow = security["flows"]["authorizationCode"]
    url = flow.get("refreshUrl", flow["tokenUrl"])
    endpoint(url)
    require(isinstance(scopes, list) and 1 <= len(scopes) <= 32 and len(scopes) == len(set(scopes))
            and all(SCOPE.fullmatch(s) and s in flow["scopes"] for s in scopes), "declare the required scopes")
    return {"name": label, "scopes": sorted(scopes), "token_url": url}


def _token(value):
    require(isinstance(value, str) and 1 <= len(value) <= 8192
            and value.isascii() and value.isprintable() and " " not in value, "invalid product credential")
    return value


def _credential(label):
    require(isinstance(label, str) and KEY.fullmatch(label), "use a dedicated DI_PRODUCT_* environment variable")
    return _token(os.environ.get(label))


def _private(path, directory=False):
    meta = path.lstat()
    require(stat.S_ISDIR(meta.st_mode) if directory else stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
    if os.name == "nt":
        require(not getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    else:
        require(meta.st_uid == os.geteuid() and not meta.st_mode & 0o077, "private owner-only storage required")


def _protect(data, decrypt=False):
    """Use Windows DPAPI for the current account. POSIX relies on a dedicated owner-only secrets directory."""
    if os.name != "nt":
        return data
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]

    source = ctypes.create_string_buffer(data)
    raw, output = Blob(len(data), ctypes.addressof(source)), Blob()
    fn = ctypes.windll.crypt32.CryptUnprotectData if decrypt else ctypes.windll.crypt32.CryptProtectData
    require(fn(ctypes.byref(raw), None, None, None, None, 1, ctypes.byref(output)), "OS credential store failure")
    try:
        return ctypes.string_at(output.data, output.size)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(output.data))


def _write(path, state):
    gates.atomic_write(path, _protect(canonical(state)))
    if os.name != "nt":
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


@contextlib.contextmanager
def _lock(directory):
    _private(directory, True)
    path = directory / "grant.lock"
    _private(path)
    with path.open("r+b") as file:
        if os.name == "nt":
            import msvcrt
            def claim():
                msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            def claim():
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        deadline = time.monotonic() + 15
        while True:
            try:
                claim()
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise Refused("product credential store is busy") from exc
                time.sleep(.025)
        yield


def _grant(binding, role):
    require(role in ("reader", "service"))
    contract = binding["interface"]
    routes = [contract["collector"]] if role == "reader" else list(contract["operations"].values())
    require(all(route.get("oauth") for route in routes), "a role must use OAuth consistently")
    grants = [route["oauth"] for route in routes]
    require(len({(g["name"], g["token_url"]) for g in grants}) == 1, "one OAuth client per role")
    return {**grants[0], "scopes": sorted({scope for entry in grants for scope in entry["scopes"]})}


def _binding(binding, role, product):
    origin(product)
    return digest([binding["tenant"], binding["system"], binding["contract"], role,
                   product.rstrip("/"), _grant(binding, role)])


def initialize(binding, directory, *, role, product, token_url, client_id, refresh_env,
               secret_env=None):
    """Provision a new grant after operator consent with the product vendor. Never overwrite an existing one."""
    directory = Path(directory).absolute()
    require(not any((p / ".git").exists() for p in directory.resolve().parents), "store product grants outside Git")
    grant = _grant(binding, role)
    require(token_url == grant["token_url"], "token endpoint must match the reviewed contract")
    endpoint(token_url)
    require(type(client_id) is str and re.fullmatch("[A-Za-z0-9_.:@~-]{1,180}", client_id))
    refresh = _credential(refresh_env)
    if secret_env:
        require(_credential(secret_env) != refresh, "use a separate client secret")
    state = {"version": 1, "owner": _binding(binding, role, product),
             "client_id": client_id, "client_secret_env": secret_env, "refresh": refresh, "access": "",
             "expires": 0, "generation": 0, "status": "ready"}
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    gates.atomic_write(directory / "grant.lock", b"0")
    _write(directory / "grant.bin", state)
    return {"stage": "provisioned", "generation": 0, "role": role, "scopes": grant["scopes"]}


def _read(path):
    _private(path)
    with path.open("rb") as stream:
        data = stream.read(65537)
    require(len(data) <= 65536)
    state = parse(_protect(data, True))
    exact(state, ("version", "owner", "client_id", "client_secret_env", "refresh", "access",
                  "expires", "generation", "status"))
    require(state["version"] == 1 and state["status"] in ("ready", "refreshing", "reauthorize"))
    return state


def status(directory):
    directory = Path(directory)
    with _lock(directory):
        state = _read(directory / "grant.bin")
        return {k: state[k] for k in ("generation", "expires", "status")}


def _request(grant, state, client_secret):
    target = endpoint(grant["token_url"])
    headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
    body = {"grant_type": "refresh_token", "refresh_token": _token(state["refresh"]),
            "scope": " ".join(grant["scopes"])}
    if client_secret is None:
        body["client_id"] = state["client_id"]
    else:
        value = quote_plus(state["client_id"]) + ":" + quote_plus(client_secret)
        headers["Authorization"] = "Basic " + base64.b64encode(value.encode("ascii")).decode("ascii")
    conn = (HTTPSConnection if target.scheme == "https" else HTTPConnection)(target.hostname, target.port, timeout=5)
    try:
        conn.request("POST", target.path, body=urlencode(body).encode("ascii"), headers=headers)
        response = conn.getresponse()
        require(response.status == 200 and not response.getheader("Content-Encoding")
                and response.getheader("Content-Type", "").partition(";")[0].strip().lower() == "application/json",
                "product authorization failed")
        return parse(response.read(32769), 32768)
    finally:
        conn.close()


class Session:
    """Serialize rotating grants across workers and fence stale 401s with the generation that was actually used."""
    def __init__(self, binding, role, product, directory):
        self.owner = _binding(binding, role, product)
        self.product = product.rstrip("/")
        self.grant = _grant(binding, role)
        interface = binding["interface"]
        endpoints = [interface["collector"]] if role == "reader" else interface["operations"].values()
        self.allowed = {digest(e["oauth"]) for e in endpoints}
        self.directory = Path(directory)
        self.path = self.directory / "grant.bin"

    def check(self, binding, role, product):
        require(self.owner == _binding(binding, role, product), "unapproved grant destination")

    def _state(self):
        state = _read(self.path)
        require(state["owner"] == self.owner, "wrong product, contract, endpoint or role")
        require(state["status"] == "ready", "grant requires explicit reauthorization")
        return state

    def invalidate(self, generation):
        with _lock(self.directory):
            state = self._state()
            if generation == state["generation"]:
                _write(self.path, dict(state, access="", expires=0))

    def bearer(self, route):
        require(digest(route["oauth"]) in self.allowed, "unapproved scope set")
        with _lock(self.directory):
            state = self._state()
            now = int(time.time())
            if state["access"] and now < state["expires"]:
                return _token(state["access"]), state["generation"]
            label = state["client_secret_env"]
            client_secret = _credential(label) if label else None
            # An interrupted rotation may have consumed the old refresh token. Never retry it blindly.
            fence = dict(state, status="refreshing", access="", expires=0)
            _write(self.path, fence)
            try:
                result = _request(self.grant, state, client_secret)
                lifetime = result["expires_in"]
                require(result["token_type"].lower() == "bearer" and type(lifetime) is int and 1 <= lifetime <= 31536000)
                if "scope" in result:
                    require(set(result["scope"].split()) == set(self.grant["scopes"]))
                updated = dict(state, access=_token(result["access_token"]),
                               refresh=_token(result.get("refresh_token", state["refresh"])),
                               expires=now + lifetime - min(30, lifetime // 5), generation=state["generation"] + 1)
                require(updated["access"] != updated["refresh"] and updated["expires"] > int(time.time()))
            except (HTTPException, OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
                if _read(self.path) == fence:
                    _write(self.path, dict(fence, refresh="", status="reauthorize"))
                raise Refused("product grant unavailable, authorize a new profile") from None
            require(_read(self.path) == fence, "grant changed while refreshing")
            _write(self.path, updated)
            return updated["access"], updated["generation"]
