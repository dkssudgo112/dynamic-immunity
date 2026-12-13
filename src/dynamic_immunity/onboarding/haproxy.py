"""Bind one or more HAProxy frontends to an approved network.connect policy and explicit client grants."""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import ssl
from pathlib import Path

from ..control import gates, service
from ..control.model import digest, exact, name, require, secret
from . import kit, plugins, sources, spoe

SPOE = """[immunity]
spoe-agent immunity
    messages authorize
    option var-prefix di
    timeout processing 1500ms
    use-backend di_policy

spoe-message authorize
    args route=fe_name cert=ssl_c_der,sha2(256),hex
    event on-frontend-tcp-request
"""


def _safe(path):
    require(re.fullmatch(r"/[a-zA-Z0-9._/-]+", str(path)), "use a simple absolute HAProxy path")
    return str(path)


def _fingerprint(cert):
    raw = cert.read_text(encoding="ascii")
    require(raw.count("-----BEGIN CERTIFICATE-----") == 1 and "PRIVATE KEY" not in raw)
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(raw.strip())).hexdigest()


class Routes:
    def __init__(self, filename):
        file = Path(filename).resolve(strict=True)
        root, cfg = file.parent, service.read(file)
        exact(cfg, ("tenant", "system", "services", "clients", "client_ca", "server_pem"))
        self.tenant, self.system = name(cfg["tenant"]), name(cfg["system"])
        self.ca = sources.local(root, cfg["client_ca"])
        self.pem = sources.local(root, cfg["server_pem"])
        require(os.name == "nt" or self.pem.stat().st_mode & 0o077 == 0, "use a private server PEM")
        self.services, self.clients = cfg["services"], {}
        require(isinstance(self.services, dict) and 1 <= len(self.services) <= 16)
        ports, backends = set(), set()
        for key, route in self.services.items():
            require(re.fullmatch("[a-z][a-z0-9_]{0,29}", key))
            exact(route, ("listen", "port", "local_port", "sensitive"))
            require(isinstance(route["listen"], str) and not ipaddress.IPv4Address(route["listen"]).is_multicast)
            require(type(route["sensitive"]) is bool and all(type(p) is int and 1 <= p <= 65535
                                                           for p in (route["port"], route["local_port"])))
            require(route["port"] not in ports)
            ports.add(route["port"])
            backends.add(route["local_port"])
        require(not ports & backends, "listeners must not route to other listeners")
        require(isinstance(cfg["clients"], list) and 1 <= len(cfg["clients"]) <= 1024)
        for peer in cfg["clients"]:
            exact(peer, ("cert", "services", "managed"))
            fingerprint = _fingerprint(sources.local(root, peer["cert"]))
            allowed = peer["services"]
            require(type(peer["managed"]) is bool and isinstance(allowed, list) and allowed and
                    set(allowed) <= set(self.services) and len(allowed) == len(set(allowed)))
            require(fingerprint not in self.clients)
            self.clients[fingerprint] = {"services": sorted(allowed), "managed": peer["managed"]}
        self.pin = digest([self.tenant, self.system, _fingerprint(self.ca), self.services, self.clients])

    def specification(self, gate=False):
        manifest = {"format": plugins.FORMAT, "id": "haproxy-" + self.pin[:32], "version": "1.0.0",
                    "license": "Apache-2.0", "kind": "hook",
                    "operations": {"open_" + s: {"target": "network.connect"} for s in self.services}}
        return {"tenant": self.tenant, "system": self.system, "mode": "gate" if gate else "observe",
                "targets": ["network.connect"], "fields": ["/sensitive", "/managed"],
                "plugin": {"manifest": manifest, "sha256": digest(manifest)}}

    def directory(self, directory):
        path = Path(directory).resolve()
        _safe(path)
        require(len(str(path / "check.sock")) <= 100)
        return path

    def generate(self, directory):
        # Only the generated HAProxy configuration embeds server-local paths.
        # A review machine can inspect and sign the same path-independent contract.
        _safe(self.ca)
        _safe(self.pem)
        path = self.directory(directory)
        path.mkdir(mode=0o700, parents=True, exist_ok=False)
        lines = ["global", "    maxconn 1024", "    nbthread 2", "", "defaults", "    mode tcp",
                 "    timeout client 10m", "    timeout connect 2s", "    timeout server 10m", "",
                 "backend di_policy", "    mode spop", "    timeout server 30s",
                 "    server policy " + str(path / "check.sock"), ""]
        for key, service_cfg in sorted(self.services.items()):
            address = service_cfg["listen"] + ":" + str(service_cfg["port"])
            backend = "127.0.0.1:" + str(service_cfg["local_port"])
            lines += [f"frontend di_{key}",
                      f"    bind {address} ssl crt {self.pem} ca-file {self.ca} verify required ssl-min-ver TLSv1.2",
                      "    filter spoe engine immunity config " + str(path / "policy.conf"),
                      "    tcp-request content reject unless { var(sess.di.permit) -m bool }",
                      f"    default_backend backend_{key}", "", f"backend backend_{key}", f"    server app {backend}", ""]
        gates.atomic_write(path / "haproxy.cfg", "\n".join(lines).encode())
        gates.atomic_write(path / "policy.conf", SPOE.encode())
        gates.atomic_write(path / "pin", self.pin.encode())
        return {"services": len(self.services), "contract": digest(self.specification(True)), "active": False}

    def endpoint(self, directory, site_port, site_key_env):
        path = self.directory(directory)
        require((path / "pin").read_bytes() == self.pin.encode(), "service or trust binding changed")
        require(site_key_env.startswith("DI_SITE_") and type(site_port) is int and 1 <= site_port <= 65535)
        secret(site_key_env)
        binding = kit.manifest(self.specification(True))
        typed = type("ConnectionGate", (kit.Connector,), {"binding": binding})
        def native(actor, operation, _body):
            return operation.startswith("open_") and operation[5:] in self.clients[actor]["services"]
        product = typed(None, gate_env=site_key_env, port=site_port, authorize=native)

        def authorize(frontend, fingerprint):
            require(frontend.startswith("di_") and frontend[3:] in self.services)
            service_id = frontend[3:]
            actor = fingerprint.lower()
            if actor not in self.clients:
                return False
            return product.before("open_" + service_id, actor, {"managed": self.clients[actor]["managed"],
                                  "sensitive": self.services[service_id]["sensitive"]})
        return spoe.server(path / "check.sock", authorize)
