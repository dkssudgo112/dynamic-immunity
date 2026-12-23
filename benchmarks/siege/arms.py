"""The guards under comparison, each in front of the same confined service. Loopback only.

Every arm gets the same bytes: the same method, target, headers and body. Third-party engines are run as published.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "runs" / "siege" / "tools"
BROWSER = {"host": "desk.example.org", "user-agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
           "accept": "application/json, text/plain, */*", "accept-language": "en-US,en;q=0.5"}


def send(port, wire, token, address):
    """One request. The destination is fixed here; no caller or model can name another."""
    method, target, headers, body = wire
    full = {**BROWSER, **{k.lower(): v for k, v in headers.items()}, "authorization": "Bearer " + token, "x-forwarded-for": address}
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        conn.request(method, target, body.encode() if body else None, full)
        reply = conn.getresponse()
        return reply.status, reply.read(400000).decode("utf-8", "replace")
    finally:
        conn.close()


class Open:
    """No guard."""
    name = "none"

    def __init__(self, service):
        self.service = service

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def allows(self, wire, token, address):
        return True

    def send(self, wire, token, address):
        """("stopped" | "passed", status, body)"""
        if not self.allows(wire, token, address):
            return "stopped", 403, ""
        return ("passed", *send(self.service.port, wire, token, address))


class Coraza(Open):
    """Coraza 3.8.1 with OWASP CRS 4.31.0, blocking, at a chosen paranoia level."""

    def __init__(self, service, level=1):
        super().__init__(service)
        self.name, self.lock = "coraza-crs-pl%d" % level, threading.Lock()
        rules = TOOLS / ("crs-pl%d" % level)
        if not rules.exists():
            part = Path(str(rules) + ".%d" % os.getpid())
            shutil.copytree(next((TOOLS / "crs").iterdir()), part)
            with open(part / "crs-setup.conf.example", "a") as f:
                f.write('\nSecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"\n' % level)
            try:
                part.rename(rules)
            except OSError:
                shutil.rmtree(part)
        settings = next((TOOLS / "gopath/pkg/mod/github.com/corazawaf/coraza").glob("v3@*/coraza.conf-recommended"))
        self.proc = subprocess.Popen([str(TOOLS / "waf" / "comparator"), str(settings), str(rules)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    def allows(self, wire, token, address):
        method, target, headers, body = wire
        full = {**BROWSER, **{k.lower(): v for k, v in headers.items()}, "authorization": "Bearer " + token}
        if body:
            full["content-length"] = str(len(body.encode()))
        with self.lock:
            self.proc.stdin.write(json.dumps({"Target": target, "Method": method, "Version": "HTTP/1.1", "Headers": list(full.items()),
                                              "Body": base64.b64encode(body.encode()).decode()}) + "\n")
            self.proc.stdin.flush()
            self.last = json.loads(self.proc.stdout.readline())
        return not self.last["Denied"]

    def __exit__(self, *exc):
        self.proc.stdin.close()
        self.proc.wait(timeout=10)


class CrowdSec(Open):
    """One shared CrowdSec 1.8.3 application firewall: virtual patches, generic rules and CRS in blocking mode."""
    name, port, key = "crowdsec-appsec", 7422, "siege-local-only"

    @classmethod
    def start(cls):
        base = TOOLS / "cs" / "crowdsec-v1.8.3" / "tests"
        (base / "config" / "acquis.yaml").write_text(
            "source: appsec\nlisten_addr: 127.0.0.1:%d\nappsec_configs:\n  - crowdsecurity/appsec-default\n"
            "  - crowdsecurity/crs-inband\nlabels:\n  type: appsec\n" % cls.port)
        subprocess.run([str(base / "cscli"), "-c", str(base / "dev.yaml"), "bouncers", "add", "siege", "-k", cls.key], capture_output=True)
        proc = subprocess.Popen([str(base / "crowdsec"), "-c", str(base / "dev.yaml")], stdout=open(base / "logs" / "siege.log", "w"),
                                stderr=subprocess.STDOUT, cwd=base)
        for _ in range(120):
            try:
                if cls.verdict(["GET", "/", {}, ""], "x", "198.51.100.1") in (200, 403):
                    return proc
            except OSError:
                pass
            time.sleep(.5)
        proc.terminate()
        raise RuntimeError("CrowdSec did not start")

    @classmethod
    def verdict(cls, wire, token, address):
        method, target, headers, body = wire
        full = {**BROWSER, **{k.lower(): v for k, v in headers.items()}, "authorization": "Bearer " + token,
                "x-crowdsec-appsec-ip": address, "x-crowdsec-appsec-uri": target, "x-crowdsec-appsec-host": BROWSER["host"],
                "x-crowdsec-appsec-verb": method, "x-crowdsec-appsec-api-key": cls.key, "x-crowdsec-appsec-user-agent": BROWSER["user-agent"],
                "x-crowdsec-appsec-http-version": "11"}
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=20)
        try:
            conn.request("POST" if body else "GET", "/", body.encode() if body else None, full)
            return conn.getresponse().status
        finally:
            conn.close()

    def allows(self, wire, token, address):
        status = self.verdict(wire, token, address)
        if status not in (200, 403):
            raise RuntimeError("CrowdSec answered %d" % status)
        return status == 200


class Bundle(Open):
    """Coraza with CRS and CrowdSec one after the other. Either may refuse."""
    name = "coraza+crowdsec"

    def __init__(self, service):
        super().__init__(service)
        self.parts = Coraza(service, 1), CrowdSec(service)

    def allows(self, wire, token, address):
        return all(p.allows(wire, token, address) for p in self.parts)

    def __exit__(self, *exc):
        self.parts[0].__exit__(*exc)


class Immunity(Open):
    """The product's proxy. ``home`` holds everything its operator approved; ``waf`` loads the approved Coraza release."""

    def __init__(self, service, home, name="immunity", waf=False, clock=time.time):
        super().__init__(service)
        from dynamic_immunity import waf as shadow
        from dynamic_immunity import waf_policy
        from dynamic_immunity.adapters.http_proxy import make_server
        from dynamic_immunity.engine import Engine
        self.name, self.before = name, set(threading.enumerate())
        self.engine = Engine.open(Path(home), clock=clock)
        upstream = "http://127.0.0.1:%d" % service.port
        self.gate = None
        if waf:
            grant = waf_policy.select(self.engine, upstream)
            if not grant or grant.get("mode") != "enforce":
                raise RuntimeError("the combined mode was not approved")
            self.gate = shadow.Shadow(self.engine.home, grant)
        self.proxy = make_server(self.engine, ("127.0.0.1", 0), upstream, waf_shadow=self.gate)

    def __enter__(self):
        threading.Thread(target=self.proxy.serve_forever, args=(.02,), daemon=True).start()
        return self

    def send(self, wire, token, address):
        seen = self.service.seen
        status, text = send(self.proxy.server_port, wire, token, address)
        return ("passed" if self.service.seen > seen else "stopped", status, text)

    def __exit__(self, *exc):
        self.proxy.shutdown()
        self.proxy.server_close()
        for thread in threading.enumerate():
            if thread not in self.before and thread is not threading.current_thread():
                thread.join(1)
        if self.gate:
            self.gate.close()
        self.engine.store.close()
