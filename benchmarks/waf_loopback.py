"""End-to-end benign loopback only. No configurable destination, production policy or model calls."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, ExitStack
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
import threading
import time

from dynamic_immunity import config, edge, waf, waf_install
from dynamic_immunity.adapters.http_proxy import make_server
from dynamic_immunity.control.model import require
from dynamic_immunity.engine import Engine

LOCAL = "127.0.0.1"


class App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


@contextmanager
def serving(server):
    with server:
        t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05},daemon=True)
        t.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            t.join()


@contextmanager
def native(binary, home, upstream, pin=None, approval=None):
    with subprocess.Popen([str(binary), "proxy", "--home", str(home), "--upstream", upstream, "--listen",
                           "127.0.0.1:0","--shadow","0","--idle-upstream","0",
                           *(["--waf-pin",pin] if pin else []),
                           *(["--waf-approval",approval] if approval else [])], stderr=subprocess.PIPE) as proc:
        timer = threading.Timer(12, proc.kill)
        timer.start()
        try:
            match = re.search(rb" on 127\.0\.0\.1:(\d+),", proc.stderr.readline(4096))
            require(bool(match), "no loopback listener")
            timer.cancel()
            yield int(match[1])
        finally:
            timer.cancel()
            proc.kill()
            proc.wait(timeout=5)


def probe(proxy, size):
    conn = http.client.HTTPConnection(LOCAL, proxy, timeout=5)
    values = []
    try:
        for i in range(size):
            start = time.perf_counter_ns()
            conn.request("GET", f"/calendar?team=local&week={i%52}", headers={
                "Host":"calendar.example.org", "User-Agent":"Mozilla/5.0 Firefox/140.0", "Accept":"text/html",
                "Accept-Language":"en-US", "X-Forwarded-For":f"192.0.2.{1+i%240}"})
            response = conn.getresponse()
            require(response.status == 200 and response.read() == b"ok")
            values.append(time.perf_counter_ns() - start)
    finally:
        conn.close()
    return values


def qualify_fixture(engine, upstream):
    """Exercise the human handoff only in the temporary calendar's isolated store."""
    from dynamic_immunity import waf_policy
    from dynamic_immunity.outbox import Outbox
    path = engine.home / "calendar.jsonl"
    headers = {"host": "calendar.example.org", "user-agent": "Calendar/1", "accept": "text/html"}
    path.write_text("".join(json.dumps(dict(method=method, target="/calendar", headers=headers, label=label)) + "\n"
                            for method, label in (("GET", "normal"), ("PATCH", "restricted"))))
    box = Outbox(engine.home, engine.config, engine.store)
    approval = waf_policy.validate(engine, box, path, upstream)["approval"]
    require(box.decide(approval, "approved", by="fixture"))
    require(waf_policy.resolve(engine, box, box.get(approval))["done"])
    return waf_policy.select(engine, upstream)


def measure(home, binary, rounds, size, *, enforce=False):
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        app = stack.enter_context(serving(ThreadingHTTPServer((LOCAL,0),App)))
        upstream = f"http://{LOCAL}:{app}"
        observer = waf.Shadow(home)
        stack.callback(observer.close)
        ports = {}
        extra = ("edge_enforce", "python_enforce") if enforce else ()
        for mode in ("edge","python","edge_shadow","python_shadow", *extra):
            current = Path(tmp)/mode
            cfg = config.init_home(current, {"mode":"enforce" if enforce else "observe", "defender":{"providers":[]},
                "server":{"trust_forwarded_for": True}, "learning":{"corpus_sample":0}})
            engine = Engine(current,config=cfg)
            stack.callback(engine.store.close)
            pin = grant = None
            if mode == "edge_shadow" or mode.endswith("_enforce"):
                target, pin = waf_install.installed(home)
                (current/"waf").mkdir(mode=0o700)
                shutil.copy2(target,current/"waf"/target.name)
                shutil.copy2(home/"waf/current.json",current/"waf/current.json")
            if mode.endswith("_enforce"):
                grant = qualify_fixture(engine, upstream)
            if mode.startswith("edge"):
                edge.write(edge.snapshot(engine),current/"edge/policy.json")
                ports[mode] = stack.enter_context(native(binary,current,upstream,pin,grant and grant["approval"]))
            else:
                gate = observer if mode == "python_shadow" else None
                if grant:
                    gate = waf.Shadow(current, grant)
                    stack.callback(gate.close)
                server = make_server(engine,(LOCAL,0),upstream,waf_shadow=gate)
                ports[mode] = stack.enter_context(serving(server))
        timings = {key:[] for key in ports}
        names = list(ports)
        for port in ports.values():
            probe(port, 20)
        for i in range(rounds):
            j = i % len(names)
            for name in names[j:]+names[:j]:
                timings[name].extend(probe(ports[name],size))
        deadline = time.monotonic()+12
        while observer.pending.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(.05)
        require(not observer.pending.unfinished_tasks)
        while True:
            report=waf.status(Path(tmp)/"edge_shadow").get("last_session",{})
            c=report.get("counts",{})
            if c.get("received")==rounds*size+20 and report["unlabelled"]["total"]+c["queue_full"]==c["received"]:
                require(report["worker_alive_at_update"] and report["unlabelled"]["total"]>0)
                break
            require(time.monotonic()<deadline,"edge observer did not report counters")
            time.sleep(.1)
        verified = {}
        for name in extra:
            while True:
                session = waf.status(Path(tmp)/name).get("last_session", {})
                if session.get("unlabelled", {}).get("total") == rounds*size+20:
                    require(session["mode"] == "enforce" and not session["counts"]["di_fallback"])
                    verified[name] = session["counts"]
                    break
                require(time.monotonic() < deadline, "incomplete WAF enforcement sample")
                time.sleep(.1)
    stats = waf.status(home)["last_session"]
    require(stats["counts"]["received"] == rounds*size+20)
    stats = {"counts":stats["counts"], "pairs":stats["unlabelled"]}
    quantiles = {key: {f"p{q}_ms":round(sorted(v)[(len(v)-1)*q//100]/1e6,4) for q in (50,95,99)}
                 for key,v in timings.items()}
    return {"mode":"loopback_enforce" if enforce else "loopback_observe",
            **({"verified": verified} if enforce else {}), "sequential":True, "rounds":rounds, "requests_per_round":size,
            "warmup_per_arm":20,"timing":quantiles,"observation":stats,
            "edge_observation":{"counts":c,"pairs":report["unlabelled"]}}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("crs_checkout", type=Path)
    p.add_argument("--edge",type=Path,default=Path("edge/target/release/immunity-edge"))
    p.add_argument("--rounds",type=int,default=8)
    p.add_argument("--size",type=int,default=200)
    p.add_argument("--enforce", action="store_true", help="include approved WAF arms with DI enforcing throughout")
    args=p.parse_args()
    require(1 <= args.rounds <= 30 and 1 <= args.size <= 1000)
    with TemporaryDirectory() as tmp:
        home=Path(tmp)
        waf_install.install(home,args.crs_checkout)
        print(json.dumps(measure(home,args.edge.resolve(),args.rounds,args.size,enforce=args.enforce),indent=2,sort_keys=True))
