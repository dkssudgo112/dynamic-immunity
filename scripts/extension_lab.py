"""Signed product rollouts with a simulated soak clock, real plugin processes and loopback transport."""
from __future__ import annotations

import importlib.util
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import config
from dynamic_immunity.control import gates, release
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.demo.extensions import body, examples, specification
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import plugins, setup, site, workflow
from dynamic_immunity.outbox import Outbox
from dynamic_immunity.store import Store


def keys(root):
    pins = {}
    for role in release.ROLES:
        path = root / (role + ".key")
        subprocess.run([release.signing_tool(), "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f",
                        path.as_posix()], check=True, capture_output=True, timeout=15)
        pins[role] = " ".join(path.with_suffix(".key.pub").read_text().split()[:2])
    return {"tenant": "lab", "canary": "pilot", "keys": pins, "soak_seconds": 30}


@contextmanager
def deployment(root, trust, kind, spec=None, factory=None, monitor_env=None, *, provider="local", metrics=None):
    spec = spec or specification(kind)
    folder = root / kind
    setup.prepare({"spec": spec, "trust": trust, "node": "office"}, folder)
    with ExitStack() as stack:
        agents = {}
        offset = -62
        def clock():
            return time.time() + offset
        for role in workflow.ROLES:
            cfg = workflow.config_at(folder / (role + ".json"))
            if role == "designer":
                cfg.update(provider=provider, calls_per_day=4)
            if role == "site" and monitor_env:
                cfg["monitor_env"] = monitor_env
            if cfg.get("key"):
                cfg["key"] = str(root / Path(cfg["key"]).name)
            home = folder / role
            engine = Engine(home, config=config.init_home(home), store=Store(":memory:"), clock=clock)
            if role == "designer" and provider != "local":
                from dynamic_immunity.defender.experiments import attach
                attach(engine)
            stack.callback(engine.store.close)
            agents[role] = workflow.Worker(engine, cfg, Outbox(home, engine.config, engine.store, clock=clock))
        for label in ("training", "review", "pilot-cases", "site-cases"):
            rows = factory(label) if factory else examples(kind, label)
            gates.atomic_write(folder / (label + ".json"), canonical(rows))
        design = agents["designer"].tick()
        require(design["stage"] == "candidate")
        if metrics is not None:
            metrics.update({k: design[k] for k in ("model_calls", "projections", "author")})
        report = agents["validator"].tick()
        ticket = agents["approver"].tick()["ticket"]
        review = agents["approver"].review()
        require(review["binding"] == report["binding"] and report["after"]["rows"] == report["after"]["correct"])
        require(agents["approver"].outbox.decide(ticket, "approved", "synthetic-reviewer"))
        agents["approver"].sign(ticket, root / "approval.key")
        require(agents["publisher"].tick()["stage"] == "pilot_published")
        for name in ("pilot", "site"):
            worker = agents[name]
            require(worker.tick()["active"] == 1)
            for i in range(2):
                if i:
                    offset += 31
                health = {"system": spec["system"], "node": worker.cfg["node"], "at": int(clock()),
                          "revision": 1, "ok": True}
                gates.atomic_write(folder / (name + "-health.json"), canonical(health))
                require(worker.tick()["healthy"] == bool(i))
            if name == "pilot":
                require(agents["publisher"].tick()["stage"] == "fleet_published")
        with gates.server(site.Endpoint(agents["site"]), 0, signed_only=True) as server:
            thread = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
            thread.start()
            try:
                yield folder / "sdk", server.server_port, agents["site"]
            finally:
                server.shutdown()
                thread.join(timeout=2)


def _env(port):
    base = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "TMPDIR", "TEMP", "TMP") if k in os.environ}
    base.update(DI_SITE_PORT=str(port), DI_SITE_CLIENT=os.environ["DI_SITE_CLIENT"], PYTHONDONTWRITEBYTECODE="1",
                PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"), GIT_CONFIG_NOSYSTEM="1",
                GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    base["PATH"] = str(Path(sys.executable).parent) + os.pathsep + base["PATH"]
    return base


def git_lab(sdk, port):
    work, dest = sdk.parent / "client", sdk.parent / "git.git"
    env = dict(_env(port), DI_GIT_ACTOR="member")
    def git(*args, denied=False):
        proc = subprocess.run(["git", "-c", "user.name=Lab", "-c", "user.email=lab@example.invalid", *args],
                              env=env, capture_output=True, check=False, timeout=15)
        if denied:
            require(proc.returncode != 0 and b"registered local gate" in proc.stderr, "unexpected push failure")
        else:
            require(proc.returncode == 0, "git operation failed")
        return proc.stdout
    git("init", "--bare", str(dest))
    git("init", str(work))
    git("-C", str(work), "commit", "--allow-empty", "-m", "initial")
    ref = "refs/heads/release/example"
    git("-C", str(work), "push", str(dest), "HEAD:" + ref)
    git("-C", str(dest), "config", "core.hooksPath", str(sdk))
    git("-C", str(work), "commit", "--allow-empty", "-m", "update")
    git("-C", str(work), "push", str(dest), "HEAD:" + ref)
    git("-C", str(work), "push", str(dest), ":" + ref, denied=True)
    require(git("-C", str(dest), "rev-parse", ref) == git("-C", str(work), "rev-parse", "HEAD"))
    return {"updated": True, "deletion_refused": True, "ref_preserved": True}


def hook_lab(kind, sdk, port):
    for approved in (False, True):
        env = _env(port)
        cmd = [sys.executable, str(sdk / plugins.NATIVES[kind][0])]
        if kind == "gerrit-review":
            cmd += ["--uploader-username", "member", "--project", "example", "--refname", "refs/heads/main",
                    "--oldrev", "a"*40, "--newrev", ("b" if approved else "0")*40, "--uploader", "user"]
        else:
            env.update(DI_JENKINS_ACTOR="member", JOB_NAME="release", BUILD_NUMBER="7",
                       DI_DEPLOY_ENV="production", DI_CHANGE_APPROVED="yes" if approved else "no")
        result = subprocess.run(cmd, check=False, capture_output=True, timeout=10, env=env)
        require(result.returncode == int(not approved))
        if not approved:
            require(b"registered local gate" in result.stderr)
    return {"accepted": 1, "refused": 1, "product": "synthetic host callback"}


def linux_client(sdk, port):
    src = importlib.util.spec_from_file_location("lab_linux_product", sdk / "product.py")
    module = importlib.util.module_from_spec(src)
    src.loader.exec_module(module)
    return module.Product(None, gate_env="DI_SITE_CLIENT", port=port, authorize=lambda *args: True)


def framed_lab(sdk, port):
    src = importlib.util.spec_from_file_location("lab_generated_product", sdk / "product.py")
    module = importlib.util.module_from_spec(src)
    src.loader.exec_module(module)
    seen = []
    store = Store(":memory:")
    try:
        with socket.socket() as listener, ThreadPoolExecutor(1) as pool:
            listener.settimeout(4)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            def service():
                def read(request):
                    seen.append(request)
                    return [r["event"] for r in examples("framed", "device")]

                def export(request):
                    seen.append(request)
                    return {"accepted": True, "count": request["size"]}

                for method, key, handle in [(module.VendorBridge.handle_changes, "LAB_READ", read),
                                            (module.VendorBridge.handle_exportBatch, "LAB_SERVICE", export)]:
                    sock, _ = listener.accept()
                    with sock:
                        method(sock, store, key, handle)
            future = pool.submit(service)
            product = module.Product("tcp://127.0.0.1:" + str(listener.getsockname()[1]),
                                     port=port, read_env="LAB_READ", service_env="LAB_SERVICE",
                                     gate_env="DI_SITE_CLIENT", authorize=lambda actor, op, data: actor == "member")
            captured = product.collect_changes()
            require([r["event"] for r in examples("framed", "device")] == captured)
            try:
                product.call_exportBatch("member", body("framed", True, False))
            except PermissionError:
                pass
            else:
                raise AssertionError("a denied operation reached the bridge")
            accepted = product.call_exportBatch("member", body("framed", True, True))
            require(accepted == {"accepted": True, "count": 1234})
            future.result(timeout=5)
            require(seen == [{}, body("framed", True, True)])
            return {"audit_records": len(captured), "delivered": 1, "refused_before_dispatch": 1}
    finally:
        store.close()


def run(root):
    trust = keys(root)
    report = {"source": "Local signed releases. Synthetic principals, approval, health and observation clock."}
    with patch.dict(os.environ, {key: secrets.token_hex(32) for key in
                                ("DI_PANEL_KEY", "DI_SITE_CLIENT", "LAB_READ", "LAB_SERVICE")}):
        for kind in (*plugins.NATIVES, "framed"):
            with deployment(root, trust, kind) as (sdk, port, agent):
                if kind == "git-receive":
                    result = git_lab(sdk, port)
                elif kind == "framed":
                    result = framed_lab(sdk, port)
                elif kind == "linux-open":
                    product = linux_client(sdk, port)
                    require(product.before_openFile("1000", body(kind, True, True)))
                    require(not product.before_openFile("1001", body(kind, True, False)))
                    result = {"product": "signed local callback, kernel opens exercised separately in Linux"}
                else:
                    result = hook_lab(kind, sdk, port)
                stats = agent.guard.status()["observations"]
                require(stats["total"] == 2 and stats["denied"] == 1 and stats["drift"] == 0)
                report[kind] = {**result, "gate": stats}
    return report


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(run(Path(folder)), indent=2, sort_keys=True))
