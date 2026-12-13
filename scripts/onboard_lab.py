"""Two loopback release cycles. External inference requires --provider or --reviewer."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity.control import client, gates, release
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.defender import authors
from dynamic_immunity.demo.onboarding import SPEC, paired, panel, product_spec, record
from dynamic_immunity.onboarding import kit, setup


def _port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run(root, provider="local", model="", *, schema_change=False, integration=False, reviewer=None):
    env = {k: v for k, v in os.environ.items() if k in (
        "PATH", "SystemRoot", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "PYTHONPATH",
        "PROGRAMFILES", "PROGRAMDATA", "USERPROFILE", "USERNAME", "COMSPEC", "SYSTEMDRIVE", "HOMEDRIVE", "HOMEPATH")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    panel_key, client_key, pilot_key = (secrets.token_hex(32) for _ in range(3))
    trust = {"tenant": "lab", "canary": "pilot", "soak_seconds": 30, "keys": {}}
    for role in release.ROLES:
        path = root / role
        subprocess.run([release.signing_tool(), "-q", "-t", "ed25519", "-N", "", "-C", "exercise",
                        "-f", path.as_posix()], check=True, capture_output=True, env=env, timeout=15)
        trust["keys"][role] = " ".join(path.with_suffix(".pub").read_text(encoding="ascii").split()[:2])

    def write(name, value):
        gates.atomic_write(root / name, canonical(value))

    spec = product_spec() if integration else dict(SPEC)
    examples = paired if integration else panel
    if reviewer:
        spec["reviewer"] = reviewer
    if integration:
        kit.generate(spec, root / "sdk")
    templates = setup.templates({"spec": spec, "trust": trust, "node": "site"})
    for role, cfg in templates.items():
        if role == "designer":
            cfg.update(provider=provider, model=model, calls_per_day=10 if integration or reviewer else 4)
        if "key" in cfg:
            cfg["key"] = Path(cfg["key"]).stem
        write(role + ".json", cfg)

    def build(role, action, *args):
        role_env = env.copy()
        if role in ("site", "pilot", "validator"):
            role_env["DI_PANEL_KEY"] = panel_key
        if role in ("site", "pilot"):
            role_env["DI_" + role.upper() + "_CLIENT"] = pilot_key if role == "pilot" else client_key
        cmd = [sys.executable, "-m", "dynamic_immunity", "--home", str(root / (role + "-home"))]
        if action == "approve":
            return cmd + ["approvals", "approve", args[0], "--by", "synthetic-reviewer"], role_env
        return cmd + ["onboard", action, str(root / (role + ".json")), *args], role_env

    def call(role, action="step", *args, expected=0):
        if role == "designer" and (provider != "local" or reviewer):
            from contextlib import closing

            from dynamic_immunity import config
            from dynamic_immunity.defender.experiments import attach
            from dynamic_immunity.engine import Engine
            from dynamic_immunity.onboarding import workflow
            from dynamic_immunity.store import Store
            home = root / "designer-home"
            with closing(Store(home / "immunity.db")) as store:
                worker = Engine(home, config=config.init_home(home), store=store)
                attach(worker)
                path = root / "designer.json"
                if "gateway" in worker.config["defender"]:
                    current = workflow.config_at(path)
                    current.pop("model", None)
                    write("designer.json", current)
                if action == "register":
                    return workflow.register(worker, path)
                return workflow.Worker(worker, workflow.config_at(path)).tick()
        cmd, role_env = build(role, action, *args)
        result = subprocess.run(cmd, env=role_env, capture_output=True, timeout=400, check=False)
        require(result.returncode == expected, f"{role} {action} failed, exit {result.returncode}, "
                f"error class {result.stdout.decode('ascii', 'replace')[:160] if result.returncode else 'unexpected success'}")
        return json.loads(result.stdout) if action != "approve" else None

    def heartbeat(role, revision, ok=True):
        write(role + "-health.json", {"at": int(time.time()), "node": role, "system": "ledger",
                                      "revision": revision, "ok": ok})

    def checks(generation):
        """Exercise the real authenticated HTTP server in a separate process."""
        port = _port()
        cmd, role_env = build("site", "watch", "--port", str(port), "--interval", "1")
        proc = subprocess.Popen(cmd, env=role_env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        client_cfg = {"port": port, "tenant": "lab", "system": "ledger", "key_env": "LAB_CALLER"}
        try:
            def allowed(operation, *, alternate=False, **flags):
                event = record("operator", int(time.time()), operation, **flags)
                if alternate:
                    event["task"]["book"] = "batch"
                return client.permits_record(client_cfg, event, actor="operator", target="service." + operation)
            with patch.dict(os.environ, LAB_CALLER=client_key):
                deadline = time.monotonic() + 8
                while not allowed("read") and time.monotonic() < deadline:
                    time.sleep(.05)
                results = {"read": allowed("read"), "ordinary_export": allowed("export"),
                           "restricted_export": allowed("export", broad=True, manual=True),
                           "new_pattern": allowed("export", bulk=True, expired=True)}
                require(results == {"read": True, "ordinary_export": True,
                                    "restricted_export": False, "new_pattern": generation == 1},
                        "unexpected operator decision")
                if schema_change and generation == 2:
                    results["batch_ordinary"] = allowed("export", alternate=True)
                    results["batch_restricted"] = allowed("export", alternate=True, broad=True, manual=True)
                    require(results["batch_ordinary"] and not results["batch_restricted"])
                if integration:
                    from onboard_product import exercise
                    results["product"] = exercise(root, spec, port, client_key, generation)
                return results
        finally:
            proc.terminate()
            proc.communicate(timeout=8)

    summaries = []
    for gen in (1, 2):
        # Preserve previous human-reviewed examples while adding the second family.
        for tag, file in (("development", "training"), ("review", "review"),
                          ("pilot", "pilot-cases"), ("site", "site-cases")):
            cases = examples(tag, gen, schema_change=schema_change)
            if tag in ("pilot", "site"):
                cases = {"1": examples(tag), str(gen): cases}
            write(file + ".json", cases)
        draft = call("designer", "register" if gen == 1 else "step")
        require(draft["stage"] == "candidate" and draft["revision"] == gen)
        audit = call("validator")
        candidate = json.loads(next((root / "exchange").glob("*/candidate.json")).read_bytes())
        ticket = call("approver")["ticket"]
        review = call("approver", "review")
        require(review["ticket"] == ticket and review["binding"] == audit["binding"])
        key = str(root / "approval")
        call("approver", "sign", ticket, key, expected=2)
        require(call("site", "status")["active"] == (None if gen == 1 else 1), "premature activation")
        call("approver", "approve", ticket)
        call("approver", "sign", ticket, key)
        require(call("publisher")["stage"] == "pilot_published")
        call("pilot")
        heartbeat("pilot", gen)
        first = call("pilot")
        require(first["stage"] == "observing" and not first["healthy"], "first probe")
        require(call("publisher")["stage"] == "awaiting_pilot", "early publication")
        start = time.monotonic()
        time.sleep(31)
        heartbeat("pilot", gen)
        require(call("pilot")["stage"] == "healthy", "pilot failed")
        require(call("publisher")["stage"] == "fleet_published")
        call("site")
        heartbeat("site", gen)
        require(call("site")["active"] == gen)
        decisions = checks(gen)
        if gen == 1:
            # Wait for the local observation window before testing a second signed upgrade.
            time.sleep(31)
            heartbeat("site", gen)
            require(call("site")["healthy"])
        summaries.append({"revision": gen, "author": draft["author"], "model_calls": draft["model_calls"],
                          "review": candidate["policy"]["mapping"].get("review"),
                          "projections": candidate["policy"].get("projection"),
                          "program": candidate["policy"]["mapping"]["code"],
                          "source_format": draft["source_format"], "adapter": draft["adapter"],
                          "normal_patterns": draft["normal_patterns"], "rules": draft["rules"],
                          "holdout": draft["holdout"], "independent_before": audit["before"],
                          "independent_after": audit["after"], "loopback_allowed": decisions,
                          "observed_seconds": int(time.monotonic() - start)})
    heartbeat("site", 2, False)
    failed = call("site", expected=1)
    require(failed["stage"] == "rollback" and failed["active"] == 1)
    require(call("site", "status")["withdrawn"] == 2)
    require(checks(1) == summaries[0]["loopback_allowed"])
    return {"source": "synthetic records, separate local role processes, real OpenSSH and loopback HTTP",
            "model": model if provider != "local" else None, "schema_change": schema_change,
            "rounds": summaries, "rollback_to": failed["active"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--provider", choices=("local", *authors.NAMES), default="local")
    parser.add_argument("--reviewer", choices=authors.NAMES)
    parser.add_argument("--integration", action="store_true", help="generate and test a real loopback HTTP client")
    parser.add_argument("--model")
    parser.add_argument("--schema-change", action="store_true", help="also change the product vocabulary in v2")
    args = parser.parse_args()
    if args.model is None:
        args.model = "gpt-5.4-mini" if args.provider == "openai" else ""
    with tempfile.TemporaryDirectory() as work:
        result = run(Path(work), args.provider, args.model, schema_change=args.schema_change,
                     integration=args.integration, reviewer=args.reviewer)
    print(json.dumps(result, indent=2, sort_keys=True))
