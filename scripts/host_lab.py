"""One OS-native fixture event, private mTLS, a dropped acknowledgement, restart and roster revocation."""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from kubernetes_lab import certificates
from vendor_lab import available_port

import dynamic_immunity
from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import host_logs, inventory, receiver, sender


def tool(root, *args):
    allowed = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "TMPDIR", "PROGRAMDATA",
               "PROGRAMFILES", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "USERNAME", "COMSPEC")
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    env.update(PYTHONPATH=str(Path(dynamic_immunity.__file__).resolve().parents[1]), PYTHONDONTWRITEBYTECODE="1",
               HOME=str(root))
    result = subprocess.run([sys.executable, "-m", "dynamic_immunity", "--home", "setup", "onboard", *args],
                            env=env, check=False, capture_output=True, timeout=30, cwd=root)
    require(result.returncode == 0, "local fixture command failed at " + args[0])
    return json.loads(result.stdout)


def fixture(root, tag):
    kind = host_logs.platform()
    if kind == "windows":
        # Only the disposable GitHub-hosted test machine should create an Application log source.
        require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
        cmd = [Path(os.environ["SYSTEMROOT"])/"System32"/"eventcreate.exe", "/L", "APPLICATION",
               "/T", "ERROR", "/ID", "711", "/SO", tag, "/D", "dynamic immunity synthetic health record"]
        stream = {"os": kind, "channel": "Application", "provider": tag, "event_ids": [711]}
    elif kind == "linux":
        cmd = ["/usr/bin/systemd-cat", "--identifier=" + tag, "--priority=err"]
        stream = {"os": kind, "identifier": tag}
    else:
        cmd = ["/usr/bin/log", "emit", "--subsystem", tag, "--category", "fixture", "--type", "error",
               "dynamic immunity synthetic health record"]
        stream = {"os": kind, "subsystem": tag, "category": "fixture"}
    output = subprocess.run(cmd, input=b"dynamic immunity synthetic health record\n", cwd=root,
                            capture_output=True, check=False, timeout=20)
    require(output.returncode == 0, "local event fixture failed")
    return stream


def observe(root, profile, selected):
    for _ in range(30):
        channels, _ = host_logs.collect({"fixture": selected}, secrets.token_bytes(32), int(time.time()), {})
        status = channels["fixture"]
        if status["events"]:
            break
        time.sleep(.5)
    require(status["status"] == "ready", "native reader unavailable")
    require(len(status["events"]) == 1, "native record count mismatch")
    expected = "id-711" if selected["os"] == "windows" else "error"
    require(status["events"][0]["code"] == expected, "native event identity")
    check = tool(root, "host-check", str(profile))
    require(check["sent"] is False and check["channels"]["fixture"]["events"] == 1)


def exercise(root):
    peer = "runner.clients.lab.invalid"
    certificates(root, client_dns=peer)
    tag = "diFixture" + secrets.token_hex(8)
    selected = fixture(root, tag)
    sources = {"fixture": selected}
    (root / "readers.json").write_bytes(canonical(sources))
    port = available_port()
    result = tool(root, "host-config", "lab", "office", "private", "--endpoint", f"https://127.0.0.1:{port}",
                  "--dns-suffix", "clients.lab.invalid", "--inputs", "readers.json")
    require(not result["active"])
    folder, client = root/"private"/"observer", root/"private"/"agent"
    for src, dst in (("server.pem", folder/"server.pem"), ("server.key", folder/"server.key"),
                     ("ca.pem", folder/"client-ca.pem"), ("ca.pem", client/"server-ca.pem"),
                     ("review.key", client/"client.key"), ("review.pem", client/"client.pem")):
        shutil.copyfile(root/src, dst)
        if os.name != "nt":
            dst.chmod(0o600)
    profile = client / "host.json"
    observe(root, profile, selected)
    (folder / "roster.json").write_bytes(canonical({"tenant": "lab", "catalogs": [{
        "kind": "fleet", "id": "directory", "zone": "terminals", "profiles": {"workstations": {"domain": "host"}},
        "roster": {"kind": "records", "file": "assets.json", "key": "/id", "role": "/role"}}]}))
    manifest = folder/"checked.json"
    tool(root, "host-bind", str(folder/"inventory.json"), str(folder/"roster.json"), str(manifest))
    second = {"id": "other", "role": "workstations"}
    roster = folder / "assets.json"
    roster.write_bytes(canonical([second]))
    agent_dir, observer_dir = root/"sender", root/"receiver"
    config.init_home(agent_dir)
    config.init_home(observer_dir)
    with ExitStack() as stack:
        agent, hub = Engine(agent_dir), Engine(observer_dir)
        stack.callback(agent.store.close)
        stack.callback(hub.store.close)
        queues = stack.enter_context(receiver.serving(hub, manifest))
        def poll():
            return inventory.reconcile(hub, manifest, listeners=queues)
        require(poll()["host_waiting"] == 1)
        roster.write_bytes(canonical([second, {"id": "runner", "role": "workstations"}]))
        require(poll()["host_waiting"] == 2)
        delivered = []
        original = sender._deliver
        def lose(*args, **kwargs):
            delivered.append(original(*args, **kwargs))
            raise ConnectionError("lost response")
        with patch.object(sender, "_deliver", side_effect=lose):
            try:
                sender.ship(agent, profile)
            except ConnectionError:
                pass
        require(delivered == [{"accepted": 1, "duplicates": 0}])
        agent.store.close()
        agent = Engine(agent_dir)
        stack.callback(agent.store.close)
        retried = sender.ship(agent, profile)
        require(retried["duplicates"] == 1 and retried["channels"]["fixture"]["events"] == 1)
        active = poll()
        require(active["reporting_hosts"] == active["catalog_events"] == 1 and active["host_waiting"] == 1)
        quiet = sender.ship(agent, profile)
        require(quiet["accepted"] == 1 and quiet["channels"]["fixture"]["events"] == 0)
        idle = poll()
        item, = [s for s in idle["systems"] if s["stage"] == "idle"]
        require(item["host"]["channels"]["fixture"]["received"] == 1)
        for store in (agent.store, hub.store):
            saved = str([tuple(row) for row in store._all("SELECT * FROM kv")])
            require(not any(text in saved for text in (peer, tag, "dynamic immunity synthetic health record")))
        roster.write_bytes(canonical([second]))
        require(poll()["removed"] == [item["id"]])
        refused = False
        try:
            sender.ship(agent, profile)
        except ValueError:
            refused = True
        require(refused and poll()["total"] == 1)
        return {"os": selected["os"], "source": {"linux": "systemd journal", "macos": "unified log",
                                                "windows": "Application"}[selected["os"]],
                "native_events": 1, "reader_check_sent": False, "roster_added": 1, "acked_before_loss": 1,
                "duplicates_after_restart": retried["duplicates"], "stored_events": 1, "quiet_heartbeat": True,
                "waiting_without_agent": 1, "removed_device_refused": refused, "raw_text_in_store": False}


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(exercise(Path(folder).resolve()), sort_keys=True, indent=2))
