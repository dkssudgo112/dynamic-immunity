"""End-to-end CLI lab. Temporary stores, synthetic roles and labels, real signatures and wall-clock soak."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from dynamic_immunity.control import arena, release
from dynamic_immunity.control.model import canonical, require


def run(root):
    runtime = {k: v for k, v in os.environ.items() if k in (
        "PATH", "SystemRoot", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "PYTHONPATH",
        "PROGRAMFILES", "PROGRAMDATA", "USERPROFILE", "USERNAME", "COMSPEC", "SYSTEMDRIVE", "HOMEDRIVE", "HOMEPATH")}
    runtime["PYTHONDONTWRITEBYTECODE"] = "1"
    runtime["LAB_IDENTITY"] = secrets.token_hex(32)
    trust = {"tenant": "example", "canary": "pilot", "keys": {}, "soak_seconds": 30}
    for role in release.ROLES:
        key = root / role
        subprocess.run([release.signing_tool(), "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f", key.as_posix()],
                       check=True, env=runtime, capture_output=True)
        trust["keys"][role] = " ".join(key.with_suffix(".pub").read_text(encoding="ascii").split()[:2])

    def write(name, obj):
        file = root / (name + ".json")
        file.write_bytes(canonical(obj))
        return str(file)

    def command(name, *args, data=b"", expected=0, plain=False):
        action = list(args) if plain else ["control", "--config", str(root / (name + ".json")), *args]
        result = subprocess.run([sys.executable, "-m", "dynamic_immunity", "--home", str(root / name), *action],
                                env=runtime, input=data, capture_output=True, timeout=30)
        require(result.returncode == expected, f"lab step {args[0]} failed (exit {result.returncode})")
        return None if plain else json.loads(result.stdout)

    facts, _ = arena.WORK["workspace"]
    for name in ("central", "pilot", "site"):
        cfg = {**trust, "audience": name, "targets": ["database.export", "gerrit.push", "host.egress", "vdi.session"],
               "sources": {}, "identity_env": "LAB_IDENTITY", "exercise_seconds": 0}
        if name != "central":
            cfg["node"] = name
        for fact in facts:
            channel = fact.partition(".")[0]
            env = "LAB_" + name.upper() + "_" + channel.upper()
            runtime[env] = secrets.token_hex(32)
            cfg["sources"][channel] = {"domain": channel, "format": "json", "zone": channel, "key_env": env,
                                       "map": {"flag": fact}}
        write(name, cfg)

    def send(name, who, signals, timestamp):
        batch = b""
        for fact in signals:
            item = {"time": timestamp, "actor": who, "session": who + "-session", "asset": who + "-work",
                    "event": "flag"}
            packet = command(name, "collect", fact.partition(".")[0], data=canonical(item))
            batch += canonical(packet) + b"\n"
        require(command(name, "ingest", data=batch)["accepted"] == len(signals))
        return command(name, "tick")

    # Three complete workflows and four benign partial combinations.
    start = int(time.time()) - 20
    for i, signals in enumerate([facts] * 3 + [facts[:2], facts[1:], facts[::2], facts[1:]]):
        case, = send("central", f"lab-{i}", signals, start + i)["cases"]
        command("central", "label", case, "incident" if i < 3 else "normal")
    command("central", "learn")
    learned = command("central", "candidate")
    proposed = write("candidate", learned)
    review = write("review", arena.panel(["workspace"], "review", 41))
    probes = write("probes", arena.panel(["workspace"], "probe", 55))
    validated = write("validated", command("central", "validate", proposed, review, str(root / "validation")))
    ticket = command("central", "request", validated)["approval"]
    # Only this disposable lab acts out the reviewer. Installed workers cannot issue this signature.
    command("central", "approvals", "approve", ticket, "--by", "synthetic-reviewer", plain=True)
    approved = write("approved", command("central", "approve", validated, ticket, str(root / "approval")))
    pilot = write("trial", command("central", "publish", approved, str(root / "publication")))
    command("pilot", "install", pilot)
    command("pilot", "probe", probes)
    start = time.monotonic()
    time.sleep(31)
    require(command("pilot", "probe", probes)["status"]["healthy"])
    elapsed = int(time.monotonic() - start)
    proof = write("proof", command("pilot", "attest", str(root / "witness")))
    bundle = write("bundle", command("central", "publish", approved, str(root / "publication"), "--proof", proof))
    command("site", "install", bundle)
    send("site", "employee", facts, int(time.time()))
    result = {}
    for user in ("employee", "other"):
        file = write("request", {"target": "database.export", "actor": user})
        result[user] = command("site", "check", file, expected=int(user == "employee"))["decision"]
    require(result == {"employee": "deny", "other": "pass"})
    rollback = command("site", "probe", probes, "--unhealthy")["rolled_back"]
    require(rollback and command("site", "status")["active"] is None)
    return {"source": "isolated CLI lab", "authors": learned["authors"], "canary_seconds": elapsed,
            "decisions": result, "rolled_back": rollback, "labels": 7, "temporary_keys": len(release.ROLES)}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        aggregate = run(Path(directory))
    print(json.dumps(aggregate, sort_keys=True, indent=2))
