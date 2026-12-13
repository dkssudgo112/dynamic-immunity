"""Verify the same workload-certificate hook inside disposable Jenkins and Gerrit processes."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shlex
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from managed_gate_lab import deployment, panel
from vendor_lab import GERRIT, JENKINS, gerrit, jenkins, verify

from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.onboarding.plugins import NATIVES


def exercise(root, kind, war):
    root.mkdir()
    script, _, target = NATIVES[kind]
    domain = target.split(".")[0]
    actor = "operator" if domain == "jenkins" else "admin"
    fact = "jenkins.configuration" if domain == "jenkins" else "gerrit.permission"
    def examples(tag):
        return [dict(row, facts=[f.replace("database.bulk", fact) for f in row["facts"]]) for row in panel(tag)]
    with deployment(root, roles={domain: fact}, active={"service": domain}, peers=["service"], actor=actor,
                    sensor_fact="network.alert", targets=[target], examples=examples) as opened:
        _, _, poll, app, gate, clock, _ = opened
        client = app("service", domain)
        config = root / "product.json"
        config.write_bytes(canonical({**client.base, "origin": client.origin.geturl(), "cert": "service.pem",
                                      "key": "service.key", "ca": "ca.pem"}))
        directory = root / "product"
        directory.mkdir()
        hook = directory / script
        command = [sys.executable, "-m", "dynamic_immunity", "control", "--config", str(config),
                   "fleet-hook", kind, "--"]
        hook.write_text('#!/bin/sh\nexec ' + shlex.join(command) + ' "$@"\n')
        hook.chmod(0o700)
        def signal():
            require(app("review", domain).signal(
                "service", {"event": "alert", "actor": actor, "time": clock()})["accepted"] == 1)
        if domain == "jenkins":
            signal()
            report = jenkins(directory, verify(war, JENKINS), directory, 0, None, managed=True)
        else:
            report = gerrit(directory, verify(war, GERRIT), directory, 0, None, before_delete=signal)
        require(gate.refresh()["checked"] == 1)
        receipt = poll()["systems"][0]["gate"]
        require(receipt["checks"] == 2 and receipt["denied"] == 1 and receipt["targets"] == [target])
        return {**report, "checks": 2, "denied": 1, "target": target}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jenkins", type=Path)
    parser.add_argument("--gerrit", type=Path)
    args = parser.parse_args()
    require(args.jenkins or args.gerrit)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"DI_SITE_CLIENT": secrets.token_hex(32)}):
        summary = {"scope": "disposable JVM servers, real TLS clients, synthetic cases, approvals and timing"}
        for name, archive in (("jenkins-deploy", args.jenkins), ("gerrit-review", args.gerrit)):
            if archive:
                summary[name] = exercise(Path(tmp).resolve() / name, name, archive)
        print(json.dumps(summary, indent=2, sort_keys=True))
