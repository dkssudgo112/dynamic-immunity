"""Independent command-line site process, real 30-second observation and an authenticated sensor."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from managed_gate_lab import TARGETS, deployment, panel

from dynamic_immunity.control import service
from dynamic_immunity.control.model import canonical, require


def exercise(root):
    active = {"alpha": "databases"}
    with deployment(root, roles={"databases": "database.bulk"}, active=active, peers=["alpha", "beta"],
                    sensor_fact="network.alert", targets=TARGETS, examples=panel, listen=False) as trial:
        _, update, poll, app, gate, clock, advance = trial
        cli = [sys.executable, "-m", "dynamic_immunity", "--home", str(root / "independent"), "control", "--config"]
        grant = service.read(root / "office.json")
        grant.update(probe_path=str(root / "sample.json"), release_path=str(root / "release.json"))
        (root / "sample.json").write_bytes(canonical(panel("online")))
        (root / "release.json").write_bytes(canonical(gate.site.sync()["current"]))
        (root / "worker.json").write_bytes(canonical(grant))
        environment = {k: os.environ[k] for k in ("PATH", "PYTHONPATH", "SYSTEMROOT") if k in os.environ}
        environment.update(HOME=str(root), TMPDIR=str(root), PYTHONDONTWRITEBYTECODE="1")
        # The site receives only its own keys. It cannot create central evidence.
        for key in (grant["identity_env"], *(v["key_env"] for v in grant["sources"].values()),
                    *grant["fleet_gate"]["credentials"].values()):
            environment[key] = os.environ[key]
        def send(cert, op, data):
            client = app(cert)
            settings = root / (cert + ".json")
            settings.write_bytes(canonical({**client.base, "origin": client.origin.geturl(),
                                           "cert": cert + ".pem", "key": cert + ".key", "ca": "ca.pem"}))
            env = {k: v for k, v in environment.items() if not k.startswith("DI_")}
            response = subprocess.run([*cli, str(settings), op], input=canonical(data), capture_output=True,
                                      env=env, timeout=8, check=False)
            return response.returncode, json.loads(response.stdout) if response.stdout else {}
        def observe():
            advance(int(time.time()) - clock())
            update()
            return poll()
        gate.withdraw()
        command = [*cli, str(root / "worker.json"), "fleet-serve", "--interval", "0.5"]
        started = time.monotonic()
        request = {"actor": "operator", "target": "database.read"}
        with subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as proc:
            try:
                time.sleep(1)
                require(proc.poll() is None and not app("alpha").permits(**request))
                while time.monotonic() - started < 55:
                    require(proc.poll() is None, "site worker stopped")
                    if app("alpha").permits(**request):
                        break
                    observe()
                    time.sleep(3)
                else:
                    raise TimeoutError("site never reached readiness")
                elapsed = time.monotonic() - started
                require(elapsed >= 30)
                require(not app("beta").permits(**request))
                active["beta"] = "databases"
                observe()
                require(send("beta", "fleet-check", request)[0] == 0)
                result, receipt = send("review", "fleet-signal", {"member": "beta", "record": {
                    "actor": "operator", "event": "alert", "time": int(time.time())}})
                require(result == 0 and receipt["accepted"] == 1)
                result, decision = send("beta", "fleet-check", request)
                require(result == 1 and decision["decision"] == "deny")
                require(send("alpha", "fleet-check", request)[0] == 0)
                time.sleep(1)
                require(observe()["recent_gate_checks"] == 2)
                return {"scope": "separate CLI process, synthetic workload and pilot, real site observation",
                        "startup_seconds": round(elapsed, 2), "pre_activation_refused": True,
                        "new_member_denied_after_independent_signal": True, "other_member_allowed": True,
                        "checked": 2}
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(exercise(Path(folder).resolve()), indent=2, sort_keys=True))
