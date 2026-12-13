"""Join a scoped Windows event and an independent network fixture to an application-owned read check."""
from __future__ import annotations

import json
import os
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from host_lab import fixture
from managed_gate_lab import DOMAIN, deployment
from vendor_lab import available_port

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import host_agent, host_logs


class HostInput:
    def __init__(self, root):
        self.native = host_logs.platform() == "windows"
        tag = "diGate" + secrets.token_hex(8)
        self.rule = fixture(root, tag) if self.native else {
            "os": "windows", "channel": "Application", "provider": tag, "event_ids": [711]}

    def configure(self, group):
        group.update(kind="host-audit", streams={"fixture": self.rule}, max_age=120,
                     format="native", group_by="certificate",
                     source={"cert": "server.pem", "key": "server.key", "client_ca": "ca.pem",
                             "dns_suffix": "reports."+DOMAIN, "port": available_port()})
        group["profiles"]["devices"]["signal"]["map"] = {"fixture.id-711": "host.process"}

    def send(self, root, observer, group, active):
        for alias in active:
            profile = {"protocol": host_agent.PROTOCOL, "tenant": "lab", "group": "branch", "streams": group["streams"],
                       "origin": "https://127.0.0.1:" + str(group["source"]["port"]), "ca": "ca.pem",
                       "cert": "endpoint-"+alias+".pem", "key": "endpoint-"+alias+".key"}
            home = root / ("sender-" + alias)
            client = Engine(home, config=config.init_home(home), clock=observer.clock)
            try:
                if alias == "a" and self.native:
                    result = host_agent.ship(client, root, profile)
                else:
                    # Cross-platform replay for development. A second host sends a quiet heartbeat.
                    ts = datetime.fromtimestamp(observer.clock(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    xml = f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
                        <Provider Name="{self.rule['provider']}"/><EventID>711</EventID><Level>2</Level>
                        <TimeCreated SystemTime="{ts}"/><EventRecordID>4</EventRecordID>
                        <Channel>Application</Channel></System></Event>"""
                    rows = [host_logs._windows_xml(self.rule, xml)] if alias == "a" else []
                    with patch.object(host_logs, "platform", return_value="windows"), \
                            patch.object(host_logs, "_windows", return_value=rows):
                        result = host_agent.ship(client, root, profile)
                require(result["accepted"] == 1 and result["channels"]["fixture"]["events"] == int(alias == "a"))
            finally:
                client.store.close()


def panel(prefix):
    facts = ["host.process", "network.alert"]
    return [{"id": prefix+str(i), "owner": prefix+str(i), "time": 1000+i,
             "facts": facts if i < 4 else [facts[i % 2]], "label": "incident" if i < 4 else "normal"}
            for i in range(8)]


def exercise(root):
    source = HostInput(root)
    active = {"a": "devices", "b": "devices"}
    with deployment(root, roles={"devices": "host.process"}, active=active, peers=("a", "b"),
                    sensor_fact="network.alert", targets=["host.file"], examples=panel, host_input=source) as trial:
        _, update, poll, app, gate, clock, _ = trial
        first, second, sensor = (app(label, "devices") for label in ("a", "b", "review"))
        file = root / "test-data"
        file.write_bytes(canonical({"orders": 42}))
        def read(client):
            # Exercise an application-owned file operation. No OS-wide file hook is installed.
            if not client.permits("host.file", actor="fixture"):
                return None
            return json.loads(file.read_bytes())["orders"]
        require(read(first) == read(second) == 42)
        require(sensor.signal("a", {"event": "alert", "time": clock()})["accepted"] == 1)
        require(first.check("host.file", actor="fixture")["decision"] == "deny")
        require(read(first) is None and read(second) == 42)
        require(gate.refresh()["checked"] == 2)
        report = poll()
        require(report["recent_gate_checks"] == 2 and report["stage"] == "connected")
        require(sum(row["gate"]["denied"] for row in report["systems"]) == 2)
        del active["a"]
        update()
        require(len(poll()["removed"]) == 1 and not first.permits("host.file", actor="fixture"))
        require(read(second) == 42)
    return {"input": "native Windows Application" if source.native else "fixture Windows XML",
            "scope": "local file application, mTLS, simulated network signal, approvals and soak",
            "before_second_signal": "allowed", "targeted_read": "refused", "other_host_read": "allowed",
            "hosts_with_operation_receipts": 2, "removed_host_refused": True}


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as path:
        print(json.dumps(exercise(Path(path).resolve()), sort_keys=True, indent=2))
