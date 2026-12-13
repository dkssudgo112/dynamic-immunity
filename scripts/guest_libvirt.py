"""Native libvirt access trial. This file runs only inside the disposable network-free Linux guest."""
from __future__ import annotations

import json
import os
import pwd
import shutil
import signal
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from statistics import median

from database_lab import command
from managed_gate_lab import deployment, panel

from dynamic_immunity.control import adapters, service, stream
from dynamic_immunity.control.model import canonical, digest, require
from dynamic_immunity.onboarding import catalogs
from dynamic_immunity.store import Store

A = "83553fb6-2dfc-4fdf-82c5-bb47eb4316bb"
B = "e60f3e5a-dfff-4367-bca9-0592b1d5ed37"
C = "1b086380-307d-4d8a-b030-ca16a8e4a326"


def virsh(*parts, actor=None, refused=False):
    command = ["/usr/bin/virsh", "-c", "qemu:///system", *parts]
    if actor:
        require(actor in ("east", "west"))
        command = ["/usr/bin/setpriv", "--reuid="+actor, "--regid=operators", "--init-groups", *command]
    result = subprocess.run(command, check=False, timeout=30, capture_output=True, text=True,
                            env={"PATH": "/usr/bin:/bin", "HOME": "/tmp", "LC_ALL": "C"})
    if refused:
        require(result.returncode and "denied" in result.stderr.lower(), "expected a native permission refusal")
    elif result.returncode:
        print(result.stderr[:250], flush=True)
        raise RuntimeError("unexpected libvirt refusal")
    return result.stdout.strip()


def define(root, uid, label):
    path = root / (uid + ".xml")
    extra = ""
    if uid == B:
        disk = "/var/lib/libvirt/lab-only.qcow2"
        subprocess.run(["/usr/bin/qemu-img", "create", "-q", "-f", "qcow2", disk, "8M"],
                       check=True, timeout=10)
        shutil.chown(disk, user="libvirt-qemu")
        extra = f"""<disk type="file" device="disk"><driver name="qemu" type="qcow2"/>
            <source file="{disk}"/><target dev="vda" bus="virtio"/></disk>
            <video><model type="vga"/></video>"""
    path.write_text(f"""<domain type="qemu"><name>{label}</name><uuid>{uid}</uuid>
      <memory unit="MiB">64</memory><vcpu>1</vcpu><os><type arch="x86_64" machine="pc">hvm</type></os>
      <devices><emulator>/usr/bin/qemu-system-x86_64</emulator>{extra}</devices></domain>""")
    virsh("define", str(path))


def examples(prefix):
    return [dict(row, facts=[f.replace("database.bulk", "virtualization.configuration") for f in row["facts"]])
            for row in panel(prefix)]


def prepare(root, port):
    bundle = root/"bundle"
    result = command("libvirt-config", "lab", "branch", bundle, "--all-domains", "--channel", "machines",
                     "--zone", "compute", "--node", "office", "--endpoint", f"https://127.0.0.1:{port}",
                     "--client-cert", root/"host.pem", "--unix-group", "operators", "--permission", "suspend",
                     "--permission", "start", "--permission", "delete", "--permission", "snapshot",
                     "--permission", "screenshot", "--signal", "suspend", "--signal", "delete", "--share-attempts")
    require(not result["active"] and result["guard"])
    require(result["digest"] == digest(service.read(bundle/"worker.json")))
    for src, dest in (("host.pem", "client.pem"), ("host.key", "client.key"), ("ca.pem", "site-ca.pem")):
        shutil.copyfile(root/src, bundle/dest)
    return service.read(bundle/"inventory.json")["catalogs"][0]


@contextmanager
def relay(bundle):
    """Mirror the dedicated account and file isolation of the generated unit in a PID-1 shell guest."""
    account, group = pwd.getpwnam("di-relay"), pwd.getpwnam("polkitd").pw_gid
    require(account.pw_uid > 0 and group > 0)
    cfg = service.read(bundle/"worker.json")
    runtime, private = Path("/run/di-libvirt-branch"), Path("/run/client")
    runtime.mkdir()
    runtime.chmod(0o755)
    private.mkdir(mode=0o700)
    for name in ("client.key", "client.pem", "site-ca.pem", "worker.json"):
        target = private/name
        shutil.copyfile(bundle/name, target)
        target.chmod(0o600)
        os.chown(target, account.pw_uid, account.pw_gid)
    for folder in (runtime, private):
        os.chown(folder, account.pw_uid, account.pw_gid)
    cmd = ["/usr/bin/setpriv", "--reuid=di-relay", "--regid="+str(account.pw_gid), "--groups="+str(group),
           "--no-new-privs", "/usr/bin/python3", "-B", "-m", "dynamic_immunity", "control", "--config",
           str(private/"worker.json"), "libvirt-serve", "--sha256", digest(cfg)]
    proc = subprocess.Popen(cmd, env={"PATH": "/usr/bin:/bin", "HOME": "/tmp", "PYTHONPATH": "/di/src",
                                      "PYTHONDONTWRITEBYTECODE": "1"}, stdin=subprocess.DEVNULL)
    def stop():
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
    try:
        for _ in range(300):
            require(proc.poll() is None, "unprivileged relay failed to start")
            endpoint = runtime/"policy.sock"
            if endpoint.is_socket() and endpoint.stat().st_mode & 0o660 == 0o660:
                require(endpoint.stat().st_uid == account.pw_uid)
                break
            time.sleep(.05)
        else:
            raise TimeoutError("relay not listening")
        yield stop
    finally:
        stop()


def trial(root):
    require(not virsh("list", "--all", "--uuid"), "expected a private empty hypervisor")
    define(root, A, "first-machine")
    virsh("start", A)
    def timed_suspends():
        durations = []
        for _ in range(3):
            start = time.perf_counter()
            virsh("suspend", A, actor="east")
            durations.append(round((time.perf_counter()-start)*1000, 2))
            require(virsh("domstate", A) == "paused")
            virsh("resume", A)
        return median(durations)
    native_ms = timed_suspends()
    print("NATIVE_BASELINE_OK", flush=True)
    preview = root / "observe"
    command("libvirt-config", "lab", "branch", preview, "--prefix", "first-")
    require(command("libvirt-check", preview/"inventory.json")["total"] == 1)
    with deployment(root, roles={"machines": "virtualization.configuration"}, active={A: "machines"},
                    peers=["host"], sensor_fact="network.alert",
                    targets=["virtualization.configure", "virtualization.console", "virtualization.delete",
                             "virtualization.snapshot"],
                    examples=examples, hypervisor=prepare) as environment:
        stack, _, poll, app, gate, clock, advance = environment
        bundle = root/"bundle"
        stop = stack.enter_context(relay(bundle))
        directory = Path("/usr/local/libexec")
        directory.mkdir(exist_ok=True, parents=True)
        directory.parent.chmod(0o755)
        directory.chmod(0o755)
        helper = directory/"di-libvirt-branch.py"
        rules = Path("/etc/polkit-1/rules.d/00-di-libvirt-branch.rules")
        require(not helper.exists() and not rules.exists())
        shutil.copyfile(bundle/helper.name, helper)
        helper.chmod(0o644)
        draft = rules.with_suffix(".tmp")
        shutil.copyfile(bundle/rules.name, draft)
        draft.chmod(0o644)
        draft.rename(rules)
        time.sleep(.7)
        print("POLKIT_INSTALLED", flush=True)
        mediated_ms = timed_suspends()
        require(gate.refresh()["checked"] == 1)
        define(root, B, "second-machine")
        virsh("start", B)
        virsh("suspend", B, actor="east", refused=True)
        require(virsh("domstate", B) == "running")
        arrival = poll()
        require(arrival["guests_running"] == 2 and arrival["guests_checked"] == 1)
        require(arrival["guest_attempts"] == 3 and arrival["guest_pending"] == 0)
        virsh("suspend", B, actor="east")
        require(virsh("domstate", B) == "paused")
        virsh("resume", B)
        print("JOINED_WITHOUT_RESTART", flush=True)
        require(app("review", "machines").signal(B, {"event": "alert", "actor": "east",
                                                    "time": int(clock())})["accepted"] == 1)
        virsh("suspend", B, actor="east", refused=True)
        require(virsh("domstate", B) == "running")
        virsh("suspend", A, actor="east")
        virsh("suspend", B, actor="west")
        require(gate.refresh()["checked"] == 2)
        report = poll()
        require(report["stage"] == "connected" and report["guests_checked"] == 2 and report["guests_paused"] == 2)
        key_b = catalogs.identifier("lab", "branch", [B])
        item = next(s for s in report["systems"] if s["id"] == key_b)
        require(item["gate"]["denied"] == 1)
        require(item["gate"]["targets"] == ["virtualization.configure"])
        signed = (root/"observer/connections/central.jsonl").read_bytes()
        collector = service.read(root/"collector.json")
        frames = [json.loads(line) for line in signed.splitlines()]
        require(len(frames) == 7)
        require(all(adapters.verify(collector, f, clock())["fact"] == "virtualization.configuration" for f in frames))
        central = Store(":memory:")
        try:
            require(stream.accept(central, collector, frames, clock())["accepted"] == len(frames))
            require(stream.accept(central, collector, frames, clock())["duplicates"] == len(frames))
        finally:
            central.close()
        public = canonical(report) + gate.roster.read_bytes() + gate.receipts.read_bytes() + signed
        for word in (A, B, "first-machine", "second-machine", "east", "west"):
            require(word.encode() not in public)
        print("TARGETED_SUSPEND_REFUSAL_OK", flush=True)
        virsh("snapshot-create-as", B, "restricted", actor="east", refused=True)
        require(not virsh("snapshot-list", B, "--name"))
        virsh("snapshot-create-as", B, "allowed", actor="west")
        require(virsh("snapshot-list", B, "--name") == "allowed")
        print("SNAPSHOT_VERIFIED", flush=True)
        screen = Path("/tmp/fixture-display.ppm")
        virsh("screenshot", B, str(screen), actor="east", refused=True)
        require(not screen.exists() or not screen.stat().st_size)
        screen.unlink(missing_ok=True)
        try:
            virsh("screenshot", B, str(screen), actor="west")
            require(screen.stat().st_size > 0)
        finally:
            screen.unlink(missing_ok=True)
        print("DISPLAY_VERIFIED", flush=True)
        define(root, C, "disposable-definition")
        require(poll()["guests"] == 3)
        # The lab's original access policy refuses domain.start even when the site passes.
        virsh("start", C, actor="east", refused=True)
        require(virsh("domstate", C) == "shut off")
        gate.refresh()
        key_c = catalogs.identifier("lab", "branch", [C])
        started = next(s["gate"] for s in poll()["systems"] if s["id"] == key_c)
        require(started["checks"] == 1 and started["denied"] == 0)
        require(app("review", "machines").signal(C, {"event": "alert", "actor": "east",
                                                    "time": int(clock())})["accepted"] == 1)
        virsh("undefine", C, actor="east", refused=True)
        require(C in virsh("list", "--all", "--uuid"))
        require(gate.refresh()["checked"] == 3)
        all_checked = poll()
        item = next(s for s in all_checked["systems"] if s["id"] == key_c)
        require("virtualization.delete" in item["gate"]["targets"] and item["gate"]["denied"] == 1)
        virsh("undefine", C, actor="west")
        require(C not in virsh("list", "--all", "--uuid") and poll()["removed"] == [key_c])
        print("NATIVE_VETO_AND_RETIREMENT_VERIFIED", flush=True)
        virsh("resume", A)
        advance(31)
        virsh("suspend", A, actor="west", refused=True)
        require(virsh("domstate", A) == "running")
        stop()
        virsh("suspend", A, actor="west", refused=True)
        require(virsh("domstate", A) == "running")
    return {"scope": "libvirt QEMU TCG and polkit in a disposable offline Linux guest",
            "suspend_ms": {"native_median": native_ms, "with_relay_median": mediated_ms,
                           "samples_per_path": 3, "includes": "setpriv, virsh and nested software emulation"},
            "risk": "real hypervisor request plus a simulated network observation, test approvals and pilot timing",
            "joined_without_restart": True, "members_checked": 3, "selected_request_refused": True,
            "central_intents_checked": len(frames), "replayed_as_duplicates": len(frames),
            "snapshot": True, "display": True, "native_veto_preserved": True, "definition_removal_verified": True,
            "unlisted_refused": True, "other_vm_allowed": True, "other_actor_allowed": True,
            "unprivileged_relay": True, "stale_roster_refused": True, "relay_outage_refused": True}


if __name__ == "__main__":
    require(os.geteuid() == 0 and "di.libvirt-lab=1" in Path("/proc/cmdline").read_text().split())
    require({p.name for p in Path("/sys/class/net").iterdir()} == {"lo"})
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as folder:
        print("VM_RESULT " + json.dumps(trial(Path(folder).resolve()), sort_keys=True), flush=True)
