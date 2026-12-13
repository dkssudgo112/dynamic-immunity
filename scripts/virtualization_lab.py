"""Boot the self-contained libvirt integration guest without network, host mounts or KVM."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def exercise(kernel, initramfs, *, qemu=None, firmware=None):
    if os.name != "posix" or os.geteuid() == 0:
        raise RuntimeError("use an unprivileged POSIX host account for the outer emulator")
    binary = Path(qemu or shutil.which("qemu-system-x86_64") or "qemu-system-x86_64").resolve(strict=True)
    command = [str(binary)]
    if firmware:
        command += ["-L", str(Path(firmware).resolve(strict=True))]
    command += ["-no-user-config", "-accel", "tcg", "-cpu", "max", "-nodefaults", "-no-reboot", "-nic", "none",
                "-monitor", "none", "-serial", "stdio", "-display", "none", "-m", "1536",
                "-kernel", str(Path(kernel).resolve(strict=True)), "-initrd", str(Path(initramfs).resolve(strict=True)),
                "-append", "console=ttyS0 quiet panic=1 di.libvirt-lab=1 rdinit=/init"]
    with tempfile.TemporaryDirectory() as root:
        result = subprocess.run(command, env={"HOME": root, "TMPDIR": root, "PATH": "/usr/bin:/bin", "LANG": "C"},
                                cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=300, check=False)
    output = result.stdout.decode("utf-8", errors="replace").splitlines()
    markers = ["LAB_BOOT", "NATIVE_BASELINE_OK", "POLKIT_INSTALLED", "JOINED_WITHOUT_RESTART",
               "TARGETED_SUSPEND_REFUSAL_OK", "SNAPSHOT_VERIFIED", "DISPLAY_VERIFIED",
               "NATIVE_VETO_AND_RETIREMENT_VERIFIED", "LAB_DONE"]
    if result.returncode or [line for line in output if line in markers] != markers or "LAB_FAILED" in output:
        for line in output[-64:]:
            print("guest", ascii(line[:300]))
        raise RuntimeError("the isolated hypervisor trial did not complete")
    record, = [json.loads(line[10:]) for line in output if line.startswith("VM_RESULT ")]
    checks = ["joined_without_restart", "selected_request_refused", "snapshot", "display", "native_veto_preserved",
              "definition_removal_verified", "unlisted_refused", "other_vm_allowed", "other_actor_allowed",
              "unprivileged_relay", "stale_roster_refused", "relay_outage_refused"]
    if (not all(record[key] is True for key in checks) or record["members_checked"] != 3
            or record["central_intents_checked"] != 7 or record["replayed_as_duplicates"] != 7):
        raise RuntimeError("the guest did not confirm every expected outcome")
    return record


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--initramfs", required=True)
    parser.add_argument("--qemu")
    parser.add_argument("--firmware")
    print(json.dumps(exercise(**vars(parser.parse_args())), indent=2, sort_keys=True))
