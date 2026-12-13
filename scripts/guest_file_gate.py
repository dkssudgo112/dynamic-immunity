"""Run only in the isolated initramfs. Both users have ordinary read access in this test."""
import os
import select
import subprocess
import sys
import termios
import tty

sys.path.insert(0, "/lab")
from file_gate import Gate

path = "/demo.txt"
with open(path, "w") as f:
    f.write("example")
os.chmod(path, 0o644)
seen = []


def check(uid):
    seen.append(uid)
    # This serial link exists only inside the network-free lab. Each decision comes from
    # the generated client and signed site on the host. The guest holds no signing key.
    with open("/dev/ttyS0", "r+b", buffering=0) as serial:
        previous = termios.tcgetattr(serial)
        try:
            tty.setraw(serial)
            serial.write(f"DI_OPEN {uid}\n".encode("ascii"))
            if not select.select([serial], [], [], 8)[0]:
                raise TimeoutError("no decision received")
            return serial.read(1) == b"1"
        finally:
            termios.tcsetattr(serial, termios.TCSANOW, previous)


with Gate(path) as gate:
    for actor in (1001, 1002):
        with subprocess.Popen(["/bin/busybox", "cat", path], user=actor, group=actor, extra_groups=(),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            allowed = gate.step(check, 5)
            assert allowed == (actor == 1001)
            output, _ = process.communicate(timeout=5)
            assert (process.returncode == 0) == allowed
            assert output == (b"example" if allowed else b"")
assert seen == [1001, 1002]
print("FANOTIFY_OK permitted=1 denied=1", flush=True)
