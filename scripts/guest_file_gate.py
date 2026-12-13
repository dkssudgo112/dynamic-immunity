"""Run only in the isolated initramfs. Both users have ordinary read access in this test."""
import os
import subprocess
import sys

sys.path.insert(0, "/lab")
from file_gate import Gate

path = "/demo.txt"
with open(path, "w") as f:
    f.write("example")
os.chmod(path, 0o644)
seen = []


def check(uid):
    seen.append(uid)
    return uid == 1001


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
