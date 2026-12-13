"""Build an out-of-tree sensor and run it only inside a disposable Linux VM without a NIC."""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from dynamic_immunity.control.model import require
from dynamic_immunity.onboarding import kernel

INIT = """#!/bin/busybox sh
set -eu
b=/bin/busybox
trap '$b poweroff -f' EXIT
$b mount -t proc proc /proc
$b mount -t sysfs sysfs /sys
$b mount -t devtmpfs devtmpfs /dev
$b insmod /di_watch.ko
test -c /dev/di_module_watch
$b insmod /di_fixture.ko
$b rmmod di_fixture
echo BEGIN_DI
$b cat /dev/di_module_watch
echo END_DI
$b rmmod di_watch
test ! -e /dev/di_module_watch
/usr/bin/python3.12 -I -S -B /lab/guest_file_gate.py
echo GUEST_OK
$b poweroff -f
"""


def guest_python(fs):
    """Copy only distribution Python and its runtime libraries, never the application home or credentials."""
    base = Path("/usr/lib/python3.12")
    exe = Path("/usr/bin/python3.12")
    (fs / "usr/bin").mkdir(parents=True)
    shutil.copy(exe, fs / "usr/bin/python3.12")
    shutil.copytree(base, fs / "usr/lib/python3.12", symlinks=True,
                    ignore=shutil.ignore_patterns("dist-packages", "site-packages", "__pycache__", "test", "tests"))
    for binary in [exe, *(base / "lib-dynload").glob("_ctypes.*.so")]:
        info = subprocess.run(["ldd", str(binary)], check=True, capture_output=True, text=True, timeout=5)
        for path in re.findall(r"(?:^|\s)(/(?:usr/)?lib[^\s]+)\s+\(", info.stdout):
            target = fs / path.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, target)
    lab = fs / "lab"
    lab.mkdir()
    src = Path(__file__).resolve().parent
    shutil.copy(src / "guest_file_gate.py", lab)
    shutil.copy(src.parent / "src/dynamic_immunity/onboarding/file_gate.py", lab)


def run(root, image, headers):
    require(os.geteuid() != 0, "run the build and virtual machine without privileges")
    here = Path(__file__).resolve().parents[1] / "drivers" / "linux"
    module = root / "module"
    kernel.generate(module, here, capacity=32)
    shutil.copyfile(here / "di_fixture.c", module / "di_fixture.c")
    with (module / "Kbuild").open("a", encoding="ascii") as output:
        output.write("obj-m += di_fixture.o\n")
    subprocess.run(["make", "-C", str(headers), f"M={module}", "modules"], check=True, timeout=120)
    fs = root / "initramfs"
    for directory in ("bin", "proc", "sys", "dev"):
        (fs / directory).mkdir(parents=True, exist_ok=True)
    for name in ("di_watch.ko", "di_fixture.ko"):
        shutil.copyfile(module / name, fs / name)
    shutil.copy(shutil.which("busybox"), fs / "bin/busybox")
    guest_python(fs)
    (fs / "init").write_text(INIT, encoding="ascii")
    (fs / "init").chmod(0o755)
    names = b"".join(os.fsencode(str(item.relative_to(fs))) + b"\0" for item in sorted(fs.rglob("*")))
    ramdisk = root / "initramfs.cpio"
    with ramdisk.open("wb") as output:
        subprocess.run(["cpio", "--null", "-o", "--format=newc", "--owner=0:0"], cwd=fs, input=names,
                       stdout=output, check=True, timeout=10)
    result = subprocess.run(["qemu-system-x86_64", "-nodefaults", "-no-reboot", "-display", "none",
                             "-monitor", "none", "-serial", "stdio", "-nic", "none", "-accel", "tcg",
                             "-m", "768M", "-cpu", "max", "-kernel", str(image), "-initrd", str(ramdisk),
                             "-append", "console=ttyS0 quiet panic=1 rdinit=/init"],
                            timeout=180, stdout=subprocess.PIPE, check=True)
    log = result.stdout.replace(b"\r", b"")
    print(log[-2048:].decode("ascii", "replace"))
    require(b"GUEST_OK\n" in log, "guest boot, module lifecycle or cleanup failed")
    require(b"FANOTIFY_OK permitted=1 denied=1" in log, "file permission gate did not run")
    data = log.split(b"BEGIN_DI\n", 1)[1].split(b"END_DI\n", 1)[0]
    batch = kernel.events(data)
    require([e["event"] for e in batch["events"] if e["module"] == "di_fixture"] == ["loaded", "unloaded"])
    require(not batch["lost"] and not kernel.events(data, batch)["events"])
    print("Verified in an offline guest: observed load and unload, idempotent read and device teardown.")


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("image", type=Path)
    args.add_argument("headers", type=Path)
    a = args.parse_args()
    with tempfile.TemporaryDirectory() as work:
        run(Path(work), a.image.resolve(strict=True), a.headers.resolve(strict=True))
