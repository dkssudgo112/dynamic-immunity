"""Userspace client of the optional Linux device. No module loading or kernel writes."""
from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path

from ..control import adapters, gates
from ..control.model import digest, name, require

SOURCE = {"di_watch.c": "5818b6b9cd458dcbffe31a6de067e6277bdfdc03a5fef0a25643047134a287ed",
          "COPYING": "8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643"}
DEVICE = "di_module_watch"


def generate(directory, source, capacity=128):
    """Emit a separate, version-pinned, GPL-2.0-only Kbuild project."""
    require(type(capacity) is int and 16 <= capacity <= 256, "capacity must be 16 to 256")
    files = {}
    for filename, expected in SOURCE.items():
        with (Path(source) / filename).open("rb") as stream:
            content = stream.read(65537).replace(b"\r\n", b"\n")
        require(hashlib.sha256(content).hexdigest() == expected, "driver template or license mismatch")
        files[filename] = content
    files["Kbuild"] = (f"# SPDX-License-Identifier: GPL-2.0-only\nobj-m := di_watch.o\n"
                       f"ccflags-y += -DDI_CAPACITY={capacity}\n").encode()
    base = Path(directory)
    base.mkdir(mode=0o700, parents=True, exist_ok=False)
    for filename, content in files.items():
        gates.atomic_write(base / filename, content)
    return {"stage": "generated", "device": DEVICE, "capacity": capacity, "loaded": False,
            "license": "GPL-2.0-only", "sha256": SOURCE["di_watch.c"]}


def snapshot():
    path = "/dev/" + DEVICE
    require(hasattr(os, "O_NOFOLLOW") and os.name == "posix", "Linux device required")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as device:
        meta = os.fstat(device.fileno())
        require(stat.S_ISCHR(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022)
        number = Path("/sys/class/misc", DEVICE, "dev").read_text(encoding="ascii").strip()
        require(number == f"{os.major(meta.st_rdev)}:{os.minor(meta.st_rdev)}", "unexpected kernel device")
        return device.read(65537)


def events(blob, previous=None):
    require(len(blob) <= 65536 and blob.endswith(b"\n"), "incomplete driver snapshot")
    lines = blob.decode("ascii").splitlines()
    header, epoch, seq, count = lines[0].split()
    require(header == "DI1" and re.fullmatch("[a-f0-9]{16}", epoch))
    seq, count = int(seq), int(count)
    require(len(lines) == count + 1 and 0 <= count <= 256 and count <= seq < 2**64)
    old = previous or {}
    reset = old.get("epoch") != epoch
    cursor = 0 if reset else old["sequence"]
    require(0 <= cursor <= seq, "driver sequence regression")
    fresh = []
    for i, line in enumerate(lines[1:], seq - count + 1):
        number, stamp, change, code = line.split()
        require(i == int(number) and 0 < int(stamp) < 2**40 and change in ("L", "U"))
        require(re.fullmatch("[0-9a-f]{2,128}", code))
        if i > cursor:
            fresh.append({"event": "loaded" if change == "L" else "unloaded", "time": int(stamp),
                          "module": bytes.fromhex(code).decode("ascii", "replace"), "id": f"{epoch}-{i}"})
    return {"epoch": epoch, "sequence": seq, "lost": max(0, seq - count - cursor),
            "reset": bool(old) and reset, "events": fresh}


def monitor(engine, outbox, settings, blob=None):
    """Only a reviewed allowlist, never the mere presence of a module, establishes a change alert."""
    channel, asset = name(settings["source"]), name(settings["asset"])
    known = settings["approved_modules"]
    require(type(known) is list and known and len(known) <= 4096
            and all(type(k) is str and re.fullmatch("[A-Za-z0-9_.-]{1,64}", k) for k in known))
    cursor = "driver_" + digest([channel, asset])
    config = settings.get("destination")
    if config is not None:
        adapters.validate_ingress(config)
        src = config["sources"][channel]
        require(src["format"] == "json" and src["domain"] == "host" and not src.get("fields")
                and src["map"] == {"unknown_module": "host.module"})
    stream = snapshot() if blob is None else blob
    with engine.store.atomic():
        result = events(stream, engine.store.get(cursor, {}))
        frames, alerts = [], 0
        for row in result["events"]:
            if row["event"] != "loaded" or row["module"] in known:
                continue
            alerts += 1
            outbox.notify("control", "Kernel module needs review",
                          f"Host {asset}. Check local event {row['id']}.", severity="warning",
                          dedupe=f"module-{asset}-{row['id']}")
            if config and 0 <= engine.clock() - row["time"] < 300:
                evidence = {"event": "unknown_module", "asset": asset, "time": row["time"], "id": row["id"]}
                frames.append(adapters.seal(config, adapters.normalize(config, channel, evidence)))
        if result["lost"] or result["reset"]:
            outbox.notify("control", "Kernel sensor continuity changed",
                          f"Inspect {asset}. Lost {result['lost']} events. Sensor reset {result['reset']}.",
                          severity="warning", dedupe=f"sensor-{asset}-{result['epoch']}-{result['sequence']}")
        engine.store.put(cursor, {k: result[k] for k in ("epoch", "sequence")})
    return {"seen": len(result["events"]), "alerts": alerts, "lost": result["lost"],
            "reset": result["reset"], "sequence": result["sequence"], "frames": frames}
