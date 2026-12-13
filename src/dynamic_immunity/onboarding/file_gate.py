"""Opt-in Linux fanotify permission checks on one administrator-selected regular file."""
from __future__ import annotations

import ctypes
import os
import select
import stat
import struct
import sys

# Linux UAPI include/uapi/linux/fanotify.h. Restrict the mark to a single inode.
CLOEXEC, NONBLOCK, CONTENT = 1, 2, 4
MARK_ADD, OPEN_PERM, OVERFLOW = 1, 0x10000, 0x4000
META, DECISION = struct.Struct("=IBBHQii"), struct.Struct("=iI")


def identity(pid):
    if pid <= 0:
        return None
    with open(f"/proc/{pid}/status", "rb") as status:
        for line in status:
            if line.startswith(b"Uid:"):
                values = [int(x) for x in line.split()[1:]]
                # Do not attribute a set-id or filesystem-id transition to a trusted account.
                if len(values) == 4 and len(set(values)) == 1:
                    return values[0]
    return None


def _checked(result, operation):
    if result < 0:
        number = ctypes.get_errno()
        raise OSError(number, operation + " failed: " + os.strerror(number))
    return result


class Gate:
    def __init__(self, path):
        if sys.platform != "linux":
            raise OSError("Linux fanotify is required")
        self.path = os.path.abspath(path)
        if os.path.realpath(self.path) != self.path or self.path.startswith(("/proc/", "/dev/", "/sys/")):
            raise ValueError("select a regular file without symlinks")
        self.handle = -1
        self.group = -1

    def __enter__(self):
        libc = ctypes.CDLL(None, use_errno=True)
        expected = os.stat(self.path, follow_symlinks=False)
        if not stat.S_ISREG(expected.st_mode):
            raise ValueError("a single regular file is required")
        # A null-path fanotify_mark uses fdget(), which rejects O_PATH descriptors on Linux 6.8.
        self.handle = os.open(self.path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            self.inode = os.fstat(self.handle)
            if not os.path.samestat(self.inode, expected):
                raise OSError("file changed before registration")
            self.group = _checked(libc.fanotify_init(CLOEXEC | CONTENT | NONBLOCK, os.O_RDONLY | os.O_CLOEXEC),
                                  "fanotify_init")
            _checked(libc.fanotify_mark(self.group, MARK_ADD, ctypes.c_uint64(OPEN_PERM), self.handle, None),
                     "fanotify_mark")
            return self
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *_):
        for fd in (self.group, self.handle):
            if fd >= 0:
                os.close(fd)
        self.group = self.handle = -1

    def step(self, authorize, timeout=1.0):
        if not os.path.samestat(self.inode, os.stat(self.path, follow_symlinks=False)):
            raise OSError("watched inode replaced, stop and register the replacement")
        if not select.select([self.group], [], [], timeout)[0]:
            return None
        # Read a single event. This group never requests variable-length file handles.
        event = os.read(self.group, META.size)
        length, version, _, meta, mask, fd, pid = META.unpack(event)
        if fd < 0:
            raise OSError("fanotify event loss")
        allow = False
        try:
            if (version != 3 or length != META.size or meta != length or mask & OVERFLOW or
                    not mask & OPEN_PERM or not os.path.samestat(self.inode, os.fstat(fd))):
                raise OSError("unexpected permission event")
            try:
                uid = identity(pid)
                allow = uid is not None and authorize(uid) is True
            except Exception:  # noqa: BLE001 - always answer a pending permission request
                allow = False
        finally:
            try:
                response = DECISION.pack(fd, 1 if allow else 2)
                if os.write(self.group, response) != len(response):
                    raise OSError("incomplete fanotify decision")
            finally:
                os.close(fd)
        return allow


def serve(connector, argv):
    import argparse
    p = argparse.ArgumentParser(description="Guard one existing regular file while this process is running")
    p.add_argument("file")
    p.add_argument("--tier", choices=("restricted", "ordinary"), required=True)
    p.add_argument("--trusted-uid", type=int, action="append", required=True)
    args = p.parse_args(argv)
    if connector.binding["mode"] != "gate":
        raise ValueError("use a reviewed gate registration for file access")
    if not connector.before_openFile(str(args.trusted_uid[0]), {"tier": args.tier, "trusted": True}):
        raise ValueError("confirm the active gate and trusted principal before marking a file")
    with Gate(args.file) as device:
        print("Watching one file. Keep native permissions in force.", file=sys.stderr, flush=True)
        while True:
            device.step(lambda uid: connector.before_openFile(
                str(uid), {"tier": args.tier, "trusted": uid in args.trusted_uid}))
