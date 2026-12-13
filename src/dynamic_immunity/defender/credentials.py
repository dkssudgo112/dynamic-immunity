"""Resolve only operator-selected credential references. Never execute a shell or copy CLI tokens."""
from __future__ import annotations

import os
import re
import secrets
import stat
from pathlib import Path

from .catalog import check
from .providers import ProviderError

VAR = re.compile(r"[A-Z][A-Z0-9_]{0,95}")
HANDLE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,95}")


def validate(ref):
    check(isinstance(ref, str) and len(ref) <= 2048 and ref.isprintable(), "invalid credential reference")
    if ref in ("none", "cli"):
        return
    kind, sep, name = ref.partition(":")
    check(sep and name, "provide a credential reference instead of a key")
    if kind == "dotenv":
        field, _, name = name.partition(":")
        check(VAR.fullmatch(field), "invalid variable name")
    if kind in ("file", "dotenv"):
        check(Path(name).is_absolute(), "use absolute private credential paths")
    elif kind == "env":
        check(VAR.fullmatch(name), "invalid credential variable")
    else:
        check(kind in ("keyring", "aws") and HANDLE.fullmatch(name), "unknown credential reference")


def _private(path):
    check(os.name == "posix", "use a keyring or environment reference on this platform")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
              and not info.st_mode & 0o077 and info.st_size <= 131072,
              "credential file must be private, owned by this user and unlinked from other files")
        raw = source.read(131073)
        check(len(raw) <= 131072)
        return raw.decode("utf-8")


def clean(value):
    check(isinstance(value, str), "credential unavailable")
    value = value.strip()
    check(re.fullmatch(r"[!-~]{1,8192}", value), "invalid or missing credential")
    return value


def _keyring():
    import keyring
    backend = keyring.get_keyring()
    check(type(backend).__module__.startswith(("keyring.backends.macOS", "keyring.backends.Windows",
                                               "keyring.backends.SecretService", "keyring.backends.kwallet")),
          "choose a native OS keyring")
    return backend


def resolve(ref, env):
    validate(ref)
    if ref in ("cli", "none") or ref.startswith("aws:"):
        return ""
    kind, _, name = ref.partition(":")
    try:
        if kind == "env":
            return clean(env.get(name))
        if kind == "file":
            return clean(_private(name))
        if kind == "dotenv":
            field, _, path = name.partition(":")
            matches = re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?" + field + r"[ \t]*=[ \t]*([^\r\n]*)", _private(path))
            check(len(matches) == 1, "need one assignment for this variable")
            value = matches[0].strip()
            if value[:1] in ("'", '"'):
                check(len(value) >= 2 and value[-1] == value[0])
                value = value[1:-1]
            check(not any(c in value for c in ("$", "`", "\\", ";")), "use a literal key without interpolation")
            return clean(value)
        return clean(_keyring().get_password("dynamic-immunity", name))
    except Exception:  # noqa: BLE001 - a platform keyring can put the secret in its diagnostic
        raise ProviderError("credential unavailable, check the selected reference and permissions") from None


def save(home, value, storage="file"):
    """Create a fresh immutable key file before replacing the config. Existing references stay intact."""
    value = clean(value)
    if storage == "keyring":
        handle = secrets.token_hex(16)
        try:
            _keyring().set_password("dynamic-immunity", handle, value)
        except Exception:  # noqa: BLE001 - avoid platform diagnostics containing secrets
            raise ProviderError("cannot store key, check the native keyring and keyring extra") from None
        return "keyring:" + handle
    check(os.name == "posix", "use an existing keyring or environment reference on Windows")
    folder = home.resolve() / "ai-keys"
    folder.mkdir(mode=0o700, exist_ok=True)
    info = folder.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
          "expected a private ai-keys folder")
    ignore = folder / ".gitignore"
    if not ignore.exists():
        with ignore.open("x", encoding="utf-8") as out:
            out.write("*\n")
    check(not ignore.is_symlink() and ignore.read_bytes().strip() == b"*", "check the key directory exclusion")
    path = folder / secrets.token_hex(16)
    with open(path, "x", encoding="ascii", opener=lambda f, flags: os.open(f, flags, 0o600)) as out:
        out.write(value + "\n")
        out.flush()
        os.fsync(out.fileno())
    return "file:" + str(path)


def discard(ref):
    """Only called for new credentials that never reached a committed configuration."""
    if ref.startswith("keyring:"):
        try:
            _keyring().delete_password("dynamic-immunity", ref[8:])
        except Exception:  # noqa: BLE001 - report the generated handle only
            raise ProviderError("remove unused dynamic-immunity keyring entry " + ref[8:]) from None
    else:
        Path(ref[5:]).unlink(missing_ok=True)
