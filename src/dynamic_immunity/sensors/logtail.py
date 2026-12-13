"""Failed-login lines from host logs.

``LogTail`` follows a log file by polling and returns the lines that match a
pattern; ``feed`` turns each match into a ``host.auth_failure`` event for the
``ip:<addr>`` principal. That is the same principal the HTTP guard uses, so an
address that keeps failing SSH logins is quarantined on the web side as well.

    tail = LogTail("/var/log/auth.log", "sshd")
    while True:
        feed(engine, tail.poll())
        time.sleep(5)

The file is opened only for the duration of one poll. Holding it open would
keep a rotated file readable to the end, but on Windows it would also stop the
log writer from renaming it. The price is that lines written between the last
poll and a rotation are missed.

Presets

    sshd         OpenSSH "Failed password for ..." and "Invalid user ..." lines
                 in syslog format (classic or ISO timestamp), IPv4 and IPv6.
                 An attempt with an unknown user name produces both lines and
                 counts twice.
    nginx-auth   401 and 403 responses in the common / combined access log format.

A custom pattern is a regular expression with a named group ``ip`` and
optionally ``user``. Anchor it to the part of the line the logging program
controls: user names are chosen by the client and can contain text that looks
like another log line.

Configuration (optional): ``engine.config["sensors"]["ignore_ips"]``, a list of
addresses or networks (``"192.0.2.10"``, ``"10.0.0.0/8"``) that ``feed`` never
reports, so that an administrator who mistypes a password is not locked out.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import stat
from pathlib import Path
from typing import Any, Iterable, Mapping

from ..events import host_event

MAX_LINE = 4096
CHUNK_BYTES = 1024 * 1024
MAX_POLL_BYTES = 32 * CHUNK_BYTES
HEAD_BYTES = 256

# "Dec 11 10:15:01 host " or "2026-12-11T10:15:01.123456+00:00 host ", then the program tag.
_SYSLOG = r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+\S+\s+"
_IP = r"(?P<ip>[0-9A-Fa-f:.]+(?:%[\w.-]+)?)"
PRESETS: dict[str, str] = {
    # The user name is matched greedily and the address is tied to the end of the line,
    # so a user name such as "root from 203.0.113.9 port 22 ssh2" cannot blame another address.
    "sshd": _SYSLOG + r"sshd(?:-session)?(?:\[\d+\])?:\s+(?:message repeated \d+ times: \[\s*)?"
            r"(?:Failed password for (?:invalid user )?|Invalid user )(?P<user>.*) from " + _IP +
            r"(?: port \d+)?(?: ssh\d?)?(?: \[preauth\])?\]?\s*$",
    "nginx-auth": r"^" + _IP + r" \S+ (?P<user>.*?) \[\d{1,2}/[A-Za-z]{3}/\d{4}:[^\]]+\] "
                  r'"(?P<request>[^"]*)" (?P<status>401|403) ',
}


def _compile(pattern: str | re.Pattern[str]) -> tuple[str, re.Pattern[str]]:
    if isinstance(pattern, str) and pattern in PRESETS:
        return pattern, re.compile(PRESETS[pattern])
    regex = re.compile(pattern) if isinstance(pattern, str) else pattern
    if "ip" not in regex.groupindex:
        raise ValueError("a custom pattern needs a named group 'ip', for example (?P<ip>[0-9a-fA-F:.]+)")
    return "custom", regex


def clean_ip(value: Any) -> str:
    """Canonical text form of an address, or "" if it is not one.

    IPv4-mapped IPv6 addresses become plain IPv4 so that they name the same
    principal as the HTTP guard's ``ip:<addr>``.
    """
    try:
        address = ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return ""
    return str(getattr(address, "ipv4_mapped", None) or address)


class LogTail:
    """Poll a log file for new lines that match a failed-login pattern."""

    def __init__(self, path: str | os.PathLike[str], pattern: str | re.Pattern[str] = "sshd",
                 start_at_end: bool = True, *, max_line: int = MAX_LINE) -> None:
        self.path = Path(path)
        self.source, self._regex = _compile(pattern)
        self.max_line = min(max(64, int(max_line)), CHUNK_BYTES // 2)
        self._offset = 0
        self._identity: tuple[int, int] | None = None
        self._head: tuple[int, str] = (0, "")  # (bytes hashed, digest) of the start of the file
        self._skipping = False                 # inside a line whose beginning is not wanted
        self._archive_end = 0
        self._archived = 0
        self._batch_limit = 0
        if start_at_end:
            try:
                self._seek_end()
            except OSError:
                pass  # No file yet: everything it will contain is new.

    # ── file state ────────────────────────────────────────
    def _seek_end(self) -> None:
        if not stat.S_ISREG(os.stat(self.path).st_mode):
            return
        with open(self.path, "rb") as handle:
            info = os.fstat(handle.fileno())
            self._identity = (info.st_dev, info.st_ino) if info.st_ino else None
            self._remember_head(handle, info.st_size)
            self._offset = info.st_size
            if info.st_size:
                handle.seek(info.st_size - 1)
                self._skipping = handle.read(1) != b"\n"  # Started in the middle of a line.

    def _remember_head(self, handle: Any, size: int) -> None:
        length = min(HEAD_BYTES, size)
        if length > self._head[0]:
            handle.seek(0)
            self._head = (length, hashlib.sha256(handle.read(length)).hexdigest())

    def _replaced(self, handle: Any, info: os.stat_result, identity: tuple[int, int] | None) -> bool:
        """True when the path now holds a different or truncated file.

        Size catches truncation, the inode catches rotation by rename, and the
        hash of the first bytes catches both where the inode is 0 (some Windows
        file systems) or was reused for the new file.
        """
        if info.st_size < self._offset:
            return True
        if self._identity and identity and identity != self._identity:
            return True
        length, digest = self._head
        if length:
            handle.seek(0)
            return hashlib.sha256(handle.read(length)).hexdigest() != digest
        return False

    # ── reading ───────────────────────────────────────────
    def poll(self) -> list[dict[str, Any]]:
        """Return the matches in lines added since the last poll. Never raises for a missing file."""
        matches: list[dict[str, Any]] = []
        try:
            self._poll(matches)
        except OSError:
            pass  # Missing, unreadable or mid-rotation: try again on the next poll.
        return matches

    def resume(self, saved: dict[str, Any], *, stale: bool = False) -> tuple[list[dict], dict, bool, int]:
        """Read a bounded batch from a durable checkpoint, without acknowledging it.

        A brand new watch starts at EOF. An absent file at registration
        starts at byte zero when it appears. Never persist log contents.
        """
        if saved:
            if saved.get("version") != 1:
                raise ValueError("unsupported sensor checkpoint")
            self._offset = saved["offset"]
            self._skipping = saved["skipping"]
            self._identity = tuple(saved["identity"]) if saved.get("identity") else None
            self._head = tuple(saved["head"])
            self._archive_end = saved.get("archive_end", 0)
        else:
            self._seek_end()
        matches: list[dict[str, Any]] = []
        self._batch_limit = 128
        gap, size, boundary = self._poll(matches, saved.get("boundary", ""), stale)
        state = {"version": 1, "identity": self._identity, "offset": self._offset, "head": self._head,
                 "boundary": boundary, "skipping": self._skipping, "backlog": max(0, size - self._offset),
                 "archive_end": self._archive_end if self._archive_end > self._offset else 0}
        return matches, state, gap, self._archived

    def _boundary(self, handle: Any) -> str:
        if not self._offset:
            return ""
        start = max(0, self._offset - HEAD_BYTES)
        handle.seek(start)
        return hashlib.sha256(handle.read(self._offset - start)).hexdigest()

    def _poll(self, matches: list[dict[str, Any]], boundary: str = "", stale: bool = False) -> tuple[bool, int, str]:
        if not stat.S_ISREG(os.stat(self.path).st_mode):
            raise OSError("not a regular log file")
        with open(self.path, "rb") as handle:
            info = os.fstat(handle.fileno())
            identity = (info.st_dev, info.st_ino) if info.st_ino else None
            gap = self._replaced(handle, info, identity) or bool(boundary and self._boundary(handle) != boundary)
            if gap:
                self._offset, self._skipping, self._head = 0, False, (0, "")
                self._archive_end = 0
            if stale:
                self._archive_end = info.st_size
            self._identity = identity
            self._remember_head(handle, info.st_size)
            budget = min(info.st_size - self._offset, CHUNK_BYTES if self._batch_limit else MAX_POLL_BYTES)
            while budget > 0:
                handle.seek(self._offset)
                data = handle.read(min(CHUNK_BYTES, budget))
                if not data:
                    break
                budget -= len(data)
                used = self._consume(data, matches)
                self._offset += used
                if self._batch_limit and len(matches) >= self._batch_limit:
                    break
                if not used:
                    break  # Only an unfinished line is left.
            return gap, info.st_size, self._boundary(handle)

    def _consume(self, data: bytes, matches: list[dict[str, Any]]) -> int:
        """Handle the complete lines in ``data`` and return how many bytes are done with."""
        start = 0
        while True:
            end = data.find(b"\n", start)
            if end < 0:
                break
            line, start = data[start:end], end + 1
            if self._skipping:
                self._skipping = False
            else:
                self._match(line, matches)
                if self._archive_end and self._offset + start <= self._archive_end:
                    self._archived += len(matches)
                    matches.clear()
                if self._batch_limit and len(matches) >= self._batch_limit:
                    return start
        if len(data) - start > self.max_line:
            # An over-long line that has not ended: look at its beginning once, skip the rest.
            if not self._skipping:
                self._match(data[start:], matches)
                if self._archive_end and self._offset + len(data) <= self._archive_end:
                    self._archived += len(matches)
                    matches.clear()
            self._skipping = True
            start = len(data)
        return start

    def _match(self, line: bytes, matches: list[dict[str, Any]]) -> None:
        text = line[:self.max_line].decode("utf-8", "replace").rstrip("\r")
        found = self._regex.search(text)
        if not found:
            return
        groups = found.groupdict()
        ip = clean_ip(groups.get("ip") or "")
        if not ip:
            return
        record: dict[str, Any] = {k: v for k, v in groups.items() if v is not None}
        user = groups.get("user") or ""
        record.update(ip=ip, user="" if user == "-" else user, source=self.source, path=str(self.path),
                      line=text[:512])
        matches.append(record)


def _networks(entries: Iterable[Any]) -> list[Any]:
    networks = []
    for entry in entries or []:
        try:
            networks.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        except ValueError:
            continue
    return networks


def _ignored(ip: str, networks: list[Any]) -> bool:
    address = ipaddress.ip_address(ip)
    return any(network.version == address.version and address in network for network in networks)


def feed(engine: Any, matches: Iterable[Mapping[str, Any]]) -> list[str]:
    """Report each match to the engine. Returns the stage of its ``ip:`` principal, one entry per match.

    A match without a usable address, or from an ignored address, is not
    reported and yields ``"normal"``.
    """
    ignored = _networks((engine.config.get("sensors") or {}).get("ignore_ips", []))
    stages: list[str] = []
    for match in matches:
        ip = clean_ip(match.get("ip", ""))
        if not ip or _ignored(ip, ignored):
            stages.append("normal")
            continue
        fields = {"ip": ip, "user": str(match.get("user") or ""), "source": str(match.get("source") or ""),
                  "log": str(match.get("path") or ""), "line": str(match.get("line") or "")}
        decision = engine.evaluate(host_event("auth_failure", f"ip:{ip}", fields))
        stages.append(decision.stage)
    return stages
