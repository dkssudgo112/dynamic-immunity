"""Bounded local audit readers. Only timestamp, a configured class and a keyed record ID leave this module."""
from __future__ import annotations

import re
import subprocess
import sys
import threading
from xml.etree import ElementTree

from ..control import adapters
from ..control.model import FUTURE, WINDOW, mac, name, parse, require

PLATFORMS = ("windows", "linux", "macos")
MAX_RECORDS = 512
MAX_BYTES = 8 * 1024 * 1024
OVERLAP = 10
LABEL = re.compile(r"[a-z][a-z0-9_-]{0,30}")
TOKEN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
PROVIDER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.() -]{0,126}[A-Za-z0-9_.)-]|[A-Za-z0-9]")
CHANNEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,63})?")
UNSAFE = (ValueError, TypeError, KeyError, OverflowError, OSError, IndexError, RecursionError,
          AttributeError, subprocess.SubprocessError)


def platform():
    return {"win32": "windows", "linux": "linux", "darwin": "macos"}[sys.platform]


def validate(streams):
    require(isinstance(streams, dict) and 1 <= len(streams) <= 24)
    seen = set()
    for label, source in streams.items():
        require(LABEL.fullmatch(name(label)) and isinstance(source, dict))
        kind = source["os"]
        require(kind in PLATFORMS)
        if kind == "windows":
            require(set(source) <= {"os", "channel", "provider", "event_ids"} and CHANNEL.fullmatch(source["channel"]))
            if "provider" in source:
                require(PROVIDER.fullmatch(source["provider"]))
            codes = source.get("event_ids", [])
            require(isinstance(codes, list) and len(codes) <= 128 and len(set(codes)) == len(codes))
            require(not codes or "provider" in source, "pin a Windows provider before exporting event IDs")
            require(all(type(v) is int and 0 <= v <= 65535 for v in codes))
            ref = (kind, source["channel"].lower(), source.get("provider", "").lower())
        elif kind == "linux":
            require(set(source) in ({"os", "unit"}, {"os", "identifier"}))
            if "unit" in source:
                require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,120}\.service", source["unit"]))
            else:
                require(TOKEN.fullmatch(source["identifier"]))
            ref = (kind, source.get("unit"), source.get("identifier"))
        else:
            require(set(source) <= {"os", "subsystem", "category"} and TOKEN.fullmatch(source["subsystem"]))
            if "category" in source:
                require(TOKEN.fullmatch(source["category"]))
            ref = (kind, source["subsystem"], source.get("category"))
        require(ref not in seen, "duplicate host input")
        seen.add(ref)
    return streams


def _local(argv):
    """No shell, no remote endpoint, no user configuration or inherited product credentials."""
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC", "SYSTEMD_COLORS": "0"}
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          cwd="/", env=env) as proc:
        timer = threading.Timer(12, proc.kill)
        timer.daemon = True
        timer.start()
        try:
            raw = proc.stdout.read(MAX_BYTES + 1)
            require(len(raw) <= MAX_BYTES and proc.wait(timeout=2) == 0, "host log query unavailable")
            return raw.splitlines()
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()


def _linux(source, now, limit, since):
    cmd = ["/usr/bin/journalctl", "--no-pager", "--output=json", "--output-fields=PRIORITY",
           "--since=@" + str(since), "--lines=" + str(limit + 1)]
    if "unit" in source:
        cmd.extend(["--system", "_SYSTEMD_UNIT=" + source["unit"]])
    else:
        cmd.append("SYSLOG_IDENTIFIER=" + source["identifier"])
    for line in _local(cmd):
        row = parse(line)
        stamp, cursor = row["__REALTIME_TIMESTAMP"], row["__CURSOR"]
        require(re.fullmatch(r"[0-9]{15,18}", stamp) and isinstance(cursor, str) and 0 < len(cursor) <= 2048)
        priority = row.get("PRIORITY", "6")
        require(type(priority) is str and priority in tuple("01234567"))
        yield int(stamp) // 10**6, cursor, "error" if int(priority) <= 3 else "warning" if priority == "4" else "info"


def _macos(source, now, limit, since):
    predicate = 'subsystem == "' + source["subsystem"] + '"'
    if "category" in source:
        predicate += ' AND category == "' + source["category"] + '"'
    lines = _local(["/usr/bin/log", "show", "--style", "ndjson", "--no-pager", "--no-backtrace",
                    "--start", "@" + str(since), "--predicate", predicate])
    require(lines and parse(lines[-1]).get("finished"), "incomplete unified log listing")
    # Return the newest inputs first. A saturated read must be reported, not treated as complete coverage.
    for raw in reversed(lines[:-1]):
        row = parse(raw, 1024 * 1024)
        if row.get("eventType") != "logEvent":
            continue
        require(row["subsystem"] == source["subsystem"] and
                ("category" not in source or row["category"] == source["category"]))
        level = row["messageType"]
        ref = [row["bootUUID"], row["machTimestamp"], row["processID"], row["threadID"]]
        yield adapters._time(row["timestamp"]), ref, "error" if level in ("Error", "Fault") else "info"


def _windows_xml(source, data):
    require(len(data) <= 512 * 1024 and "<!" not in data)
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError as exc:
        raise ValueError("invalid event") from exc
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    require(root.tag == ns+"Event")
    system, = root.findall(ns+"System")
    def unique(field):
        node, = system.findall(ns+field)
        return node
    provider = unique("Provider").attrib["Name"]
    require("provider" not in source or provider.casefold() == source["provider"].casefold())
    require(source["channel"] == "ForwardedEvents" or
            unique("Channel").text.casefold() == source["channel"].casefold())
    at = unique("TimeCreated").attrib["SystemTime"]
    require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z", at))
    event, record, level = (int(unique(f).text) for f in ("EventID", "EventRecordID", "Level"))
    require(0 <= event <= 65535 and 0 < record < 2**64 and 0 <= level <= 255)
    code = "error" if level in (1, 2) else "warning" if level == 3 else "info"
    if event in source.get("event_ids", []):
        code = "id-" + str(event)
    return adapters._time(at.split(".")[0][:19] + "Z"), [at, record, provider, event], code


def _windows(source, now, limit, since):
    """Read the local channel using wevtapi. Don't render or format event messages."""
    import ctypes
    from ctypes import wintypes

    api = ctypes.WinDLL("wevtapi.dll", use_last_error=True, winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    handle, dword = wintypes.HANDLE, wintypes.DWORD
    def function(symbol, result, *args):
        fn = getattr(api, symbol)
        fn.argtypes = args
        fn.restype = result
        return fn
    query = function("EvtQuery", handle, handle, wintypes.LPCWSTR, wintypes.LPCWSTR, dword)
    next_event = function("EvtNext", wintypes.BOOL, handle, dword, ctypes.POINTER(handle),
                          dword, dword, ctypes.POINTER(dword))
    render = function("EvtRender", wintypes.BOOL, handle, handle, dword, dword, wintypes.LPVOID,
                      ctypes.POINTER(dword), ctypes.POINTER(dword))
    close = function("EvtClose", wintypes.BOOL, handle)
    clause = f"TimeCreated[timediff(@SystemTime) <= {max(1, now - since) * 1000}]"
    if "provider" in source:
        clause += " and Provider[@Name='" + source["provider"] + "']"
    session = query(None, source["channel"], "*[System[" + clause + "]]", 0x201)
    require(session, "event channel unavailable")
    try:
        for _ in range(limit + 1):
            event, count = handle(), dword()
            if not next_event(session, 1, ctypes.byref(event), 2000, 0, ctypes.byref(count)):
                require(ctypes.get_last_error() == 259, "incomplete event channel listing")
                return
            try:
                needed, properties = dword(), dword()
                require(count.value == 1 and event)
                require(not render(None, event, 1, 0, None, ctypes.byref(needed), ctypes.byref(properties)))
                require(ctypes.get_last_error() == 122 and 0 < needed.value <= 1024 * 1024 and not needed.value % 2)
                buffer = ctypes.create_unicode_buffer(needed.value // 2)
                require(render(None, event, 1, ctypes.sizeof(buffer), buffer, ctypes.byref(needed),
                               ctypes.byref(properties)))
                yield _windows_xml(source, buffer.value)
            finally:
                close(event)
    finally:
        close(session)


def collect(streams, key, now, previous, *, local=None):
    """Keep a bounded overlap window. The caller commits only acknowledged record fingerprints."""
    kind = local or platform()
    eligible = {k: v for k, v in validate(streams).items() if v["os"] == kind}
    require(eligible, "no enabled log inputs for this operating system")
    read = {"windows": _windows, "macos": _macos, "linux": _linux}[kind]
    limit = MAX_RECORDS // len(eligible)
    channels, seen = {}, {}
    for alias, source in eligible.items():
        prior = previous.get(alias, {})
        through = prior.get("through", now - WINDOW)
        since = max(now - WINDOW, min(now, through) - OVERLAP)
        recent = {k: t for k, t in prior.get("seen", {}).items() if t >= since}
        events = []
        status = "ready"
        try:
            for count, (at, ref, code) in enumerate(read(source, now, limit, since)):
                require(type(at) is int and 0 < at <= now + FUTURE)
                if count >= limit:
                    status = "gap"
                    break
                if at <= now-WINDOW:
                    continue
                tag = mac(key, [alias, source, ref])
                if tag not in recent:
                    events.append({"time": at, "id": tag, "code": code})
                    recent[tag] = at
        except UNSAFE:
            status = "unavailable"
        if len(recent) > limit * 2:
            status = "gap" if status == "ready" else status
            recent = dict(sorted(recent.items(), key=lambda pair: pair[1])[-limit*2:])
        seen[alias] = {"through": through if status == "unavailable" else now, "seen": recent}
        channels[alias] = {"status": status, "events": sorted(events, key=lambda r: r["time"])}
    return channels, seen
