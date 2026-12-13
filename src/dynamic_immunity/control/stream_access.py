"""Short-lived permissions for open streams. Only the local TLS listener may supply identities."""
from __future__ import annotations

import threading
import time
import weakref
from dataclasses import dataclass, field

from ..onboarding import catalogs, membership
from . import adapters, envoy, service
from .model import WINDOW, digest, require

MAX_SECONDS = 3
INTERVAL = 1
METRICS = ("opened", "active", "refused", "backend_errors", "rechecks", "revoked", "expired")


class Sessions:
    """Track in-flight grants as well as opened sessions. Never persist a raw peer identity."""

    def __init__(self):
        self._lock = threading.Lock()
        self._data = dict.fromkeys(METRICS, 0)
        self._backends = {}
        self._sessions = weakref.WeakKeyDictionary()

    def track(self, session):
        with self._lock:
            self._sessions[session] = None

    def attach(self, session, stop):
        with self._lock:
            require(session in self._sessions and not session.revoked.is_set())
            self._sessions[session] = stop

    def detach(self, session):
        with self._lock:
            self._sessions.pop(session, None)

    def revoke(self, subject):
        with self._lock:
            for session, stop in list(self._sessions.items()):
                if session.subject == subject:
                    session.revoked.set()
                    if stop:
                        stop()

    def add(self, key, amount=1):
        with self._lock:
            self._data[key] += amount

    def snapshot(self):
        with self._lock:
            return self._data.copy()

    def backend(self, session, at, *, opened):
        with self._lock:
            self._data["opened" if opened else "backend_errors"] += 1
            if len(self._backends) >= catalogs.MAX_MEMBERS and session.ref not in self._backends:
                self._backends.pop(next(iter(self._backends)))
            self._backends[session.ref] = (session.revision, int(at), opened)

    def confirmed(self, session, at):
        with self._lock:
            last = self._backends.get(session.ref)
            if last and last[0] == session.revision and last[2]:
                self._backends[session.ref] = (session.revision, int(at), True)

    def report(self, assigned, revision, now):
        with self._lock:
            for ref, (rev, at, _) in list(self._backends.items()):
                if rev != revision or ref not in assigned or not now-WINDOW < at <= now:
                    del self._backends[ref]
            return {assigned[ref][0]: [ref, at, opened] for ref, (_, at, opened) in self._backends.items()}


@dataclass(frozen=True, eq=False)
class Session:
    key: str
    ref: str
    channel: str
    actor: str
    started: int
    revision: int
    subject: str
    revoked: threading.Event = field(default_factory=threading.Event)


def _deadline(gate, slot):
    # Bound lifetime by all independently signed or observed freshness limits, even on worker stalls.
    deadline = min(gate.current["at"], slot["end"]) + membership.TTL
    if path := gate.site.cfg.get("health_path"):
        sample = service.read(path)
        require(sample["node"] == gate.node and sample["revision"] == slot["high"] and sample["ok"] is True)
        require(type(sample["at"]) is int and slot["start"] <= sample["at"] <= gate.site.clock())
        deadline = min(deadline, sample["at"] + 30)
    return deadline


def _limit(gate, deadline):
    start, wall = time.monotonic(), time.time()
    remaining = min(MAX_SECONDS, deadline - gate.site.clock())
    return start + remaining, wall + remaining


def directory(gate, group, actor, fingerprint):
    """An authenticated projection of this site's roster. A list read never creates access evidence."""
    with gate.transaction() as slot:
        access = gate.streams[group]
        plan = access["plan"]
        allowed = plan["readers"][fingerprint]
        require(envoy.TARGET in gate.site.active["targets"])
        channels = set()
        for channel in allowed:
            if not set(gate.opts["routes"][channel]["targets"]) <= set(gate.site.active["targets"]):
                continue
            try:
                envoy.verify_actor(actor, plan["clients"][channel])
            except ValueError:
                continue
            channels.add(channel)
        require(channels)
        now = gate.site.clock()
        until = _deadline(gate, slot)
        services = {}
        for key, alias in gate.current.get("stream_names", {}).items():
            channel, ref, since, end = gate.current["members"][key]
            if channel not in channels or not since <= now < end:
                continue
            require(catalogs.NAMESPACE.fullmatch(alias) and key == catalogs.identifier(gate.tenant, group, [alias]))
            ids = adapters.identities_for(gate.site.cfg, gate.channels[channel], {"actor": actor, "session": None}, ref)
            if gate.site._decide(envoy.TARGET, ids, None)["decision"] != "pass":
                continue
            mode = "postgresql" if "postgres_dir" in plan["channels"][channel] else "unix"
            services[alias] = [mode, ref]
            until = min(until, end)
        return {"binding": digest(access), "client": fingerprint, "until": until, "services": services}


def admit(gate, group, alias, actor, *, fingerprint=None, expected=None):
    require(catalogs.NAMESPACE.fullmatch(alias))
    key = catalogs.identifier(gate.tenant, group, [alias])
    with gate.transaction() as slot:
        access = gate.streams[group]
        channel, ref, since, until = gate.current["members"][key]
        route = gate.opts["routes"][channel]
        require(route["catalog"] == group and "stream" in route)
        require(set(route["targets"]) <= set(gate.site.active["targets"]))
        require(since <= gate.site.clock() < until)
        plan = access["plan"]
        envoy.verify_actor(actor, plan["clients"][channel])
        if "readers" in plan:
            require(channel in plan["readers"][fingerprint])
        if expected is not None:
            require(expected == ref and "readers" in plan, "the client directory has changed")
        result = envoy.record_attempt(gate, access, channel, ref, actor, product="stream")
        if result["decision"] != "pass":
            return None  # Commit the denied attempt and the independently learned containment decision.
        ids = adapters.identities_for(gate.site.cfg, gate.channels[channel], {"actor": actor, "session": None}, ref)
        session = Session(key, ref, channel, actor, int(gate.site.clock()), result["revision"], ids["actor"])
        gate.stream_stats.track(session)
        return session, _limit(gate, min(until, _deadline(gate, slot)))


def renew(gate, sessions, *, active=False):
    """One consistent view for a batch. Never grant across removal, replacement or role change."""
    grants = {}
    with gate.transaction() as slot:
        site, now = gate.site, gate.site.clock()
        deadline = _deadline(gate, slot)
        require(envoy.TARGET in site.active["targets"])
        observed = set()
        for session in sessions:
            entry = gate.current["members"].get(session.key)
            if (session.revoked.is_set() or not entry or entry[:2] != [session.channel, session.ref]
                    or not entry[2] <= now < entry[3] or session.revision != slot["high"]):
                continue
            # A sustained connection remains local evidence after the original correlation window.
            # It is neither another admission nor an additional sample shared with the central learner.
            if now - session.started >= 120:
                envoy.sample(gate, session.channel, session.ref, session.actor, share=False, product="stream")
            identity = {"actor": session.actor, "session": None}
            ids = adapters.identities_for(site.cfg, gate.channels[session.channel], identity, session.ref)
            if site._decide(envoy.TARGET, ids, None)["decision"] == "pass":
                grants[session] = _limit(gate, min(deadline, entry[3]))
                if active and session.ref not in observed:
                    # Keep a long-lived connection verifiable past WINDOW. Do not increment admission counts.
                    observed.add(session.ref)
                    site.store._run("""UPDATE managed_checks SET last_at=? WHERE member=? AND revision=?
                        AND target=? AND last_at<?""", (int(now), session.ref, session.revision, envoy.TARGET,
                                                       int(now)-envoy.SAMPLE_SECONDS))
    return grants
