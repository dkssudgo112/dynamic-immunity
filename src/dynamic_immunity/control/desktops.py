"""Bind a broker's authorization and opening receipt to one connection generation, actor and revision."""
from __future__ import annotations

import base64

from . import adapters, guest_feedback, stream
from .model import HEX, WINDOW, digest, exact, require

TARGET = "vdi.connect"
LIMIT = 4096


def setup(store):
    store._run("""CREATE TABLE IF NOT EXISTS desktop_admissions(
        token TEXT PRIMARY KEY, binding TEXT NOT NULL, deadline REAL NOT NULL, opened INTEGER NOT NULL)""")
    store._run("""CREATE TABLE IF NOT EXISTS desktop_openings(
        member TEXT, revision INTEGER, last_at INTEGER, total INTEGER, PRIMARY KEY(member,revision))""")


def report(site, assigned, revision, now):
    store = site.store
    store._run("DELETE FROM desktop_admissions WHERE deadline<=?", (now,))
    store._run("DELETE FROM desktop_openings WHERE last_at<=?", (now-WINDOW,))
    active = {}
    for row in store._all("SELECT * FROM desktop_openings WHERE revision=?", (revision,)):
        ref = row["member"]
        if ref in assigned and assigned[ref][1][3] > now:
            active[assigned[ref][0]] = [ref, row["last_at"], row["total"]]
    return active


def handle(gate, request, fingerprint):
    exact(request, ("tenant", "node", "channel", "nonce", "binding", "member", "actor", "phase"))
    channel, member = request["channel"], request["member"]
    route = gate.opts["routes"][channel]
    broker = route["broker"]
    require(fingerprint == broker["cert_sha256"] and request["binding"] == route["binding"])
    require(HEX.fullmatch(member) and request["phase"] in ("check", "opened"))
    site, store = gate.site, gate.site.store
    require(TARGET in site.active["targets"])
    ref, _, until = gate._entry(request, member)
    encoded = request["actor"].encode("ascii")
    require(0 < len(encoded) <= 1366)
    raw = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
    require(base64.urlsafe_b64encode(raw).rstrip(b"=") == encoded)
    actor = raw.decode("utf-8")
    require(actor and actor.strip() == actor and actor.isprintable() and len(actor) <= 256)
    now, revision = site.clock(), site.active["revision"]
    token = digest([channel, request["nonce"]])
    scope = digest([fingerprint, request["binding"], ref, actor, revision])
    identity = {"actor": actor, "session": None}
    if request["phase"] == "check":
        store._run("DELETE FROM desktop_admissions WHERE deadline<=?", (now,))
        require(not store._all("SELECT 1 FROM desktop_admissions WHERE token=?", (token,)))
        result = gate._record(channel, ref, TARGET, identity)
        if result["decision"] == "pass":
            require(store._all("SELECT COUNT(*) AS n FROM desktop_admissions")[0]["n"] < LIMIT)
            store._run("INSERT INTO desktop_admissions VALUES(?,?,?,0)", (token, scope, min(until, now+15)))
        return result
    # Consume a recent pass exactly once. Recheck containment before the tunnel reaches the browser.
    require(store._run("""UPDATE desktop_admissions SET opened=1
                       WHERE token=? AND binding=? AND deadline>? AND opened=0""", (token, scope, now)).rowcount == 1)
    ids = adapters.identities_for(site.cfg, gate.channels[channel], identity, ref)
    if site._decide(TARGET, ids, None)["decision"] != "pass":
        return {"decision": "deny", "revision": revision}
    data = {"event": "connected", "time": int(now), "actor": actor, "id": request["nonce"]}
    event = adapters.normalize(site.cfg, channel, data, member=ref)
    frame = adapters.seal(site.cfg, event)
    require(stream.accept(store, site.cfg, [frame], now)["accepted"] == 1)
    if broker["share_sessions"]:
        guest_feedback.queue(store, ref, frame, product="desktop")
    gate._drain()
    store._run("""INSERT INTO desktop_openings VALUES(?,?,?,1)
        ON CONFLICT(member,revision) DO UPDATE SET last_at=excluded.last_at,total=total+1""",
               (ref, revision, int(now)))
    return {"decision": "recorded", "revision": revision}
