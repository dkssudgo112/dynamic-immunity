"""Optional signed handoff of pseudonymous libvirt intents. A callback is never an outcome label."""
from __future__ import annotations

from . import adapters
from .model import HEX, WINDOW, canonical, exact, parse, require

LIMIT = 4096
PAGE = 128


def setup(store):
    store._run("""CREATE TABLE IF NOT EXISTS guest_feedback(
        id TEXT PRIMARY KEY, ref TEXT NOT NULL, ts INTEGER NOT NULL, frame BLOB NOT NULL)""")


def queue(store, ref, frame):
    event = frame["event"]
    if store._all("SELECT COUNT(*) AS n FROM guest_feedback")[0]["n"] >= LIMIT:
        store.put("guest_lost", store.get("guest_lost", 0) + 1)
        return
    store._run("INSERT OR IGNORE INTO guest_feedback VALUES(?,?,?,?)",
               (event["id"], ref, event["time"], canonical(frame)))


def confirm(store, ids):
    require(isinstance(ids, list) and len(ids) <= PAGE and all(HEX.fullmatch(s) for s in ids))
    for key in ids:
        store._run("DELETE FROM guest_feedback WHERE id=?", (key,))


def receipt(store, assigned, routes, now):
    aged = store._run("DELETE FROM guest_feedback WHERE ts<=?", (now - WINDOW,)).rowcount
    if aged:
        store.put("guest_lost", store.get("guest_lost", 0) + aged)
    rows = store._all("SELECT ref,frame FROM guest_feedback ORDER BY rowid")
    items = []
    for row in rows:
        ref = row["ref"]
        if ref not in assigned:
            continue
        key, (channel, _, _, until) = assigned[ref]
        if until > now and routes[channel].get("hypervisor", {}).get("share_attempts"):
            items.append([key, ref, parse(row["frame"])])
            if len(items) == PAGE:
                break
    return {"items": items, "queued": len(rows), "lost": store.get("guest_lost", 0)}


def collect(engine, proof, eligible, owners, forward, grant, now):
    """Recheck the source MAC, membership generation and asset identifier before signing for central."""
    from ..onboarding.inventory import append_frames
    packet = proof["guest_feedback"]
    exact(packet, ("items", "queued", "lost"))
    items = packet["items"]
    require(isinstance(items, list) and len(items) <= PAGE)
    require(type(packet["queued"]) is int and len(items) <= packet["queued"] <= LIMIT)
    require(type(packet["lost"]) is int and packet["lost"] >= 0)
    verified, ack = [], []
    identity = dict(grant, identity_env=forward["identity_env"])
    for key, ref, frame in items:
        if key not in eligible or ref != eligible[key][1]:
            continue
        channel, _, since, _ = eligible[key]
        cfg = owners[key].cfg
        require(cfg["kind"] == "libvirt" and cfg["roster"]["hook"]["share_attempts"] is True)
        event = adapters.verify(grant, frame, None)
        require(event["source"] == channel and event["actor"] and not event["session"])
        expected = adapters.identities_for(identity, grant["sources"][channel], {"actor": None, "session": None}, ref)
        require(expected["asset"] == event["asset"] and event["id"] not in ack)
        require(event["time"] <= now and event["time"] >= since)
        if event["time"] <= now - WINDOW:
            continue
        ack.append(event["id"])
        verified.append(event)
    slot = "guest_sent_" + grant["audience"]
    recent = {k: v for k, v in engine.store.get(slot, {}).items() if v > now - WINDOW}
    frames = [adapters.seal(forward, e) for e in verified if e["id"] not in recent]
    if frames:
        append_frames(engine, forward, frames)
        recent.update({e["id"]: e["time"] for e in verified})
        engine.store.put(slot, dict(list(recent.items())[-LIMIT:]))
    return ack, {"emitted": len(frames), "pending": packet["queued"] - len(ack), "lost": packet["lost"]}
