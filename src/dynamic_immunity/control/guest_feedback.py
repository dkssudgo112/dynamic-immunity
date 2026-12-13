"""Independent queues for optional, signed hypervisor requests and broker-confirmed tunnel openings."""
from __future__ import annotations

from . import adapters
from .model import HEX, WINDOW, canonical, exact, parse, require

LIMIT = 4096
PAGE = 128


def _slots(desktop):
    return ("desktop_feedback", "desktop_lost") if desktop else ("guest_feedback", "guest_lost")


def setup(store, *, desktop=False):
    table, _ = _slots(desktop)
    store._run(f"""CREATE TABLE IF NOT EXISTS {table}(
        id TEXT PRIMARY KEY, ref TEXT NOT NULL, ts INTEGER NOT NULL, frame BLOB NOT NULL)""")


def queue(store, ref, frame, *, desktop=False):
    table, lost = _slots(desktop)
    event = frame["event"]
    if store._all(f"SELECT COUNT(*) AS n FROM {table}")[0]["n"] >= LIMIT:
        store.put(lost, store.get(lost, 0) + 1)
        return
    store._run(f"INSERT OR IGNORE INTO {table} VALUES(?,?,?,?)",
               (event["id"], ref, event["time"], canonical(frame)))


def confirm(store, ids, *, desktop=False):
    table, _ = _slots(desktop)
    require(isinstance(ids, list) and len(ids) <= PAGE and all(HEX.fullmatch(s) for s in ids))
    for key in ids:
        store._run(f"DELETE FROM {table} WHERE id=?", (key,))


def receipt(store, assigned, routes, now, *, desktop=False):
    table, lost = _slots(desktop)
    aged = store._run(f"DELETE FROM {table} WHERE ts<=?", (now - WINDOW,)).rowcount
    if aged:
        store.put(lost, store.get(lost, 0) + aged)
    rows = store._all(f"SELECT ref,frame FROM {table} ORDER BY rowid")
    items = []
    for row in rows:
        ref = row["ref"]
        if ref not in assigned:
            continue
        key, (channel, _, _, until) = assigned[ref]
        role, flag = ("broker", "share_sessions") if desktop else ("hypervisor", "share_attempts")
        if until > now and routes[channel].get(role, {}).get(flag):
            items.append([key, ref, parse(row["frame"])])
            if len(items) == PAGE:
                break
    return {"items": items, "queued": len(rows), "lost": store.get(lost, 0)}


def collect(engine, proof, eligible, owners, forward, grant, now, *, desktop=False):
    """Recheck the source MAC, membership generation and asset identifier before signing for central."""
    from ..onboarding.inventory import append_frames
    packet = proof[_slots(desktop)[0]]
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
        if desktop:
            require(cfg["kind"] == "guacamole" and cfg["broker"]["share_sessions"] is True)
        else:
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
    slot = ("desktop_sent_" if desktop else "guest_sent_") + grant["audience"]
    recent = {k: v for k, v in engine.store.get(slot, {}).items() if v > now - WINDOW}
    frames = [adapters.seal(forward, e) for e in verified if e["id"] not in recent]
    if frames:
        append_frames(engine, forward, frames)
        recent.update({e["id"]: e["time"] for e in verified})
        engine.store.put(slot, dict(list(recent.items())[-LIMIT:]))
    return ack, {"emitted": len(frames), "pending": packet["queued"] - len(ack), "lost": packet["lost"]}
