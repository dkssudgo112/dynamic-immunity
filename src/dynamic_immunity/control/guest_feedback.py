"""Independent queues for optional, signed hypervisor and gateway requests and broker-confirmed openings."""
from __future__ import annotations

from . import adapters
from .model import HEX, WINDOW, canonical, exact, parse, require

LIMIT = 4096
PAGE = 128


FEEDS = {
    "guest": ("hypervisor", "share_attempts"),
    "desktop": ("broker", "share_sessions"),
    "mesh": ("gateway", "share_attempts"),
    "stream": ("stream", "share_attempts"),
}


def _slots(product):
    require(product in FEEDS)
    return product+"_feedback", product+"_lost"


def setup(store, *, product="guest"):
    table, _ = _slots(product)
    store._run(f"""CREATE TABLE IF NOT EXISTS {table}(
        id TEXT PRIMARY KEY, ref TEXT NOT NULL, ts INTEGER NOT NULL, frame BLOB NOT NULL)""")


def queue(store, ref, frame, *, product="guest"):
    table, lost = _slots(product)
    event = frame["event"]
    if store._all(f"SELECT COUNT(*) AS n FROM {table}")[0]["n"] >= LIMIT:
        store.put(lost, store.get(lost, 0) + 1)
        return
    store._run(f"INSERT OR IGNORE INTO {table} VALUES(?,?,?,?)",
               (event["id"], ref, event["time"], canonical(frame)))


def confirm(store, ids, *, product="guest"):
    table, _ = _slots(product)
    require(isinstance(ids, list) and len(ids) <= PAGE and all(HEX.fullmatch(s) for s in ids))
    for key in ids:
        store._run(f"DELETE FROM {table} WHERE id=?", (key,))


def receipt(store, assigned, routes, now, *, product="guest"):
    table, lost = _slots(product)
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
        role, flag = FEEDS[product]
        if until > now and routes[channel].get(role, {}).get(flag):
            items.append([key, ref, parse(row["frame"])])
            if len(items) == PAGE:
                break
    return {"items": items, "queued": len(rows), "lost": store.get(lost, 0)}


def collect(engine, proof, eligible, owners, forward, grant, now, *, product="guest"):
    """Recheck the source MAC, membership generation and asset identifier before signing for central."""
    from ..onboarding.inventory import append_frames
    packet = proof[_slots(product)[0]]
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
        if product == "stream":
            require(cfg["kind"] == "stream" and cfg["access"]["share_attempts"] is True)
        elif product == "mesh":
            require(cfg["kind"] == "envoy" and cfg["mesh"]["share_attempts"] is True)
        elif product == "desktop":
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
    slot = product + "_sent_" + grant["audience"]
    recent = {k: v for k, v in engine.store.get(slot, {}).items() if v > now - WINDOW}
    frames = [adapters.seal(forward, e) for e in verified if e["id"] not in recent]
    if frames:
        append_frames(engine, forward, frames)
        recent.update({e["id"]: e["time"] for e in verified})
        engine.store.put(slot, dict(list(recent.items())[-LIMIT:]))
    return ack, {"emitted": len(frames), "pending": packet["queued"] - len(ack), "lost": packet["lost"]}
