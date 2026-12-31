"""Who is at what, and what is done already: nobody pays a model for the same work twice.

No number limits how much work is done in a day. What keeps it from running away is that a piece of work has an identity:
the evidence it starts from. The same evidence is the same work, and its result is on record. Evidence that is similar but
not the same is new work, and is done.

    remember, covering    what was judged, by the traits of its evidence. An incident of which every trait was judged before
                          brings nothing new, whoever sent it
    alone                 work that somebody has in hand is left to them: another worker on this store, or the operator

What the parts of the system remember for themselves stays with them: a rule by its signature (``immune.lifecycle``), the
code by its content (``sources``), a weak spot by the means that were tried (``weak_spots``), a case by its service
(``lessons``).
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from typing import Any, Iterable, Iterator

SCHEMA = (
    "CREATE TABLE IF NOT EXISTS work_done (kind TEXT NOT NULL, trait TEXT NOT NULL, ref TEXT NOT NULL, ts REAL NOT NULL, "
    "PRIMARY KEY (kind, trait, ref))",
    "CREATE INDEX IF NOT EXISTS work_done_ts ON work_done (ts)",
)
KEPT = 90 * 86400.0         # as long as cases are remembered (``knowledge``)
LEASE = 180.0               # after which work is up for grabs again, unless whoever has it says otherwise
_NUMBER = re.compile(r"\d+")


def trait(*what: Any) -> str:
    return hashlib.sha256(json.dumps(what, sort_keys=True, default=str).encode("utf-8", "surrogateescape")).hexdigest()[:24]


def remember(engine: Any, kind: str, traits: Iterable[str], ref: str = "") -> None:
    now = engine.clock()
    with engine.store.atomic():
        for one in set(traits):
            engine.store._run("INSERT OR REPLACE INTO work_done (kind, trait, ref, ts) VALUES (?, ?, ?, ?)", (kind, one, ref, now))


def known(engine: Any, kind: str, traits: Iterable[str]) -> set[str]:
    """Which of these were seen before."""
    traits = list(set(traits))
    return {row["trait"] for start in range(0, len(traits), 500) for row in engine.store._all(
        "SELECT DISTINCT trait FROM work_done WHERE kind = ? AND trait IN (%s)" % ",".join("?" * len(traits[start:start + 500])),
        (kind, *traits[start:start + 500]))}


def covering(engine: Any, kind: str, traits: Iterable[str], limit: int = 20) -> list[str]:
    """The pieces of work that had every one of these traits, the latest first."""
    traits = list(set(traits))
    if not traits or len(traits) > 500:
        return []
    return [row["ref"] for row in engine.store._all(
        "SELECT ref FROM work_done WHERE kind = ? AND trait IN (%s) GROUP BY ref HAVING COUNT(*) = ? ORDER BY MAX(ts) DESC LIMIT ?"
        % ",".join("?" * len(traits)), (kind, *traits, len(traits), limit))]


def prune(engine: Any) -> None:
    engine.store._run("DELETE FROM work_done WHERE ts < ?", (engine.clock() - KEPT,))


@contextmanager
def alone(engine: Any, name: str) -> Iterator[bool]:
    """Whether this caller has the work for as long as the block runs. If not, somebody else is at it."""
    key, owner, store = "work:" + name, uuid.uuid4().hex, engine.store
    with store.atomic():
        store._run("UPDATE kv SET value = value WHERE key = ?", (key,))        # take the writer before reading
        held = store.get(key) or {}
        free = not held.get("owner") or held.get("until", 0) <= engine.clock()
        if free:
            store.put(key, {"owner": owner, "until": engine.clock() + LEASE})
    if not free:
        yield False
        return
    stop = threading.Event()

    def renew() -> None:
        while not stop.wait(LEASE / 3):
            try:
                if (store.get(key) or {}).get("owner") == owner:
                    store.put(key, {"owner": owner, "until": engine.clock() + LEASE})
            except sqlite3.Error:
                continue
    thread = threading.Thread(target=renew, name="immunity-work", daemon=True)
    thread.start()
    try:
        yield True
    finally:
        stop.set()
        thread.join()
        with store.atomic():
            if (store.get(key) or {}).get("owner") == owner:
                store.put(key, {})


def unread(incident: dict[str, Any], regrowth: int) -> bool:
    """Whether an incident holds enough that nobody has judged. After the first look that takes ``regrowth`` more events. A client
    that was found to attack is contained by then, so it is looked at again when it has done as much once more: 10, 20, 40."""
    enough = max(regrowth, incident["reviewed_events"]) if incident["verdict"] == "attack" else regrowth
    return incident["reviewed"] == 0 or incident["events"] - incident["reviewed_events"] >= enough


# ── what an incident consists of ──────────────────────────
def evidence(rows: list[dict[str, Any]], *, whose: str = "") -> set[str]:
    """The traits of recorded events.

    A request that reached the application counts by everything it said. Of one that was refused, the numbers are left out: the
    next try counts them up. With ``whose`` = "same", for a client that was found to attack already, a request that a rule on
    its content refused counts by the page and the rule, because one more try against the same rule is the same thing. For
    another client that would be wrong: whoever trips a rule with another text may be an ordinary person. Without ``whose``,
    all of it, for the record."""
    from .events import unusual_headers
    from .immune.unnoticed import arrived, respelled
    from .immune.verify import capability
    out = set()
    for row in rows:
        try:
            view = json.loads(row["payload"]).get("view", {})
        except (ValueError, AttributeError):
            view = {}
        rules = sorted(r for r in row["rules"] if not r.startswith(("observe:", "passed:", "stage.")))
        if row["surface"] != "server":
            out.add(trait(row["surface"], row["action"], rules, view))
            continue
        said = json.dumps([view.get("method"), view.get("target"), view.get("body"), respelled(row), unusual_headers(view), view.get("lines")], sort_keys=True, default=str)
        rough = trait("said", _NUMBER.sub("0", said))
        if arrived(row):
            out |= {trait("passed", said)} | (set() if whose else {rough})
        else:
            by_rule = {trait("refused", capability(view), rules)} if rules else set()
            out |= {rough} | by_rule if not whose else by_rule if whose == "same" and rules else {rough}
    return out
