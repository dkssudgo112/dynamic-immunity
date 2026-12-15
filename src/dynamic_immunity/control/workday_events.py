"""Normalize only operator-pseudonymized, minimal fields of archived events."""

from __future__ import annotations

from collections import defaultdict
from hashlib import sha256
from itertools import groupby
from pathlib import Path

from .model import HEX, exact, parse, require
from .workday import FIELDS

DAY = 86400
KEYS = ("scope", "at", "id", "actor", "host", "kind")
EXTRA = {
    "login": (),
    "connect": (),
    "write": (),
    "external": ("bytes", "attachment"),
    "site": ("site",),
    "presence": (),
}
MAX_EVENTS = 3000000
MAX_BATCH = 200000
MAX_ACTORS = 20000
MAX_SITES = 5000000


def alias(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def records(path, now):
    with Path(path).open("rb") as f:
        count = 0
        while raw := f.readline(2049):
            count += 1
            require(count <= MAX_EVENTS)
            row = parse(raw, 2048)
            require(
                type(row) is dict
                and type(row.get("kind")) is str
                and row["kind"] in EXTRA
            )
            exact(row, (*KEYS, *EXTRA[row["kind"]]))
            require(type(row["at"]) is int and 0 <= row["at"] // DAY < int(now // DAY))
            require(all(alias(row[k]) for k in ("scope", "actor", "host", "id")))
            if row["kind"] == "site":
                require(alias(row["site"]))
            if row["kind"] == "external":
                require(
                    type(row["bytes"]) is int
                    and 0 <= row["bytes"] < 2**32
                    and type(row["attachment"]) is bool
                )
            yield row


def link(scope, actor, item):
    # Fixed-length, scoped pseudonyms. Do not store device or site aliases.
    return sha256((scope + actor + item).encode("ascii")).digest()


def summarize(day, batch, db, scope):
    actors = defaultdict(lambda: [0] * len(FIELDS))
    actions = defaultdict(list)
    machines = defaultdict(set)
    seen = set()
    last_login = set()
    db.execute("DELETE FROM machines WHERE last<?", (day - 60,))
    for row in batch:
        if not scope:
            scope = row["scope"]
        require(
            scope == row["scope"] and row["id"] not in seen and len(seen) < MAX_BATCH
        )
        seen.add(row["id"])
        user = row["actor"]
        host = row["host"]
        machines[user].add(host)
        second = row["at"] % DAY
        outside = second < 7 * 3600 or second >= 19 * 3600
        kind = row["kind"]
        x = actors[user]
        require(len(actors) <= MAX_ACTORS)
        if kind == "site":
            added = db.execute(
                "INSERT OR IGNORE INTO domains VALUES(?)",
                (link(scope, user, row["site"]),),
            ).rowcount
            x[11] += added
        elif kind != "presence":
            actions[user, host].append((second, kind))
            if kind == "login":
                x[0] += 1
                x[1] += outside
                key = link(scope, user, host)
                x[3] += (
                    db.execute("SELECT 1 FROM machines WHERE key=?", (key,)).fetchone()
                    is None
                )
                last_login.add(key)
            if kind == "connect":
                x[4] += 1
                x[5] += outside
            if kind == "write":
                x[6] += 1
                x[7] += outside
            if kind == "external":
                x[8] += 1
                x[9] += row["attachment"]
                x[10] += (row["bytes"] + 1023) // 1024
    require(db.execute("SELECT count(*) FROM domains").fetchone()[0] <= MAX_SITES)
    for (user, _), events in actions.items():
        prior = {}
        x = actors[user]
        for second, group in groupby(sorted(events), key=lambda e: e[0]):
            kinds = [kind for _, kind in group]
            for kind in kinds:
                if kind == "connect":
                    x[12] += prior.get("login", -3601) >= second - 3600
                    x[14] += prior.get("outside", -3601) >= second - 3600
                if kind == "write":
                    x[13] += prior.get("connect", -3601) >= second - 3600
                if kind == "external":
                    x[15] += prior.get("write", -3601) >= second - 3600
            for kind in kinds:
                prior[kind] = second
                if kind == "login" and (second < 7 * 3600 or second >= 19 * 3600):
                    prior["outside"] = second
    for user, x in actors.items():
        x[2] = len(machines[user])
    db.executemany(
        "INSERT OR REPLACE INTO machines VALUES(?,?)", ((k, day) for k in last_login)
    )
    return (
        scope,
        {u: tuple(min(65535, n) for n in x) for u, x in actors.items()},
        len(seen),
    )
