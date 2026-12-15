"""Opt-in closed-day replay. Single-scope private memory without a model or service connection."""

from __future__ import annotations

from collections import deque
from contextlib import closing
from hashlib import sha256
from itertools import groupby
from pathlib import Path

from .model import canonical, exact, parse, require
from .review_store import private_journal
from .workday import (
    CONTROLS,
    DATES,
    FIELDS,
    HORIZON,
    History,
    control,
    evaluators,
    order,
    supplement,
)
from .workday_events import DAY, alias, records, summarize

REVISION = "3e38153f77631f493bbea49c75f861ea842966965244fe9df61a80e9dbf14633"
APP = 0x44495744
MAX_HISTORY = 500000


def checksum(db, scope, day, budget):
    # Catch accidental truncation or edits. The journal still needs a trusted private directory.
    h = sha256(f"{REVISION}/{scope}/{day}".encode("ascii"))
    h.update(budget)
    for (key,) in db.execute("SELECT key FROM domains ORDER BY key"):
        require(type(key) is bytes and len(key) == 32)
        h.update(b"D" + key)
    for key, last in db.execute("SELECT key,last FROM machines ORDER BY key"):
        require(
            type(key) is bytes
            and len(key) == 32
            and type(last) is int
            and day - 60 <= last <= day
        )
        h.update(b"M" + key + str(last).encode("ascii"))
    for actor, t, raw, v in db.execute(
        "SELECT actor,day,raw,signal FROM days ORDER BY actor,day"
    ):
        require(alias(actor) and type(raw) is bytes and len(raw) == 2 * len(FIELDS))
        h.update(f"A{actor}/{t}/{v}/".encode("ascii") + raw)
    return h.hexdigest()


def trial():
    raw = (
        Path(__file__)
        .with_name("workday_trial.json")
        .read_bytes()
        .replace(b"\r\n", b"\n")
    )
    require(sha256(raw).hexdigest() == REVISION)
    p = parse(raw, 4096)
    exact(p, ("study", "anchor", "control", "name", "code"))
    require(p["anchor"] in CONTROLS and p["control"].removeprefix("plus_") in CONTROLS)
    return p, evaluators(p["code"])


def start(db):
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA secure_delete=ON")
    db.execute("BEGIN IMMEDIATE")
    mark = db.execute("PRAGMA application_id").fetchone()[0]
    history = History()
    if not mark:
        require(not db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone())
        db.execute(f"PRAGMA application_id={APP}")
        db.execute(
            "CREATE TABLE config(id INTEGER PRIMARY KEY,scope TEXT, revision TEXT,last INTEGER,proof TEXT,budget BLOB)"
        )
        db.execute("CREATE TABLE domains(key BLOB PRIMARY KEY) WITHOUT ROWID")
        db.execute(
            "CREATE TABLE machines(key BLOB PRIMARY KEY,last INTEGER) WITHOUT ROWID"
        )
        db.execute(
            "CREATE TABLE days(actor TEXT,day INTEGER,raw BLOB,signal INTEGER,PRIMARY KEY(actor,day)) WITHOUT ROWID"
        )
        return history, None
    require(mark == APP)
    row = db.execute(
        "SELECT scope,revision,last,proof,budget FROM config WHERE id=1"
    ).fetchone()
    require(
        row
        and alias(row[0])
        and row[1] == REVISION
        and type(row[2]) is int
        and row[2] >= 0
    )
    history.last = row[2]
    require(type(row[4]) is bytes and row[3] == checksum(db, row[0], row[2], row[4]))
    credit, tails = parse(row[4], 2048)
    require(
        type(credit) is int
        and 0 <= credit <= 25
        and type(tails) is list
        and len(tails) <= 29
    )
    history.allowance.last = history.last
    history.allowance.credit = credit
    previous = history.last - 29
    for t, score in tails:
        require(
            type(t) is int
            and previous < t <= history.last
            and type(score) is int
            and 0 <= score <= 1000000
        )
        history.allowance.history.append((t, score))
        previous = t
    for i, (user, t, raw, v) in enumerate(
        db.execute("SELECT actor,day,raw,signal FROM days ORDER BY actor,day")
    ):
        require(
            i < MAX_HISTORY
            and alias(user)
            and type(t) is int
            and history.last - HORIZON < t <= history.last
        )
        require(
            type(raw) is bytes
            and len(raw) == 2 * len(FIELDS)
            and type(v) is int
            and 0 <= v <= 1000000
        )
        x = tuple(
            int.from_bytes(raw[j : j + 2], "little") for j in range(0, len(raw), 2)
        )
        hist = history.memory.setdefault(user, deque(maxlen=DATES))
        require(len(hist) < DATES)
        hist.append((t, x, v))
    return history, row[0]


def save(db, history, scope):
    require(history.memory and sum(map(len, history.memory.values())) <= MAX_HISTORY)
    db.execute("DELETE FROM days")
    db.executemany(
        "INSERT INTO days VALUES(?,?,?,?)",
        (
            (k, t, b"".join(v.to_bytes(2, "little") for v in raw), observation)
            for k, hist in history.memory.items()
            for t, raw, observation in hist
            if t > history.last - HORIZON
        ),
    )
    budget = canonical([history.allowance.credit, history.allowance.history])
    db.execute(
        "INSERT OR REPLACE INTO config VALUES(1,?,?,?,?,?)",
        (
            scope,
            REVISION,
            history.last,
            checksum(db, scope, history.last, budget),
            budget,
        ),
    )
    db.execute("COMMIT")


def queues(t, profile, vectors, points):
    def sorted_control(k):
        return order(t, [control(k, r) for r in vectors])

    primary = sorted_control(profile["anchor"])
    control_name = profile["control"]
    other = sorted_control(control_name.removeprefix("plus_"))
    fixed = supplement(primary, other) if control_name.startswith("plus_") else other
    model = order(t, points)
    return {
        "control": fixed,
        "standalone": model,
        "supplement": supplement(primary, model),
    }


def evidence(actor, x):
    interesting = sorted(
        [i for i in range(len(FIELDS)) if x[i]],
        key=lambda j: (-x[16 + j], -x[32 + j], j),
    )[:3]
    return {
        "actor": actor,
        "past_dates": x[49],
        "active_channels": x[48],
        "observations": [
            {"name": FIELDS[j], "count": x[j], "rise_tenths": x[16 + j]}
            for j in interesting
        ],
    }


def review(path, now, *, folder=None, references=False, compare_load=False):
    profile, ops = trial()
    reports = deque(maxlen=90)
    days = events = 0
    with closing(private_journal(folder, "workday.sqlite3")) as db:
        history, scope = start(db)
        with closing(records(path, now)) as stream:
            for day, group in groupby(stream, key=lambda row: row["at"] // DAY):
                require(day > history.last)
                scope, counts, n = summarize(day, group, db, scope)
                ids, x, points = history.score(day, counts, ops)
                require(sum(map(len, history.memory.values())) <= MAX_HISTORY)
                chosen = queues(day, profile, x, points)
                record = {
                    "day": day,
                    "events": n,
                    "accounts": len(ids),
                    "reviews_per_method": len(chosen["control"]),
                    "accounts_with_history": sum(v[49] > 0 for v in x),
                    "shared_with_control": {
                        k: len(set(chosen["control"]) & set(v))
                        for k, v in chosen.items()
                        if k != "control"
                    },
                }
                plan = history.allowance.step(day, points)
                if compare_load:
                    record["allowance"] = plan
                    chosen["adaptive"] = order(day, points, plan["rows"])
                if references:
                    record["cases"] = {
                        k: [evidence(ids[i], x[i]) for i in q]
                        for k, q in chosen.items()
                    }
                reports.append(record)
                days += 1
                events += n
        require(days > 0)
        if folder is not None:
            save(db, history, scope)
    return {
        "mode": "offline_workday_comparison",
        "trial": profile["name"],
        "control": profile["control"],
        "days": days,
        "events": events,
        "recent": list(reports),
        "persisted": folder is not None,
        "policy_changed": False,
        "deployed": False,
    }
