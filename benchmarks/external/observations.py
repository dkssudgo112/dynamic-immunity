"""Replay GUIDE alerts with only alert-time information. No API calls or model dependencies."""

from __future__ import annotations

import json
import sys
from collections import defaultdict, deque
from itertools import groupby
from pathlib import Path

from guide import database

from dynamic_immunity.control.observation import LIMIT, context

PANELS = {
    "fit": ("Train", "org%5 IN (1,2,3)"),
    "dev": ("Train", "org%5=4"),
    "test": ("Test", "org%5=0"),
    "new": ("Test", "org%5!=0 AND org NOT IN (SELECT org FROM evidence_Train)"),
}


def source(db, part, where):
    # One row per original alert, with the same ambiguity filter as the earlier benchmark.
    # Features deliberately exclude remediation, action, verdict, case ID and alert text.
    return db.execute(
        f"""SELECT org,min(t) ts,alert,min(detector) detector,min(cat) cat,
        min(inc) inc,min(verdict) verdict,
        count(distinct account) FILTER(WHERE account!=?) AS accounts,
        min(account) FILTER(WHERE account!=?) AS principal,
        count(*) n,count(distinct typ) kinds,
        count(*) FILTER(WHERE typ='User'),count(*) FILTER(WHERE typ='Machine'),
        count(*) FILTER(WHERE typ IN ('MailMessage','MailCluster','Mailbox')),
        count(*) FILTER(WHERE typ='File'),count(*) FILTER(WHERE typ IN ('Ip','Url')),
        count(*) FILTER(WHERE typ='Process'),count(*) FILTER(WHERE typ IN ('CloudApplication','CloudLogonSession','CloudLogonRequest'))
        FROM evidence_{part} WHERE {where}
        GROUP BY org,alert
        HAVING count(distinct inc)=1 AND count(distinct verdict)=1 AND count(distinct detector)=1
        AND count(distinct t)=1 AND count(distinct cat)=1 ORDER BY org,ts,alert""",
        [missing(db)] * 2,
    )


def missing(db):
    return db.execute(
        "SELECT account FROM evidence_Train WHERE org%5 IN (1,2,3) GROUP BY account ORDER BY count(*) DESC LIMIT 1"
    ).fetchone()[0]


def batches(cursor):
    while batch := cursor.fetchmany(4096):
        yield from batch


def stream(cursor, *, timestamped=False):
    previous = None
    for (org, ts), group in groupby(batches(cursor), key=lambda r: r[:2]):
        if org != previous:
            previous = org
            cases = set()
            actors, sources = [defaultdict(lambda: deque(maxlen=LIMIT)) for _ in range(2)]
        pending = []
        for _, _, _, signal, cat, case, label, n, account, *shape in group:
            actor = account if n == 1 else None
            vector = context(ts, actor, signal, shape, actors.get(actor, ()), sources.get(signal, ()))
            row = (org, cat, signal, int(label == "TruePositive"), int(case not in cases), vector)
            yield (ts, *row) if timestamped else row
            cases.add(case)
            pending.append((actor, signal))
        for actor, signal in pending:
            if actor is not None:
                actors[actor].appendleft((ts, signal))
            sources[signal].appendleft((ts, actor))


def prepare(root):
    db = database(root)
    try:
        for panel, (part, where) in PANELS.items():
            count = 0
            with (root / (panel + ".rows")).open("w") as f:
                for row in stream(source(db, part, where)):
                    f.write(json.dumps(row, separators=(",", ":")) + "\n")
                    count += 1
            print(panel, count, flush=True)
    finally:
        db.close()


def load(root, panel):
    with (root / (panel + ".rows")).open() as f:
        for line in f:
            org, cat, signal, y, first, vector = json.loads(line)
            yield org, cat, signal, y, first, tuple(vector)


if __name__ == "__main__":
    prepare(Path(sys.argv[1]))
