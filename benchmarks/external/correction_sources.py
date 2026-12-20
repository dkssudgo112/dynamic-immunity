"""Record-isolated delayed feedback. Dates and proxy identities never become model inputs."""
from __future__ import annotations

import csv
from hashlib import sha256
from operator import itemgetter
from pathlib import Path
from zipfile import ZipFile

from dynamic_immunity.control.model import require
from dynamic_immunity.immune.normal_history import NormalWitness
from corroboration_sources import collect, development
from corroboration_replay import load
from event_transfer import verified
import normal_sources as original

INPUTS = Path(__file__).with_name("correction_inputs.json")


def groups(events, name, numbers, *, train=False):
    streams = {i: [] for i in numbers}
    for i, event in events:
        if i in streams:
            streams[i].append(event)
    for i in numbers:
        rows = streams.pop(i)
        rows.sort(key=itemgetter(0))
        yield collect(name + str(i), rows, train, witness=NormalWitness)


def cards(directory, *, train=False):
    path = directory / "transactions.tgz"
    verified(path, load(original.INPUTS)[path.name])
    years = dict(first_year=2010, last_year=2013) if train else dict(first_year=2014, last_year=2015)
    rows = ((row[1] % 8, row) for row in original.cards(path, years))
    return groups(rows, "history" if train else "future", range(6 if train else 8), train=train)


def develop(history, transactions, ibm, scratch):
    records = development(history, transactions, scratch, witness=NormalWitness)
    records.extend(cards(ibm, train=True))
    return records


def ieee(stream):
    rows = csv.reader(stream)
    fields = next(rows)
    keys = ("TransactionDT", "card1", "card2", "card3", "card5", "addr1",
            "P_emaildomain", "ProductCD", "isFraud")
    indices = [fields.index(k) for k in keys]
    for i, row in enumerate(rows, 1):
        require(len(row) == len(fields))
        t, *account, domain, action, grade = [row[k] for k in indices]
        require(grade in ("0", "1") and action and account[0])
        actor = "|".join(account)
        yield int(t), actor, domain or i, action, int(grade)


def bgl(stream):
    for line in stream:
        row = line.split(None, 9)
        require(len(row) >= 9 and row[1].isdigit())
        yield int(row[1]), row[3].decode("ascii"), row[7], row[6], int(row[0] != b"-")


def external(directory, name):
    require(name in ("bgl", "ieee"))
    path = directory / ("BGL.zip" if name == "bgl" else "train_transaction.csv")
    verified(path, load(INPUTS)[path.name])

    def stream():
        if name == "ieee":
            with path.open(encoding="utf-8-sig", newline="") as f:
                yield from ieee(f)
        else:
            with ZipFile(path) as z:
                require(z.getinfo("BGL.log").file_size == 743185031)
                with z.open("BGL.log") as f:
                    yield from bgl(f)

    identities, peers, actions = {}, {}, {}
    for t, actor, peer, action, grade in stream():
        if actor not in identities:
            identities[actor] = sha256(actor.encode()).digest()[0] % 8, len(identities)
        queue, user = identities[actor]
        yield queue, (t, user, peers.setdefault(peer, len(peers)), actions.setdefault(action, len(actions)), grade)


def transfer(directory, name):
    return list(groups(external(directory, name), name, range(8)))
