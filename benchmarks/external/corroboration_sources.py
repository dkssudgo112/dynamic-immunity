"""Fixed hourly review traces with an evaluator-only join to subsequent event outcomes."""
from __future__ import annotations

from array import array
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from functools import lru_cache
from hashlib import sha256
from io import TextIOWrapper
from itertools import groupby
from operator import itemgetter
from pathlib import Path
from zipfile import ZipFile
import csv
import json

from dynamic_immunity.control.model import require, digest
from dynamic_immunity.immune.corroboration import Example, Witness
from dynamic_immunity.immune.hourly import HOUR
from event_transfer import ordered, past, verified
from hourly_sources import payments
from hourly_study import Recording, evaluate

INPUTS = Path(__file__).with_name("corroboration_inputs.json")


@dataclass
class Trace:
    key: str
    events: int
    labels: list
    picks: dict
    warnings: dict
    first: dict
    cases: list
    pending: int


def collect(key, rows, train=False, *, witness=Witness):
    peers = array("I", [0])
    actions = array("I", [0])
    peer_ids, verbs = {}, {None: 0}

    def stream():
        for t, a, b, c, y in rows:
            peers.append(peer_ids.setdefault(b, len(peer_ids)))
            actions.append(verbs.setdefault(c, len(verbs)))
            yield t, a, b, c, y

    r = Recording(key, stream(), train=train)
    return trace(key, r, peers, actions, train, witness=witness)


def trace(key, r, peers, actions, train=False, *, witness=Witness):
    base = evaluate([r], [])
    watched = witness(missing=0)
    first = {}
    grades = {}
    for (_, line), issued in base.picks.items():
        if r.labels[line] != 2:
            watched.submit(r.actor[line], peers[line], actions[line], line, str(line),
                           issued + HOUR, r.labels[line] == 1)
    cases, pending = [], 0
    end = r.stamp[-1]
    for i in range(1, len(r.labels)):
        t, a, b, c, y = r.stamp[i], r.actor[i], peers[i], actions[i], r.labels[i]
        protected = (key, i) in base.alerts
        if protected:
            grades[i] = y
            if y != 2:
                watched.submit(a, b, c, i, str(i), t + HOUR, y == 1, warning=True)
            if y == 1:
                first.setdefault(a, t)
        case = watched.observe(t, a, b, c, existing=protected)
        if case is not None:
            if train and t + HOUR >= end:
                pending += 1
            else:
                split = (r.stamp[1] + end) // 2
                cases.append(Example(key, i, a, t, case.ready, case.values, y, t >= split,
                                     witness is Witness or t + HOUR < split))
    require(len({x.line for x in cases}) == len(cases) and not {x.line for x in cases} & grades.keys())
    return Trace(key, len(r.labels) - 1, [r.labels.count(i) - int(i == 2) for i in range(3)],
                 {line: at for (_, line), at in base.picks.items()}, grades, first, cases, pending)


def development(directory, transactions, scratch, *, witness=Witness):
    traces = []
    for key, events in past(directory):
        traces.append(collect(key, ((r[0], r[1], r[2], r[3], r[-1]) for r in ordered(events, scratch)), True, witness=witness))
    traces.append(collect("payments", sorted(payments(transactions, True), key=itemgetter(0)), True, witness=witness))
    require(len(traces) == 18 and sum(len(r.picks) for r in traces) == 26_858)
    return traces


@lru_cache(maxsize=8192)
def seconds(value):
    dt = datetime.fromisoformat(value)
    require(dt.tzinfo is None and not dt.microsecond)
    return int(dt.replace(tzinfo=timezone.utc).timestamp())


def simulated(stream):
    reader = csv.reader(stream)
    header = next(reader)
    columns = [header.index(k) for k in ("TX_DATETIME", "CUSTOMER_ID", "TERMINAL_ID", "TX_FRAUD")]
    for row in reader:
        t, actor, peer, label = (row[idx] for idx in columns)
        require(actor.isdigit() and peer.isdigit() and label in ("0", "1"))
        yield seconds(t), int(actor), int(peer), None, int(label)


def dns(stream, verdict):
    reader = csv.reader(stream)
    header = next(reader)
    require(header[:6] == ["SourceIP", "DestinationIP", "SourcePort", "DestinationPort", "TimeStamp", "Duration"])
    for row in reader:
        require(len(row) == len(header))
        actor, peer, _, action, start, duration = row[:6]
        delta = Decimal(duration)
        require(delta.is_finite() and 0 <= delta < 10**7 and actor and peer and action.isdigit())
        # No DoH flag, label or path in tie ordering, even across class files.
        tag = sha256(json.dumps(row[:-1], separators=(",", ":")).encode()).digest()
        yield seconds(start) + int(delta), tag, actor, peer, int(action), verdict


def holdout(directory):
    inputs = json.loads(INPUTS.read_text(encoding="utf-8"))
    for name in ("sim.zip", "dns.zip"):
        path = directory / name
        info = inputs[name]
        verified(path, info)
        with ZipFile(path) as z:
            require(z.namelist() == info["members"])
            require(sum(x.file_size for x in z.infolist()) <= 650_000_000)
            if name == "sim.zip":
                with TextIOWrapper(z.open("Final Transactions.csv"), encoding="utf-8-sig", newline="") as f:
                    yield "sim", sorted(simulated(f), key=itemgetter(0))
                continue
            events = []
            for member in z.namelist():
                require(member.startswith(("benign-csvs/", "malic-csvs/")))
                with TextIOWrapper(z.open(member), encoding="utf-8-sig", newline="") as f:
                    events.extend(dns(f, int(member.startswith("malic-csvs/"))))
            events.sort(key=itemgetter(0, 1))
            for _, rows in groupby(events, itemgetter(0, 1)):
                require(len({row[-1] for row in rows}) == 1, "ambiguous label on duplicate flow")
            yield "dns", ((t, a, b, c, y) for t, _, a, b, c, y in events)

def network_regression(directory, scratch, *, witness=Witness):
    """Rejoin the original protected schedule. Only the extra evidence knows which code was absent."""
    from tempfile import TemporaryDirectory
    from webids_sources import ROW, entries, prepare
    from webids_hourly import reconstruct

    with TemporaryDirectory(dir=scratch) as folder:
        path = Path(folder) / "webids.bin"
        meta = prepare(directory, path, scratch)
        series = reconstruct(path, meta)
        missing = meta["missing_code"]
        peers = array("I", [0])
        actions = array("I", [0])
        for _, _, peer, service, _ in entries(path, ROW):
            peers.append(peer)
            actions.append(0 if service == missing else service + 1)
        result = trace("webids", series, peers, actions, witness=witness)
        original = json.loads((INPUTS.parents[1] / "results" / "hourly-webids.json").read_text(encoding="utf-8"))
        expected = original["report"]["results"]["multi"]
        require(digest(sorted(("webids", line, at) for line, at in result.picks.items())) == expected["picks"])
        require(digest(sorted(("webids", line) for line in result.warnings)) == expected["warnings"])
        return result
