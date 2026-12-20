"""Chronological and actor-disjoint replay of supplemental advisories."""
from __future__ import annotations

from collections import defaultdict
from hashlib import sha256
from itertools import islice
import json
from operator import itemgetter
from pathlib import Path
import re
from tarfile import open as archive

from dynamic_immunity.control.model import require
from dynamic_immunity.immune.episode_order import OrderWitness
from corroboration_sources import collect
from event_transfer import verified
import normal_sources as old

INPUTS = Path(__file__).with_name("order_inputs.json")
LINES = 6_000_000


def component(token):
    # Keep only component names, never message content, PID or the alert label.
    base = token.partition(b"[")[0].rstrip(b":")
    if b"[" not in token and not token.endswith(b":"):
        return None
    return base if re.fullmatch(rb"[a-zA-Z_][a-zA-Z0-9._/-]{0,63}", base) else None


def logs(path, count=LINES):
    queues, users, places, actions = defaultdict(list), {}, {}, {None: None}
    checksum = sha256()
    clock = []
    with archive(path, "r|gz") as src:
        item = src.next()
        require(item.isfile() and item.name == "Thunderbird.log" and item.size == 31_788_301_041)
        data = src.extractfile(item)
        n = 0
        for n, row in enumerate(islice(data, count), 1):
            checksum.update(row)
            fields = row.split(None, 9)
            if len(fields) < 8 or not fields[1].isdigit() or fields[3] == b"-" or fields[7] == b"-":
                continue
            t = int(fields[1])
            if not 0 < t < 2 ** 32:
                continue
            user = fields[3]
            if user not in users:
                users[user] = sha256(user).digest()[0] % 16, len(users)
            queue, actor = users[user]
            peer = places.setdefault(fields[7], len(places))
            action = component(fields[8]) if len(fields) > 8 else None
            verb = actions.setdefault(action, len(actions))
            clock.append(t)
            queues[queue].append((t, actor, peer, verb, int(fields[0] != b"-")))
    require(n == count and clock)
    clock.sort()
    return queues, dict(lines=count, skipped=count - len(clock), prefix_sha256=checksum.hexdigest(),
                        split=clock[len(clock) * 3 // 5])


def panels(directory, name, train):
    require(name in ("card", "log"))
    sources = json.loads(INPUTS.read_text())
    if name == "card":
        path = directory / "transactions.tgz"
        verified(path, sources["card"])
        years = dict(first_year=2000, last_year=2005) if train else dict(first_year=2006, last_year=2009)
        groups = defaultdict(list)
        for row in old.cards(path, years):
            bucket = row[1] % 16
            if not train or bucket < 12:
                groups[bucket].append(row)
    else:
        groups, meta = logs(directory / "Thunderbird.tar.gz")
        require(meta == sources["log"]["sample"])
    result = []
    for bucket in range(12 if train else 16):
        rows = groups.pop(bucket)
        if name == "log":
            rows = [r for r in rows if (r[0] < meta["split"]) == train]
        require(rows)
        rows.sort(key=itemgetter(0))
        result.append(collect(name + str(bucket), rows, train=train, witness=OrderWitness))
    return result
