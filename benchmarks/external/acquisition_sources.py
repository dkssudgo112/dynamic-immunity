"""Read complete chronological streams. No grade or payload enters the tie pool."""
from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
import csv
from datetime import datetime, timezone
from functools import lru_cache
from hashlib import sha256
from io import TextIOWrapper
import json
from operator import itemgetter
from pathlib import Path
from zipfile import ZipFile

from dynamic_immunity.control.model import require
from dynamic_immunity.immune.acquisition import Ties
from dynamic_immunity.immune.hourly import HOUR, LIFE, hours, choose
from correction_sources import external
from event_transfer import verified
from normal_sources import connections, day

INPUTS = Path(__file__).with_name("acquisition_inputs.json")


@lru_cache(maxsize=65536)
def timestamp(text):
    return int(datetime.strptime(text, "%Y/%m/%d %H:%M").replace(tzinfo=timezone.utc).timestamp())


def transfers(fp):
    data = csv.reader(fp)
    header = next(data)
    require(header[:5] == ["Timestamp", "From Bank", "Account", "To Bank", "Account"])
    require(header[9:] == ["Payment Format", "Is Laundering"])
    for row in data:
        require(len(row) == 11 and all(row[1:5]) and row[10] in ("0", "1"))
        a = row[1] + "|" + row[2]
        b = row[3] + "|" + row[4]
        yield timestamp(row[0]), a, b, row[9] or None, int(row[10])


def novel(directory, name):
    require(name in ("kyoto", "aml"))
    path = directory / ("201511.zip" if name == "kyoto" else "HI-Small_Trans.csv.zip")
    verified(path, json.loads(INPUTS.read_text())[path.name])
    actors, peers, actions = {}, {}, {None: None}
    with ZipFile(path) as src:
        if name == "kyoto":
            prefix = "Kyoto2016/2015/11/"
            members = [prefix + f"201511{i:02d}.txt" for i in range(1, 31)]
            require(sorted(src.namelist()) == [prefix, *members])
            require(sum(z.file_size for z in src.infolist()) == 1_650_904_658)

            class Subjects(dict):
                def setdefault(self, key, default):
                    if key not in self:
                        self[key] = (sha256(key).digest()[0] % 16, default)
                    return self[key]

            subjects = Subjects()
            for i, member in enumerate(members, 1):
                with src.open(member) as data:
                    for t, (bucket, actor), peer, action, y in connections(data, day(2015, 11, i), subjects, peers, actions):
                        yield bucket, (t, actor, peer, action, y)
        else:
            entry, = src.infolist()
            require(entry.filename == "HI-Small_Trans.csv" and entry.file_size == 475_664_283)
            with TextIOWrapper(src.open(entry), encoding="utf-8-sig", newline="") as fp:
                for t, who, other, how, grade in transfers(fp):
                    if who not in actors:
                        actors[who] = sha256(who.encode()).digest()[0] % 16, len(actors)
                    bucket, actor = actors[who]
                    yield bucket, (t, actor, peers.setdefault(other, len(peers)), actions.setdefault(how, len(actions)), grade)


def streams(directory, name):
    familiar = name in ("bgl", "ieee")
    count = 8 if familiar else 16
    groups = [[] for _ in range(count)]
    for bucket, row in (external if familiar else novel)(directory, name):
        groups[bucket].append(row)
    start = sorted(row[0] for events in groups[:8] for row in events)
    boundary = start[len(start) // 2] // HOUR * HOUR
    del start
    for i, events in enumerate(groups):
        require(events)
        events.sort(key=itemgetter(0))
        yield name + str(i), boundary if i < 8 else None, events
        groups[i] = None


def compact(key, boundary, events):
    """Cache alternative observations and their evaluator-only follow-ups for all arms."""
    pairs = defaultdict(list)
    for i, (_, actor, _, action, _) in enumerate(events):
        pairs[actor, action].append(i)
    capture = Ties()
    rounds = []
    for hour in hours((r[:4] for r in events), capture=capture.observe):
        second = choose(hour, [])
        pool = capture.finish(hour.anchor, second)

        def detail(item, issued):
            i = item[0] - 1
            t, a, _, action, y = events[i]
            require(t < issued)
            ready = issued + HOUR
            positions = pairs[a, action]
            offset = bisect_right(positions, ready, key=lambda j: events[j][0])
            follow = None
            if offset < len(positions):
                j = positions[offset]
                if events[j][0] <= ready + LIFE:
                    follow = [j + 1, events[j][0], events[j][4]]
            return [list(item), issued, a, y, follow]

        first = detail(pool.first, hour.anchor[1])
        alternatives = [detail(row, second[1]) for row in pool.second]
        rounds.append([hour.start, first, alternatives, pool.tied])
    return dict(key=key, boundary=boundary, events=len(events), end=events[-1][0], rounds=rounds)
