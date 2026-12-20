"""Disjoint chronological records for selecting which context to retain."""
from __future__ import annotations

from operator import itemgetter
from pathlib import Path
from zipfile import ZipFile

from dynamic_immunity.control.model import require
from dynamic_immunity.immune.episode_order import OrderWitness
from corroboration_replay import load
from corroboration_sources import collect
from event_transfer import verified
from normal_sources import cards, day
from rehearsal_sources import network

INPUTS = Path(__file__).with_name("invariance_inputs.json")
PERIODS = ("fit", "feedback", "check", "test")
NAMES = ("kyoto", "card")


def partition(name, stream, *, train):
    queues = [[] for _ in range(12 if train else 16)]
    for bucket, event in stream:
        if bucket < len(queues):
            queues[bucket].append(event)
    results = []
    for i, events in enumerate(queues):
        require(events)
        events.sort(key=itemgetter(0))
        results.append(collect(name + str(i), events, train=train, witness=OrderWitness))
        queues[i] = None
    return results


def panels(directory, name, phase):
    require(name in NAMES and phase in PERIODS)
    periods = PERIODS.index(phase)
    train = phase != "test"
    if name == "kyoto":
        month = 4 + periods
        path = directory / f"2015{month:02}.zip"
        verified(path, load(INPUTS)[path.name])
        with ZipFile(path) as archive:
            return partition(name, network(archive, month), train=train)
    return card_panels(directory, [phase])[phase]


def card_panels(directory, phases):
    path = directory / "transactions.tgz"
    verified(path, load(INPUTS)[path.name])
    require(phases and set(phases) <= set(PERIODS))
    require("test" not in phases or len(phases) == 1)
    bounds = {k: (2016 if not i else 2017 + i, 2017 + i) for i, k in enumerate(PERIODS)}
    start = min(bounds[k][0] for k in phases)
    end = max(bounds[k][1] for k in phases)
    ranges = {k: (day(a, 1, 1), day(b + 1, 1, 1)) for k, (a, b) in bounds.items() if k in phases}
    data = {k: [] for k in phases}
    for row in cards(path, dict(first_year=start, last_year=end)):
        for k, (a, b) in ranges.items():
            if a <= row[0] < b:
                bucket = row[1] % 16
                if k == "test" or bucket < 12:
                    data[k].append((bucket, row))
                break
    return {k: partition("card", data.pop(k), train=k != "test") for k in phases}
