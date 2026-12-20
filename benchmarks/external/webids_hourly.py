"""Independent external replay of the sealed hourly study, with one chronological clock."""
from __future__ import annotations

import argparse
from array import array
from collections import Counter, defaultdict, deque
from itertools import chain, islice
from pathlib import Path
from tempfile import TemporaryDirectory

from dynamic_immunity.control.flow_review import MAX_PER_WINDOW, MAX_ROWS
from dynamic_immunity.control.model import require
from dynamic_immunity.immune.hourly import HOUR, LIMIT, Hour
from dynamic_immunity.immune.schedule import MULTISCALE, scorer, slots
from hourly_replay import RESULTS, frozen, load, score
from hourly_study import Recording, evaluate
from webids_sources import ROW, entries, prepare

BATCH = MAX_PER_WINDOW // 2


class History:
    """Retain the last twelve events AND representatives of previous active windows."""
    def __init__(self):
        self.prior = defaultdict(lambda: deque(maxlen=12))
        self.activity = defaultdict(dict)

    def update(self, line, row):
        t, actor, _, _ = row
        self.prior[actor].append((line, row))
        active = self.activity[actor]
        active[t // 300] = line, row
        if len(active) > 12:
            del active[next(iter(active))]

    def prefix(self):
        merged = {}
        for actor, history in self.prior.items():
            merged.update(history)
            merged.update(self.activity[actor].values())
        return [merged[i] for i in sorted(merged)]


def partitions(counts, target=BATCH):
    """Never split simultaneous events, even when a physical batch ends mid-frame."""
    size = 0
    for _, n in sorted(counts.items()):
        require(0 < n <= MAX_PER_WINDOW)
        if size and n + size > target:
            yield size
            size = 0
        size += n
    if size:
        yield size


class Series(Recording):
    """Keep the activity and verdict index continuous, including across batch boundaries.

    Materialize only the best representative per feature vector per frame. The
    installed CLI additionally holds ticket material and enforces a smaller hourly limit.
    """
    def __init__(self, rows, counts, target=BATCH):
        self.key = "webids"
        self.actor, self.pair = array("I", [0]), array("Q", [0])
        self.stamp, self.labels = array("I", [0]), bytearray([2])
        self.by_pair = defaultdict(lambda: array("I"))
        self.onset = {}
        self.splits = []
        self.oversize = set()
        self.blocks = list(self._hours(self._frames(iter(rows), counts, target)))
        self.start = {h.start: h for h in self.blocks}
        require(len(self.blocks) == len(self.start) and sum(h.size for h in self.blocks) == sum(counts.values()))

    def _frames(self, stream, counts, target):
        history = History()
        frame_end, flags = None, array("H")
        first = 1
        for size in partitions(counts, target):
            prefix = history.prefix()
            warm = len(prefix)
            require(size + warm <= min(MAX_PER_WINDOW, MAX_ROWS))
            self.splits.append([size, warm])
            offset = len(self.labels) - 1
            part = self._update(islice(stream, size), history)
            buf = array("H")

            def observe(i, bits):
                if i > warm:
                    buf.append(bits)

            for block in slots(chain(prefix, part), observe=observe):
                if not buf:
                    continue
                if frame_end is not None and frame_end != block.end:
                    yield frame_end, first, flags
                    first += len(flags)
                    flags = array("H")
                frame_end = block.end
                flags.extend(buf)
                del buf[:]
            require(len(self.labels) == offset + size + 1)
        if flags:
            yield frame_end, first, flags
        require(next(stream, None) is None)

    def _update(self, stream, history):
        for t, a, b, c, y in stream:
            require(c < 65536 and y in (0, 1))
            i = len(self.labels)
            pair = (a << 16) | c
            self.actor.append(a)
            self.stamp.append(t)
            self.pair.append(pair)
            self.labels.append(y)
            self.by_pair[pair].append(i)
            if y:
                self.onset.setdefault(a, t)
            row = t, a, b, c
            history.update(i, row)
            yield row

    def _hours(self, frames):
        anchor_rank = scorer(MULTISCALE)
        prior, current = set(), None
        for end, low, features in frames:
            start = (end - 1) // HOUR * HOUR
            high = low + len(features)
            if len(features) > MAX_PER_WINDOW:
                self.oversize.add(start)
            counts = Counter(self.actor[low:high])
            if current is None or current.start != start:
                if current is not None:
                    yield current
                prior.clear()
                chosen = max(range(len(features)), key=lambda i: anchor_rank(features[i]))
                anchor = chosen + low
                burst = any(bits & 2 for bits in features)
                context = (int(burst), int(len(counts) >= 4), int(len(features) >= 12),
                           int(end - start > HOUR // 2), features[chosen] & 1, (features[chosen] >> 6) & 1)
                current = Hour(start, (anchor, end), context, [])
                actor = self.actor[anchor]
                action = self.pair[anchor] & 65535
            current.size += len(features)
            options = {}
            for i, bits in enumerate(features, low):
                if i == current.anchor[0]:
                    continue
                a = self.actor[i]
                flags = ((a != actor) << 16 | (a not in prior) << 17 | (counts[a] >= 3) << 18
                         | ((self.pair[i] & 65535) != action) << 19)
                options.setdefault(bits | flags, i)
            prior.update(counts)
            current.frames.append((end, options))
        if current is not None:
            yield current


def reconstruct(path, meta):
    counts = Counter(t for t, *_ in entries(path, ROW))
    require(sum(counts.values()) == meta["rows"])
    return Series(entries(path, ROW), counts)


def missing_support(series, report, policies, missing):
    """Post-hoc attribution. Missing service is never evidence of a known service match."""
    def counts(added):
        return dict(added=len(added), missing=sum((series.pair[i] & 65535) == missing for _, i in added),
                    actors=len({series.actor[i] for _, i in added}))

    base = evaluate([series], []).warning_hits
    first = evaluate([series], policies[report["mapping"]["fixed1"]]).warning_hits
    totals = {}
    for arm in ("fixed4", "revised4", "nonai4"):
        result = evaluate([series], policies[report["mapping"][arm]])
        totals[arm] = dict(vs_multi=counts(result.warning_hits - base), vs_first=counts(result.warning_hits - first),
                           missing_warning_tp=counts(result.warning_hits)["missing"],
                           missing_warning_fp=counts(result.alerts - result.warning_hits)["missing"])
    return totals


def measure(series, meta, bundle):
    report = score(bundle["trial"], [series])
    require(report["events"] == meta["rows"] and report["incidents"] == meta["grades"][1])
    large = [h for h in series.blocks if h.size > LIMIT or h.start in series.oversize]
    inputs = dict(meta)
    audit = missing_support(series, report, bundle["trial"]["policies"], inputs.pop("missing_code"))
    return dict(seal=bundle["seal"], inputs=inputs, batches=series.splits, missing_support=audit,
                above_cli_limit=dict(hours=len(large), events=sum(h.size for h in large)), report=report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("scratch", type=Path)
    args = parser.parse_args()
    data = frozen()
    with TemporaryDirectory(dir=args.scratch) as tmp:
        path = Path(tmp) / "ordered.bin"
        info = prepare(args.source, path, args.scratch)
        result = measure(reconstruct(path, info), info, data)
    require(result == load(RESULTS / "hourly-webids.json"))
    print("Verified the complete WEB-IDS23 replay and the sealed hourly decisions.")


if __name__ == "__main__":
    main()
