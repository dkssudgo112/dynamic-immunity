"""Offline verification from pinned labelled connection summaries. No packets or endpoint access."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
from hashlib import sha256
from itertools import groupby
from operator import itemgetter
from pathlib import Path
from zipfile import ZipFile

from dynamic_immunity.control.flow_review import ARMS, FIELDS, HISTORY, SPAN, describe, study
from dynamic_immunity.innate.web_profile import require
from review_direction import RESULT, check_choices, load
from review_gate import build_filter

INPUTS = Path(__file__).with_name("review_flow_inputs.json")
TRANSFER = RESULT.with_name("review-transfer.json")
DAY = 86400


def archive_files(folder, extra):
    sources = load(INPUTS)
    ctu = sources["ctu"]
    archive = folder / "zeek.zip"
    require(archive.stat().st_size == ctu["bytes"] and sha256(archive.read_bytes()).hexdigest() == ctu["sha256"])
    with ZipFile(archive) as z:
        files = sorted(k for k in z.namelist() if k.startswith("zeek/") and k.endswith(".conn-labeled.log"))
        require(len(files) == 6)
        for i, name in enumerate(files, 1):
            require(z.getinfo(name).file_size <= 32 * 1024 ** 2)
            yield "ctu" + str(i), z.read(name)
    other = sources["iot"]
    require(len(other) == 23)
    limit = 80 * 1024 ** 2
    larger = min((v["bytes"], k) for k, v in other.items() if v["bytes"] > limit)
    require(larger == (extra["bytes"], extra["name"]))
    for i, key in enumerate(sorted(other), 1):
        meta = other[key]
        require(bool(meta["sha256"]) == (meta["bytes"] <= limit))
        if key != extra["name"] and not meta["sha256"]:
            continue
        label = "extra" if key == extra["name"] else "iot" + str(i)
        require(Path(key).name == key)
        path = folder / (key + ".log")
        require(path.stat().st_size == meta["bytes"])
        data = path.read_bytes()
        require(sha256(data).hexdigest() == (meta["sha256"] or extra["sha256"]))
        yield label, data


def micros(value):
    if value == b"-":
        return 0
    n, _, rest = value.partition(b".")
    require(n.isdigit() and len(rest) <= 6 and (not rest or rest.isdigit()))
    return int(n) * 1_000_000 + int(rest.ljust(6, b"0"))


def parse(line):
    """Parse the two released Zeek layouts. Do not emit addresses in any report."""
    fields = line.split(b"\t")
    if len(fields) == 21:
        fields[20:] = fields[20].split()
    require(len(fields) in (23, 24) and fields[0] != b"-")
    duration = micros(fields[8])
    second = (micros(fields[0]) + duration) // 1_000_000
    transport = {b"tcp": 6, b"udp": 17}.get(fields[6], 0)
    sent, outbound, received, inbound = (0 if x == b"-" else int(x) for x in fields[16:20])
    service = int(fields[5])
    target = {b"benign": 0, b"malicious": 1, b"background": 2, b"unknown": 2}[fields[-2].lower()]
    row = (second, fields[4], service, transport, sent + received, inbound + outbound, outbound, duration // 1000)
    return second, fields[2], row, received > 0, target


def interval(values, at):
    return [min(255, at - t) if t >= at - 14 * DAY else 0 for t in values] + [0] * (12 - len(values))


def snapshot(prior, at, shape):
    votes = [0] * 6
    matched = [(ready, key, y) for ready, t, key, y in reversed(prior)
               if ready < at and t >= at - 14 * DAY][:64]
    for ready, key, y in matched:
        votes[y] += 1
        if key == shape:
            votes[2 + y] += 1
    if matched:
        votes[4] = (at - matched[0][0]).bit_length()
        votes[5] = (matched[0][0] - matched[-1][0]).bit_length()
    return bytes(votes)


def observations(events, *, original=False):
    """Independently rebuild the base features, trigger clocks and review slots."""
    previous = defaultdict(lambda: deque(maxlen=HISTORY))
    earlier = defaultdict(lambda: deque(maxlen=12))
    reviews = defaultdict(lambda: deque(maxlen=64 + 3600 // SPAN + 1))
    for w, stream in groupby(events, key=lambda r: r[0] // SPAN):
        connections, outcomes = defaultdict(list), defaultdict(set)
        triggers = {}
        for sec, block in groupby(stream, key=itemgetter(0)):
            batch = []
            for _, actor, flow, reply, y in block:
                # Release 85 fed integers into a counter of string names.
                # Explicitly simulate those zeroed fields only for its archive.
                proto = "other" if original else {6: "tcp", 17: "udp", 0: "other"}[flow[3]]
                connections[actor].append((*flow[:3], proto, *flow[4:]))
                outcomes[actor].add(y)
                category = (actor, flow[3])
                shape = (flow[2], flow[4].bit_length(), reply)
                batch.append((actor, (category, shape)))
                recent = earlier[actor]
                if actor in triggers or len(recent) < 12 or sec - recent[-1] > 120:
                    continue
                votes = snapshot(reviews[category], sec, shape)
                ages = bytes(interval(recent, sec) + interval(earlier[category, shape], sec))
                triggers[actor] = (category, shape, sec, y, votes, ages)
            for actor, key in batch:
                earlier[actor].appendleft(sec)
                earlier[key].appendleft(sec)
        peers = {a: {f[1] for f in values} for a, values in connections.items()}
        degree = Counter(d for ds in peers.values() for d in ds)
        picked = next(iter(triggers), None)
        for actor in sorted(connections):
            target = 1 if 1 in outcomes[actor] else 2 if 2 in outcomes[actor] else 0
            history = [entry for entry in previous[actor] if entry[0] >= w - HISTORY]
            features = describe(w, connections[actor], history, degree)
            previous[actor].append((w, (len(connections[actor]), peers[actor])))
            trigger = triggers.get(actor)
            if actor == picked and target != 2:
                category, shape, sec = trigger[:3]
                reviews[category].append(((w + 1) * SPAN + 3600, sec, shape, target))
            yield w, features, target, actor == picked, trigger[3:] if trigger else None


def verify_file(name, data, expected, rules, *, original=False):
    require(sha256(data).hexdigest() == expected["input"])
    events = [parse(line) for line in data.splitlines() if line and not line.startswith(b"#")]
    events.sort(key=itemgetter(0))  # Keep original line order for simultaneous completions.
    labels = Counter(row[-1] for row in events)
    require([labels[i] for i in (1, 0, 2)] == expected["flows"])
    ops = {k: build_filter(v) for k, v in rules["chosen"].items()}
    flags = {k: bytearray() for k in expected["gates"]}
    require(set(flags) == {"open"} | {k + suffix for k in ops for suffix in
                                     ("", "-unprotected", "-masked", "-guarded")})
    columns = {k: bytearray() for k in ("rows", "review", "trigger", *ARMS)}
    signals = sha256()
    baseline = study()
    held = Counter()
    for w, values, y, reviewed, trigger in observations(events, original=original):
        require(len(values) == len(FIELDS))
        columns["rows"].append(y)
        columns["review"].append(reviewed)
        columns["trigger"].append(3 if trigger is None else trigger[0])
        for k, b in zip(ARMS, baseline(values), strict=True):
            columns[k].append(b)
        extra = b""
        votes = ages = b""
        if trigger:
            _, votes, ages = trigger
            extra = bytes(25) + votes + b"\0" + ages
        signals.update(w.to_bytes(8, "big") + bytes(values) + bytes([len(extra)]) + extra)
        hit = trigger is not None and not columns["combined"][-1]
        flags["open"].append(hit)
        for k, decide in ops.items():
            direct = hit and decide(votes, ages)
            masked = hit and decide(bytes(6), ages)
            changed = direct or (masked and not any(votes[2:4]))
            saved = changed or (hit and votes[3] > 0 and not votes[2])
            flags[k].append(changed)
            flags[k + "-guarded"].append(saved)
            flags[k + "-unprotected"].append(direct)
            flags[k + "-masked"].append(masked)
        if hit and y == 1 and not flags[rules["arms"]["revised"]][-1]:
            held["missed"] += 1
            held["slower"] += ages[11] > 6
            held["prior_incident"] += votes[3] > 0
    require(signals.hexdigest() == expected["observations"])
    require({k: sha256(v).hexdigest() for k, v in columns.items()} == expected["hashes"])

    def counts(bits, field="rows"):
        totals = Counter(v for v, bit in zip(columns[field], bits, strict=True) if bit)
        return [totals[i] for i in (1, 0, 2)]

    require(counts([True] * len(columns["rows"])) == expected["rows"])
    for k in (*ARMS, "review"):
        require(counts(columns[k]) == expected[k])
    for k, bits in flags.items():
        saved = expected["gates"][k]
        require(counts(bits) == saved["add"] and counts(bits, "trigger") == saved["trigger"])
        require(sha256(bits).hexdigest() == saved["matched"])
        for metric, source, op in (("reviewed", columns["review"], lambda x, b: x and b),
                                   ("lost", flags["open"], lambda x, b: x and not b)):
            require(counts(op(x, b) for x, b in zip(source, bits, strict=True)) == saved[metric])
        final = bytes(a or b for a, b in zip(columns["combined"], bits, strict=True))
        require(sha256(final).hexdigest() == saved["digest"])
    print(name, len(events), "connections", len(columns["rows"]), "windows", dict(held), flush=True)


def verify(directory, *, original=False):
    rules, evidence = load(RESULT), load(TRANSFER)
    require(rules["seal"] == evidence["seal"])
    check_choices(rules)
    servers = evidence["servers"] if original else load(RESULT.with_name("event-review.json"))["corrected_85"]
    require(servers.keys() == evidence["servers"].keys())
    remaining = set(servers)
    for name, body in archive_files(directory, evidence["extra"]):
        remaining.remove(name)
        verify_file(name, body, servers[name], rules, original=original)
    require(not remaining)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="folder with zeek.zip and the pinned IoT connection summaries")
    parser.add_argument("--original", action="store_true", help="audit the historical zeroed TCP/UDP values")
    args = parser.parse_args()
    verify(args.directory, original=args.original)
