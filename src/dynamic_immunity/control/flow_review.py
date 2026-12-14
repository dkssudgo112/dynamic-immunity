"""Offline prioritization of completed network flows. One observation per source and five minutes.

The observation has no host, protocol port, site, clock or label identifiers. History and
peer counts are confined to a single input. Never send, execute or change a network request.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from functools import lru_cache
from itertools import groupby
from pathlib import Path

from .model import HEX, exact, parse, require
from ..immune.program import Program

SPAN = 300
HISTORY = 6
MAX_ROWS = 10_000_000
MAX_PER_WINDOW = 500_000
MAX_HISTORY = 1_000_000
FIELDS = (
    "flows", "peers", "services", "pairs", "tcp_pct", "udp_pct", "one_way_pct",
    "single_packet_pct", "one_second_pct", "small_pct", "outbound_byte_pct",
    "top_peer_pct", "top_service_pct", "top_size_pct", "unique_peer_pct",
    "active_seconds", "peak_second_pct", "seconds_span", "flows_bits",
    "peers_bits", "packets_bits", "bytes_bits", "mean_bytes_bits", "mean_packets_bits",
    "mean_duration_ms_bits", "mean_outgoing_bits", "mean_incoming_bits",
    "prior_active_windows", "previous_flows", "prior_max_peers", "new_peer_pct",
    "prior_avg_flows", "mean_peer_sources", "exclusive_peer_pct", "distinct_size_pct",
    "dominant_pair_pct",
)
KEYS = ("closed", "source", "destination", "service", "transport", "packets", "bytes", "sent", "duration_ms")


def observations(windows):
    """Consume (window, rows) in order. Each row is a completed connection, in any order within a window."""
    past = deque()
    previous = -1
    size = 0
    for t, items in windows:
        require(type(t) is int and t > previous)
        previous = t
        while past and past[0][0] < t - HISTORY:
            _, _, n = past.popleft()
            size -= n
        sources = defaultdict(list)
        for index, (closed, src, dst, service, transport, packets, total, sent, ms) in enumerate(items):
            require(index < MAX_PER_WINDOW and closed // SPAN == t)
            sources[src].append((closed, dst, service, transport, packets, total, sent, ms))
        require(sources)
        degree = Counter()
        snapshot = {}
        for src, rows in sources.items():
            peers = {row[1] for row in rows}
            degree.update(peers)
            snapshot[src] = (len(rows), peers)
        new_size = sum(len(peers) for _, peers in snapshot.values())
        require(size + new_size <= MAX_HISTORY)
        result = {}
        for src, rows in sources.items():
            lasts = [(w, batch[src]) for w, batch, _ in past if src in batch]
            result[src] = describe(t, rows, lasts, degree)
        past.append((t, snapshot, new_size))
        size += new_size
        yield t, result


def describe(t, rows, lasts, degree):
    n = len(rows)
    times, destinations, services, transports, packets, sizes, outbound, duration = zip(*rows)
    peers = Counter(destinations)
    pairs = Counter(zip(destinations, services))
    earlier = {peer for _, (_, used) in lasts for peer in used}
    total, sent = sum(sizes), sum(outbound)

    def pct(value):
        return 100 * value // n

    def peak(values):
        return pct(max(Counter(values).values()))

    values = (
        n, len(peers), len(set(services)), len(pairs), pct(transports.count("tcp")),
        pct(transports.count("udp")), pct(sum(a == b and a > 0 for a, b in zip(sizes, outbound))),
        pct(sum(x == 1 for x in packets)), pct(sum(x <= 1000 for x in duration)),
        pct(sum(x <= 256 for x in sizes)), 100 * sent // max(1, total),
        pct(max(peers.values())), peak(services), peak(sizes),
        pct(sum(x == 1 for x in peers.values())), len(set(times)), peak(times), max(times) - min(times),
        n.bit_length(), len(peers).bit_length(), sum(packets).bit_length(), total.bit_length(),
        (total // n).bit_length(), (sum(packets) // n).bit_length(),
        (sum(duration) // n).bit_length(), (sent // n).bit_length(), ((total - sent) // n).bit_length(),
        len(lasts), lasts[-1][1][0] if lasts and lasts[-1][0] == t - 1 else 0,
        max((len(p) for _, (_, p) in lasts), default=0),
        100 * len(peers.keys() - earlier) // len(peers),
        sum(count for _, (count, _) in lasts) // max(1, len(lasts)),
        sum(degree[p] for p in peers) // len(peers),
        100 * sum(degree[p] == 1 for p in peers) // len(peers),
        pct(len(set(sizes))), pct(max(pairs.values())),
    )
    require(len(values) == len(FIELDS) and min(values) >= 0)
    return tuple(min(255, x) for x in values)


def read_rows(path, now):
    with Path(path).open("rb") as stream:
        n = 0
        while raw := stream.readline(2049):
            n += 1
            require(n <= MAX_ROWS)
            row = parse(raw, 2048)
            exact(row, KEYS)
            t, src, dst, service, transport, packets, size, sent, ms = (row[k] for k in KEYS)
            require(type(t) is int and 0 <= t // SPAN < int(now // SPAN))
            require(all(type(x) is str and HEX.fullmatch(x) for x in (src, dst, service)))
            require(transport in ("tcp", "udp", "other"))
            require(all(type(x) is int and 0 <= x < 2**53 for x in (packets, size, sent, ms)))
            require(sent <= size)
            yield t, src, dst, service, transport, packets, size, sent, ms


def forest_score(trees, x):
    total = 0
    for nodes in trees:
        node = nodes[0]
        for _ in range(6):
            if len(node) == 1:
                break
            field, threshold, left, right = node
            node = nodes[left if x[field] <= threshold else right]
        require(len(node) == 1)
        total += node[0]
    return total


def program_score(code):
    require(type(code) is str and len(code) <= 1800 and "#" not in code)
    program = Program(code, "rank")

    @lru_cache(maxsize=16384)
    def score(x):
        require(len(x) == len(FIELDS) and all(type(v) is int and 0 <= v <= 255 for v in x))
        out = program.run(x, fuel=1400).value
        require(len(out) == 1 and type(out[0]) is int and 0 <= out[0] <= 1_000_000)
        return out[0]

    for n in (0, 1, 100, 255):
        score((n,) * len(FIELDS))
    return score
