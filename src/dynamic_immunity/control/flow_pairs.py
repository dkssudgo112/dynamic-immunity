"""Bounded local relationship observations for offline network review.

One edge connects a source to one counterpart in one closed five-minute
window. A callable sees only clipped numbers. No addresses, clock or labels.
"""

from __future__ import annotations

import ast
from collections import Counter, defaultdict, deque
from functools import lru_cache

from .flow_aggregate import MAX_BINS, Summary
from .flow_review import FIELDS, HISTORY, MAX_HISTORY, SPAN
from .model import require
from ..immune.program import Program


PAIR = (
    "flows",
    "flow_bits",
    "origin_services",
    "target_services",
    "service_pairs",
    "origin_peak_pct",
    "target_peak_pct",
    "tcp_pct",
    "single_packet_pct",
    "small_pct",
    "short_pct",
    "mean_bytes_bits",
    "mean_packets_bits",
    "size_kinds",
    "peak_size_pct",
    "active_seconds",
    "peak_second_pct",
    "source_share_pct",
    "target_share_pct",
    "other_origins",
    "reverse_count_bits",
    "prior_contact_windows",
    "prior_contact_peak_bits",
    "prior_reverse_windows",
)
INPUT = (
    *FIELDS,
    "link_peak",
    "link_mean",
    "link_positive_pct",
    "link_sum_bits",
    "link_peak_count",
)
MAX_LINKS = 100_000
MAX_HISTORY_LINKS = 500_000


class Edge:
    __slots__ = (
        "origins",
        "targets",
        "pairs",
        "sizes",
        "times",
        "n",
        "tcp",
        "single",
        "small",
        "short",
        "total",
        "packets",
    )

    def __init__(self):
        self.origins = Counter()
        self.targets = Counter()
        self.pairs = set()
        self.sizes = Counter()
        self.times = Counter()
        self.n = self.tcp = self.single = self.small = self.short = self.total = (
            self.packets
        ) = 0

    def bins(self):
        return (
            len(self.origins)
            + len(self.targets)
            + len(self.pairs)
            + len(self.sizes)
            + len(self.times)
        )

    def add(self, t, origin, target, proto, packets, size, ms, n):
        self.origins[origin] += n
        self.targets[target] += n
        self.pairs.add((origin, target))
        self.sizes[size] += n
        self.times[t] += n
        self.n += n
        self.tcp += n * (proto == 6)
        self.single += n * (packets == 1)
        self.small += n * (size <= 256)
        self.short += n * (ms <= 1000)
        self.total += n * size
        self.packets += n * packets

    def values(self, source_total, target_total, others, reverse, past, returning):
        def share(number):
            return 100 * number // self.n

        def peak(table):
            return share(max(table.values()))

        row = (
            self.n,
            self.n.bit_length(),
            len(self.origins),
            len(self.targets),
            len(self.pairs),
            peak(self.origins),
            peak(self.targets),
            share(self.tcp),
            share(self.single),
            share(self.small),
            share(self.short),
            (self.total // self.n).bit_length(),
            (self.packets // self.n).bit_length(),
            len(self.sizes),
            peak(self.sizes),
            len(self.times),
            peak(self.times),
            100 * self.n // source_total,
            100 * self.n // target_total,
            others,
            reverse.bit_length(),
            len(past),
            max(past, default=0).bit_length(),
            returning,
        )
        require(len(row) == len(PAIR))
        return tuple(min(255, v) for v in row)


def windows(groups):
    """Rows follow flow_review.read_rows with multiplicity and an extra origin service."""
    old = deque()
    previous = -1
    retained = 0
    for w, rows in groups:
        require(type(w) is int and w > previous)
        previous = w
        while old and old[0][0] < w - HISTORY:
            retained -= len(old.popleft()[2])
        sources = defaultdict(Summary)
        edges = defaultdict(Edge)
        incoming = Counter()
        bins = 0
        for t, src, dst, key, transport, packets, size, sent, ms, n, origin in rows:
            require(t // SPAN == w)
            summary = sources[src]
            item = edges[src, dst]
            before = summary.bins() + item.bins()
            proto = 6 if transport == "tcp" else 17 if transport == "udp" else 0
            summary.add(t, dst, proto, key, packets, size, sent, ms, n)
            item.add(t, origin, key, proto, packets, size, ms, n)
            incoming[dst] += n
            bins += summary.bins() + item.bins() - before
            require(bins <= MAX_BINS and len(edges) <= MAX_LINKS)
        retained += len(edges)
        require(sources and retained <= min(MAX_HISTORY, MAX_HISTORY_LINKS))
        degree = Counter(d for s, d in edges)
        links = {k: e.n for k, e in edges.items()}
        bursts = {}
        snap = {}
        for src, a in sources.items():
            history = [(at, b[src]) for at, b, _ in old if src in b]
            snap[src] = (a.n, set(a.peers))
            rel = Counter()
            for dst in a.peers:
                past = [batch[src, dst] for _, _, batch in old if (src, dst) in batch]
                back = (
                    sum((dst, src) in batch for _, _, batch in old) if src != dst else 0
                )
                reverse = links.get((dst, src), 0) if src != dst else 0
                row = edges[src, dst].values(
                    a.n, incoming[dst], degree[dst] - 1, reverse, past, back
                )
                rel[row] += 1
            bursts[src] = (
                a.values(w, history, degree),
                tuple(sorted(rel.items())),
                a.n,
                len(a.pairs),
            )
        old.append((w, snap, links))
        yield w, bursts


def _dependencies(program, width):
    """Only omit columns if every use of the input is a read at a literal index."""
    nodes = [node for statement in program.body for node in ast.walk(statement)]
    reads = {
        node for node in nodes if isinstance(node, ast.Name) and node.id == "counts"
    }
    columns = set()
    for node in nodes:
        if isinstance(node, ast.Subscript) and node.value in reads:
            if not (
                isinstance(node.ctx, ast.Load)
                and isinstance(node.slice, ast.Constant)
                and type(node.slice.value) is int
                and 0 <= node.slice.value < width
            ):
                return None
            reads.remove(node.value)
            columns.add(node.slice.value)
    return None if reads else tuple(sorted(columns))


def score_function(source, kind):
    require(
        kind in ("observe", "rank")
        and type(source) is str
        and len(source) <= 1800
        and "#" not in source
    )
    program = Program(source, kind)
    width = len(PAIR if kind == "observe" else INPUT)
    used = _dependencies(program, width)

    @lru_cache(maxsize=16384)
    def run(key):
        if used is None:
            values = key
        else:
            values = [0] * width
            for i, value in zip(used, key, strict=True):
                values[i] = value
        result = program.run(values, fuel=1400).value
        require(len(result) == 1 and type(result[0]) is int)
        return result[0]

    def calculate(values):
        require(
            len(values) == width
            and all(type(v) is int and 0 <= v <= 255 for v in values)
        )
        return run(
            tuple(values[i] for i in used) if used is not None else tuple(values)
        )

    for i in (0, 1, 100, 255):
        calculate((i,) * width)
    return calculate


def summarize(links, observe):
    total = n = positive = peak = peaks = 0
    for row, count in links:
        v = observe(row)
        total += count * v
        n += count
        positive += count * (v > 0)
        if v > peak:
            peak = v
            peaks = 0
        peaks += count * (v == peak)
    require(n > 0)
    return peak, total // n, 100 * positive // n, total.bit_length(), min(255, peaks)


def learner(code, *, masked=False):
    observe = score_function(code["observe"], "observe")
    rank = score_function(code["rank"], "rank")

    def score(x, links):
        return rank(x + ((0,) * 5 if masked else summarize(links, observe)))

    return score
