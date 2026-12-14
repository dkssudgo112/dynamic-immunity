"""Exact, multiplicity-aware flow statistics bounded by distinct values and links."""

from __future__ import annotations

from collections import Counter
from . import flow_review as flow
from .model import require

MAX_BINS = 2_000_000


class Summary:
    def __init__(self):
        self.times = Counter()
        self.peers = Counter()
        self.services = Counter()
        self.sizes = Counter()
        self.pairs = Counter()
        self.n = self.tcp = self.udp = self.oneway = self.single = self.short = self.small = 0
        self.bytes = self.sent = self.ms = self.packets = 0

    def add(self, t, dst, proto, key, packets, size, sent, ms, n):
        self.times[t] += n
        self.peers[dst] += n
        self.services[key] += n
        self.sizes[size] += n
        self.pairs[dst, key] += n
        self.n += n
        self.tcp += n * (proto == 6)
        self.udp += n * (proto == 17)
        self.single += n * (packets == 1)
        self.oneway += n * (size == sent and size > 0)
        self.short += n * (ms <= 1000)
        self.small += n * (size <= 256)
        self.packets += n * packets
        self.bytes += n * size
        self.sent += n * sent
        self.ms += n * ms

    def bins(self):
        return len(self.times) + len(self.peers) + len(self.services) + len(self.sizes) + len(self.pairs)

    def values(self, window, history, degree):
        n, k = self.n, len(self.peers)
        old = set().union(*(p for _, (_, p) in history))

        def pct(count):
            return 100 * count // n

        def peak(counts):
            return pct(max(counts.values()))

        x = (
            n,
            k,
            len(self.services),
            len(self.pairs),
            pct(self.tcp),
            pct(self.udp),
            pct(self.oneway),
            pct(self.single),
            pct(self.short),
            pct(self.small),
            self.sent * 100 // max(1, self.bytes),
            peak(self.peers),
            peak(self.services),
            peak(self.sizes),
            pct(sum(c == 1 for c in self.peers.values())),
            len(self.times),
            peak(self.times),
            max(self.times) - min(self.times),
            n.bit_length(),
            k.bit_length(),
            self.packets.bit_length(),
            self.bytes.bit_length(),
            (self.bytes // n).bit_length(),
            (self.packets // n).bit_length(),
            (self.ms // n).bit_length(),
            (self.sent // n).bit_length(),
            ((self.bytes - self.sent) // n).bit_length(),
            len(history),
            history[-1][1][0] if history and history[-1][0] == window - 1 else 0,
            max((len(peers) for _, (_, peers) in history), default=0),
            100 * sum(d not in old for d in self.peers) // k,
            sum(c for _, (c, _) in history) // max(1, len(history)),
            sum(degree[d] for d in self.peers) // k,
            100 * sum(degree[d] == 1 for d in self.peers) // k,
            pct(len(self.sizes)),
            peak(self.pairs),
        )
        require(len(x) == len(flow.FIELDS) and min(x) >= 0)
        result = tuple(min(255, v) for v in x)
        return result


def windows(groups, recent):
    previous = recent[-1][0] if recent else -1
    size = sum(n for _, _, n in recent)
    for w, items in groups:
        require(type(w) is int and w > previous)
        previous = w
        while recent and recent[0][0] < w - flow.HISTORY:
            _, _, removed = recent.popleft()
            size -= removed
        sources = {}
        bins = 0
        for t, src, dst, service, transport, packets, total, sent, ms, copies in items:
            require(t // flow.SPAN == w)
            if src not in sources:
                sources[src] = Summary()
            item = sources[src]
            before = item.bins()
            proto = 6 if transport == "tcp" else 17 if transport == "udp" else 0
            item.add(t, dst, proto, service, packets, total, sent, ms, copies)
            bins += item.bins() - before
            require(bins <= MAX_BINS)
        require(sources)
        links = sum(len(a.peers) for a in sources.values())
        require(size + links <= flow.MAX_HISTORY)
        degree = Counter(p for a in sources.values() for p in a.peers)
        results = {}
        snap = {}
        for src, item in sources.items():
            history = [(at, old[src]) for at, old, _ in recent if src in old]
            results[src] = item.values(w, history, degree)
            snap[src] = (item.n, set(item.peers))
        recent.append((w, snap, links))
        size += links
        yield w, results
