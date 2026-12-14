"""Cross-service transfer of bounded token sequences. No source names, headers or full request keys."""
from __future__ import annotations

import hashlib
from itertools import islice
import re

VERSION = 1
_LIMIT = 96
_WORDS = re.compile(r"[a-z]+|[0-9]+|[ \t\r\n\f\v]+|[^a-z0-9 \t\r\n\f\v]")
LEXICAL = (2, 3, 4)
STRUCTURE = (5, 8)
MAX_MODELS = 384


def fields(view):
    return [view["path"][:512], view["query"][:1024], view["body"][:1024],
            [item.partition("=")[2][:200] for item in view["args"][:16]]]


def tokens(text):
    for part in islice(_WORDS.finditer(text), _LIMIT):
        raw = part[0]
        head = raw[0]
        if "a" <= head <= "z":
            if 3 <= len(raw) <= 32:
                yield "w" + hashlib.sha256(raw.encode("ascii")).hexdigest()[:24]
            else:
                yield "A"
        elif "0" <= head <= "9":
            yield "D"
        elif head in " \t\r\n\f\v":
            yield "S"
        elif 33 <= ord(head) <= 126 and not head.isalnum():
            yield head
        else:
            yield "U"


def streams(sample):
    path, query, body, args = sample
    for part, kind in ((path, "p"), (query, "v"), (body, "v")):
        if part:
            yield kind, list(tokens(part))
    for text in args:
        if text:
            yield "v", list(tokens(text))


def pieces(sample):
    """Fit lexical windows and a coarser alphabet in parallel."""
    out = set()
    for kind, words in streams(sample):
        for shape, sizes in ((False, LEXICAL), (True, STRUCTURE)):
            group = kind.upper() if shape else kind
            seq = ["A" if w.startswith("w") else w for w in words] if shape else words
            for size in sizes:
                for j in range(len(seq)-size+1):
                    part = seq[j:j+size]
                    if shape:
                        if sum(t not in ("A", "D", "U", "S") for t in part) < 2:
                            continue
                    elif not any(t.startswith("w") for t in part):
                        continue
                    out.add((group, *part))
    return out


def validate(rows):
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_MODELS:
        raise ValueError("invalid transfer dictionary")
    known = set()
    for row in rows:
        if not (type(row) is list and row and row[0] in ("v", "p", "V", "P") and
                len(row)-1 in (LEXICAL if row[0].islower() else STRUCTURE)):
            raise ValueError("invalid transfer window")
        for token in row[1:]:
            if not (type(token) is str and (re.fullmatch(r"w[0-9a-f]{24}", token) or
                    (len(token) == 1 and (token in "ADSU" or (33 <= ord(token) <= 126 and not token.isalnum()))))):
                raise ValueError("invalid transfer token")
        if tuple(row) in known:
            raise ValueError("repeated transfer window")
        known.add(tuple(row))


class Matcher:
    def __init__(self, rows):
        validate(rows)
        self.trie = {}
        for kind, *parts in rows:
            node = self.trie.setdefault(kind, {})
            for token in parts:
                node = node.setdefault(token, {})
            node[""] = True

    def hit(self, sample, *, corroborate=True):
        for kind, seq in streams(sample):
            hits = set()
            for group in (kind, kind.upper()):
                if group not in self.trie:
                    continue
                root = self.trie[group]
                shape = group.isupper()
                for i in range(len(seq)):
                    node = root
                    for j in range(i, min(i+8, len(seq))):
                        word = seq[j]
                        node = node.get("A" if shape and word.startswith("w") else word)
                        if node is None:
                            break
                        if "" in node:
                            if not corroborate:
                                return True
                            # Never infer intent from two path shapes alone. Both observations
                            # must be in this one input and be different dictionary entries.
                            if kind == "v" and not shape and len({w for w in seq[i:j+1] if w.startswith("w")}) >= 2:
                                return True
                            hits.add((shape, id(node)))
                            if len(hits) >= 2 and (kind == "v" or len({h[0] for h in hits}) == 2):
                                return True
        return False


def fit(positives, controls, *, minimum=6, limit=MAX_MODELS, separate=False):
    """Interpretable set cover. Both arguments are repeatable factories of (request ID, sample).
    Only distinct, previously missed positives count. No control may match a retained fragment.
    """
    from collections import Counter
    from heapq import heapify, heappop, heappush

    counts = Counter()
    seen = set()
    for ref, sample in positives():
        if ref in seen:
            continue
        seen.add(ref)
        counts.update(pieces(sample))
        if len(counts) > 2_000_000:
            raise ValueError("too many candidate windows")
    surviving = {item for item, n in counts.items() if n >= minimum}
    offered = len(surviving)
    del counts
    checked = 0
    for _, sample in controls():
        checked += 1
        if surviving:
            surviving.difference_update(pieces(sample))
    cover = {p: set() for p in surviving}
    for ref, sample in positives():
        if ref in seen:
            seen.remove(ref)
            for item in surviving.intersection(pieces(sample)):
                cover[item].add(ref)
    if seen:
        raise ValueError("inconsistent training stream")
    queue = [(-len(support), -len(p), p) for p, support in cover.items()]
    # A joint greedy cover can spend all evidence on just one side of a
    # corroborating rule. For local history reserve a budget for each alphabet.
    selected, recovered = [], set()
    for group in ((False, True) if separate else (None,)):
        pool = [item for item in queue if group is None or item[2][0].isupper() == group]
        heapify(pool)
        used = set()
        cap = limit if group is None else len(selected) + limit//2
        while pool and len(selected) < cap:
            negative, _, item = heappop(pool)
            candidates = cover[item] - used
            n = len(candidates)
            if n < minimum:
                continue
            if n != -negative:
                heappush(pool, (-n, -len(item), item))
                continue
            used.update(candidates)
            selected.append(list(item))
        recovered.update(used)
    return {"patterns": selected, "offered": offered, "vetoed": offered-len(surviving),
            "controls": checked, "recovered": len(recovered)}

def history(positives, controls):
    """Fall back to separate budgets only if one cover cannot corroborate even training hits."""
    for separate in (False, True):
        model = fit(lambda: iter(positives), lambda: iter(controls), separate=separate)
        if not model["patterns"]:
            break
        voter = Matcher(model["patterns"])
        recovered = set()
        for ref, sample in positives:
            if voter.hit(sample):
                recovered.add(ref)
                if len(recovered) >= 3:
                    return model["patterns"], "separate" if separate else "joint"
    raise ValueError("no corroborated positive history")


def cross_fit(program, samples):
    """Use every group as a clean control once. Equal forms stay in the same fold.

    Each entry is a protocol-stable hash and web_profile.sample. No label from
    independent replay enters either the threshold or the final normal profile.
    """
    profile, peaks = cross_fit_scores([program], samples)
    return profile, peaks[0]


def cross_fit_scores(programs, samples):
    """Share normal profiles, but calibrate each compatible scoring expression independently."""
    from . import web_profile as web
    web.require(1 <= len(programs) <= 2)
    program = programs[0]
    representation = (program.mapping, program.bands, program.orders)
    web.require(all(not p.timed and (p.mapping, p.bands, p.orders) == representation for p in programs))
    folds = [[] for _ in range(4)]
    for ref, sample in samples:
        folds[int(ref[:2], 16)//64].append(sample)
    web.require(all(len(rows) >= 20 for rows in folds))
    peaks = [[] for _ in programs]
    for held in folds:
        model = web.fit(program, [row for group in folds if group is not held for row in group])
        maxima = [0] * len(programs)
        for row in held:
            stats, _ = web.measure(program, model, row)
            for i, scorer in enumerate(programs):
                maxima[i] = max(maxima[i], web.risk(scorer, stats))
        for series, peak in zip(peaks, maxima):
            series.append(peak)
    model = web.fit(program, [sample for _, sample in samples])
    return model, peaks
