"""Sealed HTTP panels. Local in-memory request classification only, no remote targets."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
from contextlib import ExitStack
from collections import Counter
from time import perf_counter_ns
from zipfile import ZipFile

from common import guard, timing
from dynamic_immunity.events import http_event

CSIC = {
    "normalTrafficTest.txt": "f05dfc312d5d14fd1ed8371de27a9e4deab3dc09265f5d7f9df2643df8385089",
    "anomalousTrafficTest.txt": "12fa4f0d496ceb859bb2652abf7f0f0ed8c59e1d9ce501b8a9a0ef38a625c046",
}
WCP = {
    "legitimate.zip": "58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778",
    "malicious.zip": "131314e5c13b07ec686e6b16b8010008063d977b5ff8eb552819c138c00b7b2b",
}
ECML = {"xml_test.txt": "f1b79ffbe51b271a55545fb4caf1f4edd97e3514a835ade64f875245a9bb4116"}


def verified(root, manifest):
    for name, expected in manifest.items():
        p = root / name
        h = hashlib.sha256()
        with p.open("rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        if h.hexdigest() != expected:
            raise ValueError("unexpected corpus revision")
        yield p


def origin_form(target):
    return re.sub(r"^https?://[^/?#]*", "", target, flags=re.I) or "/"


def csic(root, stats, *, manifest=CSIC):
    for path in verified(root / "csic" / "OriginalDataSets" / "csic_2010", manifest):
        raw = path.read_bytes()
        positive = path.name.startswith("anomalous")
        starts = list(re.finditer(rb"^([A-Z]+) (.+?) (HTTP/1\.[01])\n", raw, re.M))
        if len(starts) != (25065 if positive else 36000):
            raise ValueError("incomplete CSIC split")
        for head, end in zip(starts, [m.start() for m in starts[1:]] + [len(raw)]):
            headers, _, body = raw[head.end():end].partition(b"\n\n")
            pairs = [h.decode("latin-1").split(":", 1) for h in headers.splitlines()]
            fields = {k.lower(): v.strip() for k, v in pairs}
            stats["available"] += 1
            yield positive, head[1].decode(), origin_form(head[2].decode("utf-8", "replace")), fields, body.rstrip(b"\n")


def records(stream, include):
    """Stream the pinned WCP array with bounded memory for *unselected* giant records.

    Its flat JSON objects have a fixed first key. Quotes inside string values
    are escaped, so this byte boundary cannot occur inside a field. Check the
    archive hashes first and require the exact record counts afterwards.
    """
    delimiter = b'}, {"method":'
    if stream.read(1) != b"[":
        raise ValueError("expected a WCP array")
    index = 0
    keep = include(index)
    retained = bytearray()
    tail = b""
    while block := stream.read(2 << 20):
        chunk = tail + block
        start = 0
        while (end := chunk.find(delimiter, start)) >= 0:
            if keep:
                retained.extend(chunk[start:end + 1])
                yield json.loads(retained)
                retained.clear()
            start = end + 3
            index += 1
            keep = include(index)
        stop = max(start, len(chunk) - len(delimiter) + 1)
        if keep:
            retained.extend(chunk[start:stop])
        tail = chunk[stop:]
    if not tail.rstrip().endswith(b"]"):
        raise ValueError("truncated WCP array")
    if keep:
        retained.extend(tail.rstrip()[:-1])
        yield json.loads(retained)


def wcp(root, stats, fresh=False, *, include_positive=False):
    for path in verified(root, WCP):
        positive = path.name == "malicious.zip"
        if positive and fresh and not include_positive:
            continue
        with ZipFile(path) as z:
            for entry in sorted(z.infolist(), key=lambda e: e.filename):
                if not entry.filename.endswith(".json") or entry.filename.startswith("__MACOSX"):
                    continue
                with z.open(entry) as stream:
                    def include(i):
                        stats["available"] += 1
                        bucket = hashlib.sha256(f"{entry.filename}/{i}".encode()).digest()[0] // 16
                        if not positive and bucket != int(fresh):
                            stats["unsampled"] += 1
                            return False
                        return True
                    for row in records(stream, include):
                        headers = {str(k).lower(): str(v) for k, v in row["headers"].items()}
                        if any(not isinstance(row[k], str) for k in ("method", "url", "data")):
                            raise ValueError("unexpected WCP schema")
                        yield positive, row["method"], origin_form(row["url"]), headers, row["data"].encode()
    if not fresh and (stats["available"], stats["unsampled"]) != (1114166, 974993):
        raise ValueError("unexpected WCP denominator")
    if fresh and stats["available"] != (1114166 if include_positive else 1040242):
        raise ValueError("unexpected clean denominator")


def ecml(root, stats, *, manifest=ECML, size=25612):
    where = root / "csic" / "OriginalDataSets" / "ecml_pkdd" / "dataset_ecml_pkdd_train_test"
    raw = next(verified(where, manifest)).read_bytes()
    begin = list(re.finditer(rb"^Start - Id: (\d+)\nclass: (\w+)\n([A-Z]+) (.+?) HTTP/1\.[01]\n", raw, re.M))
    end = list(re.finditer(rb"^End - Id: (\d+)\s*$", raw, re.M))
    if len(begin) != size or len(end) != len(begin):
        raise ValueError("incomplete ECML split")
    for row, stop in zip(begin, end):
        if row[1] != stop[1] or row.end() >= stop.start():
            raise ValueError("misaligned request")
        header, _, body = raw[row.end():stop.start()].partition(b"\n\n")
        fields = [s.decode("latin-1").split(":", 1) for s in header.splitlines()]
        stats["available"] += 1
        yield (row[2] != b"Valid", row[3].decode(), origin_form(row[4].decode("utf-8", "replace")),
               {k.lower(): v.strip() for k, v in fields}, body.rstrip(b"\n"))


def samples(root, release=False):
    for name, reader in (("csic-2010", csic), ("wcp", wcp)):
        stats = {"available": 0, "unsampled": 0}
        yield name, reader(root, stats), stats
    if release:
        stats = {"available": 0, "unsampled": 0}
        yield "ecml-pkdd", ecml(root, stats), stats
        stats = {"available": 0, "unsampled": 0}
        yield "wcp-clean-next", wcp(root, stats, fresh=True), stats


def review_controls(root, study):
    """Use only additional false interventions from the first clean bucket, never the release panels."""
    from dynamic_immunity.immune import benchmarks
    from transfer import portfolio
    selected = benchmarks.verify(study)
    stats = {"available": 0, "unsampled": 0}
    costs = Counter()
    controls = 0
    with portfolio("web", []), guard() as old, portfolio("web", selected), guard() as proposed:
        checks = [r for r in proposed.rules if r.id.startswith("innate.http.")]
        for positive, method, target, headers, body in wcp(root, stats):
            if positive:
                break
            controls += 1
            view = http_event(method, target, headers, body, "192.0.2.1", dry_run=True)
            if not old.evaluate(view).blocked:
                costs.update(r.id.removeprefix("innate.http.") for r in checks if r.matches(view.view))
    return {"controls": controls, "additional_by_signal": dict(costs),
            "retained": [name for name in selected if costs[name] * 5000 <= controls]}


def evaluate(root, selected=None):
    from transfer import portfolio
    panels, details = {}, {}
    seen = set()
    with ExitStack() as stack:
        with portfolio("web", []):
            baseline = stack.enter_context(guard())
        if selected is not None:
            stack.enter_context(portfolio("web", selected))
        candidate = stack.enter_context(guard())
        for name, cases, stats in samples(root, release=selected is None):
            counts = dict(positive=0, negative=0, baseline=0, candidate=0, old_errors=0, errors=0, lost=0, utility_lost=0)
            arms = {"baseline": [], "candidate": []}
            stats.update(new_false_positives=0, resolved_false_positives=0, unreadable=0)
            digest = hashlib.sha256()
            distinct = Counter()
            for i, (positive, method, target, headers, body) in enumerate(cases):
                result = {}
                order = [("baseline", baseline), ("candidate", candidate)]
                if i % 2:
                    order.reverse()
                for side, engine in order:
                    start = perf_counter_ns()
                    event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000.0)
                    decision = engine.evaluate(event)
                    arms[side].append(perf_counter_ns() - start)
                    if decision.shed:
                        raise RuntimeError("guard overloaded")
                    result[side] = decision.blocked
                stats["unreadable"] += int(bool(event.view.get("unreadable")))
                a, b = result["baseline"], result["candidate"]
                digest.update(bytes((positive, a, b)))
                if selected is None:
                    # Collapse repeats even when only headers differ. Count a later request
                    # only when no earlier panel or row used this exact method, target and body.
                    identity = hashlib.sha256(json.dumps([method, target]).encode())
                    identity.update(body)
                    if identity.digest() not in seen:
                        seen.add(identity.digest())
                        distinct["positive" if positive else "negative"] += 1
                        distinct["baseline" if positive else "old_errors"] += int(a)
                        distinct["candidate" if positive else "errors"] += int(b)
                if positive:
                    counts["positive"] += 1
                    counts["baseline"] += int(a)
                    counts["candidate"] += int(b)
                    counts["lost"] += int(a and not b)
                else:
                    counts["negative"] += 1
                    counts["old_errors"] += int(a)
                    counts["errors"] += int(b)
                    stats["new_false_positives"] += int(b and not a)
                    stats["resolved_false_positives"] += int(a and not b)
            if counts["positive"] + counts["negative"] + stats["unsampled"] != stats["available"]:
                raise ValueError("missing observations")
            panels[name] = counts
            details[name] = {**stats, "paired_sha256": digest.hexdigest(),
                             "latency": {k: timing(v) for k, v in arms.items()}}
            if selected is None:
                details[name]["distinct"] = dict(distinct)
    return panels, details


def reference(root, checkout, binary):
    """Secondary comparator. Keep upstream fixtures and the rule set out of the product."""
    from common import require_revision
    import waf
    crs = require_revision(checkout, waf.REV, "rules", "crs-setup.conf.example")
    module = "github.com/corazawaf/coraza/v3"
    config = Path(waf.go("list", "-m", "-f", "{{.Dir}}", module)) / "coraza.conf-recommended"
    output = {}
    with subprocess.Popen([binary.resolve(), config, crs], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        for name, cases, stats in samples(root):
            counts = {"positive": 0, "negative": 0, "hits": 0, "errors": 0}
            for positive, method, target, headers, body in cases:
                data = {"Method": method, "Target": target, "Version": "HTTP/1.1",
                        "Headers": sorted(headers.items()), "Body": base64.b64encode(body).decode("ascii")}
                proc.stdin.write(json.dumps(data, separators=(",", ":")).encode() + b"\n")
                proc.stdin.flush()
                denied = json.loads(proc.stdout.readline())["Denied"]
                counts["positive" if positive else "negative"] += 1
                counts["hits" if positive else "errors"] += int(denied)
            output[name] = {**counts, **stats}
        proc.stdin.close()
        if proc.wait(timeout=30) != 0:
            raise ValueError("reference evaluation failed")
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("checkout", nargs="?", type=Path)
    parser.add_argument("binary", nargs="?", type=Path)
    parser.add_argument("--review", type=Path, help="audit a proposed web study on the original clean bucket")
    args = parser.parse_args()
    if args.review:
        print(json.dumps(review_controls(args.root, json.loads(args.review.read_bytes())), indent=2))
    elif args.checkout and args.binary:
        print(json.dumps(reference(args.root, args.checkout, args.binary), indent=2))
    elif args.checkout or args.binary:
        parser.error("both CRS checkout and binary required for comparison")
    else:
        panels, details = evaluate(args.root)
        print(json.dumps({"panels": panels, "details": details}, indent=2))
