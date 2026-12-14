"""Offline, request-phase comparison on the structured portion of the CRS test suite."""
from __future__ import annotations

import argparse
import base64
import json
import subprocess
from collections import Counter
from pathlib import Path
from time import perf_counter_ns

import yaml

from common import guard, paired, require_revision, timing
from dynamic_immunity.events import http_event

REV = "af4996c059bb1bdfc269f685b5c816d33027f242"
CORAZA = "v3.8.1"


def structured(root, skipped):
    for path in sorted(root.glob("tests/regression/tests/REQUEST-*/*.yaml")):
        doc = yaml.load(path.read_bytes(), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        if not doc:
            continue
        for case in doc["tests"]:
            if len(case["stages"]) != 1:
                skipped["multi_stage"] += 1
                continue
            stage = case["stages"][0]
            request = stage.get("input", {})
            if request.get("encoded_request") or request.get("autocomplete_headers") is False:
                skipped["wire_format"] += 1
                continue
            log = (stage.get("output") or {}).get("log", {})
            keys = [k for k in ("expect_ids", "no_expect_ids") if log.get(k) == [doc["rule_id"]]]
            if len(keys) != 1:
                skipped["other_expectation"] += 1
                continue
            headers = {str(k).lower(): str(v) for k, v in request.get("headers", {}).items()}
            if len(headers) != len(request.get("headers", {})):
                skipped["repeated_header"] += 1
                continue
            body = request.get("data", "").encode()
            headers.setdefault("host", "example.org")
            headers.setdefault("user-agent", "offline-comparator/1")
            headers.setdefault("accept", "*/*")
            if body:
                headers.setdefault("content-type", "application/x-www-form-urlencoded")
                headers.setdefault("content-length", str(len(body)))
            sample = {"Method": request.get("method", "GET"), "Target": request.get("uri", "/"),
                      "Version": request.get("version", "HTTP/1.1"), "Headers": sorted(headers.items()),
                      "Body": base64.b64encode(body).decode("ascii")}
            yield keys[0], path.parent.name.split("-")[1], doc["rule_id"], sample


def compare(cases, command):
    # Classification labels and expected IDs never travel to the comparator or the guard.
    raw = "".join(json.dumps(c[-1]) + "\n" for c in cases)
    output = subprocess.check_output(command, input=raw, text=True)
    remote = [json.loads(line) for line in output.splitlines()]
    rows = []
    with guard() as engine:
        for (label, family, rule, s), crs in zip(cases, remote, strict=True):
            body = base64.b64decode(s["Body"])
            headers = dict(s["Headers"])
            start = perf_counter_ns()
            event = http_event(s["Method"], s["Target"], headers, body, "192.0.2.1", dry_run=True, ts=1700000000.0)
            decision = engine.evaluate(event)
            elapsed = perf_counter_ns() - start
            rows.append({"label": label, "family": family, "rule_match": rule in (crs["Matched"] or []),
                         "crs": crs["Denied"], "di": decision.blocked, "crs_ns": crs["Nanos"], "di_ns": elapsed})
    return rows


def summarize(rows):
    report = {}
    for k in ("expect_ids", "no_expect_ids"):
        group = [r for r in rows if r["label"] == k]
        if not group:
            continue
        a, b = [r["crs"] for r in group], [r["di"] for r in group]
        report[k] = {"n": len(group), "crs_named_rule_matched": sum(r["rule_match"] for r in group),
                     "crs_blocked": sum(a), "di_blocked": sum(b), "paired_crs_then_di": paired(a, b)}
    return report


def go(*args):
    return subprocess.check_output(["go", *args], text=True, cwd=Path(__file__).resolve().parents[2] / "src/dynamic_immunity/waf_worker").strip()


def run(root, binary):
    skipped = Counter()
    cases = list(structured(root, skipped))
    if len(cases) + sum(skipped.values()) != 5176:
        raise ValueError("unexpected request corpus")
    mod = "github.com/corazawaf/coraza/v3"
    if go("list", "-m", "-f", "{{.Version}}", mod) != CORAZA:
        raise ValueError("unexpected dependency")
    conf = Path(go("list", "-m", "-f", "{{.Dir}}", mod)) / "coraza.conf-recommended"
    rows = compare(cases, [binary, conf, root])
    groups = sorted({r["family"] for r in rows})
    return {"revision": REV, "engine": "Coraza " + CORAZA, "inbound_threshold": 5, "paranoia_level": 1,
            "protocol": "in-memory, normalized request fields, single pass, no learning",
            "request_cases": 5176, "included": len(cases), "excluded": dict(skipped),
            "totals": summarize(rows),
            "decision_time": {k: timing([r[k + "_ns"] for r in rows]) for k in ("crs", "di")},
            "by_group": {k: summarize([r for r in rows if r["family"] == k]) for k in groups}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    root = require_revision(args.checkout, REV, "rules", "crs-setup.conf.example", "tests/regression/tests")
    print(json.dumps(run(root, args.binary.resolve()), indent=2))
