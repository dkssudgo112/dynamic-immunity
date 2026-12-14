"""Independent local refinement of failed web hypotheses. No model calls or network access."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
from unittest.mock import patch

from common import guard
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import discovery, refinement
from dynamic_immunity.innate import extractors
from features import crs_cases, web
import http_panels


def fields(method, target, headers, body):
    return http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000.0)


def fit(root, study):
    learner = refinement.Boundaries(study)
    negatives = []
    with patch.object(extractors, "published", return_value=()), guard() as previous:
        for group, positive, method, target, headers, body in crs_cases(root):
            event = fields(method, target, headers, body)
            values = event.view["target"], event.view["body"]
            if not positive:
                negatives.append(values)
            elif not previous.evaluate(event).blocked:
                learner.miss(values, group)
    learner.prepare()
    for negative in negatives:
        learner.control(negative)
    for positive, method, target, headers, body in http_panels.wcp(root, Counter(), fresh=2):
        event = fields(method, target, headers, body)
        learner.control((event.view["target"], event.view["body"]))
    return learner.finish()


def validate(root, frozen):
    detector = extractors.compile_source("web", frozen["source"])
    discovery.require(detector.key == frozen["fingerprint"])
    scores = {}
    # Include all held-out malicious cases and a different bucket of legitimate records.
    stats = Counter()
    metrics = dict.fromkeys(discovery.MEASURES, 0)
    with patch.object(extractors, "published", return_value=()), guard() as previous:
        for positive, method, target, headers, body in http_panels.wcp(root, stats, fresh=3, include_positive=True):
            event = fields(method, target, headers, body)
            metrics["positive" if positive else "negative"] += 1
            decision = previous.evaluate(event)
            discovery.require(not decision.shed and not event.view.get("unreadable"))
            if not positive and decision.blocked:
                metrics["cost"] += 1
            if not decision.blocked:
                metrics["missed"] += int(positive)
                if detector.trigger.matches(event.view):
                    metrics["gained" if positive else "new_cost"] += 1
    scores["wcp"] = metrics
    for panel in discovery.BLIND["web"]:
        scores[panel] = web(root, {detector.key: detector}, panel=panel)[1][detector.key]
    return {"fingerprint": detector.key, "panels": scores}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("study", type=Path)
    parser.add_argument("--verify", type=Path)
    args = parser.parse_args()
    data = json.loads(args.study.read_bytes())["data"]
    study = {k: data[k] for k in ("card", "rounds", "selected")}
    if args.verify:
        frozen = json.loads(args.verify.read_bytes())
        discovery.require(frozen["parent"] == discovery.frozen(study))
        output = validate(args.root, frozen)
    else:
        output = fit(args.root, study)
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
