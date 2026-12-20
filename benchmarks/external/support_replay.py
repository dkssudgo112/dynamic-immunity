"""Verify the support-aware comparison against original summaries and a frozen trial."""
from __future__ import annotations

import argparse
from pathlib import Path

from dynamic_immunity.innate.web_profile import require
from event_review import PRIOR, digest, load, verify_capture
from event_transfer import ordered, past, transfers
from support_sources import evaluation
from support_study import STUDY, TRANSFER, verify_study


def expand(compact):
    # Identical decisions share a row rather than duplicating an entire report.
    arms = compact["arms"]
    values = {k: arms.get(v) if isinstance(v, str) else v for k, v in arms.items()}
    require(all(isinstance(v, dict) for v in values.values()))
    return dict(compact, arms=values)


def verify(training, regression, new, scratch):
    trial = load(STUDY)
    scores = load(TRANSFER)
    prior = load(PRIOR)
    seal = trial["seal"]
    require(digest(seal) == scores["seal"])
    previous = scores["earlier"]
    remaining = set(previous)
    observed = {}
    for name, rows in past(training):
        remaining.remove(name)
        observed[name] = verify_capture(name, ordered(rows, scratch), expand(previous[name]), seal, prior)
    verify_study(trial, [r for k in sorted(observed) for r in observed[k]])
    for name, rows in transfers(regression):
        remaining.remove(name)
        verify_capture(name, ordered(rows, scratch), expand(previous[name]), seal, prior)
    require(not remaining)
    remaining = set(scores["records"])
    for name, rows in evaluation(new, scratch):
        remaining.remove(name)
        verify_capture(name, rows, expand(scores["records"][name]), seal, prior)
    require(not remaining)
    print("Verified old decisions and both new cohorts. No policies changed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for folder in ("training", "regression", "new"):
        parser.add_argument(folder, type=Path)
    parser.add_argument("--scratch", required=True, type=Path)
    verify(**vars(parser.parse_args()))
