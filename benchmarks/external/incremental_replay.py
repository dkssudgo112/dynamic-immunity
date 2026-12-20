"""Reproduce the sealed, credential-free comparison on the original connection summaries."""
from __future__ import annotations

import argparse
from pathlib import Path

from dynamic_immunity.innate.web_profile import require
from event_review import PRIOR, digest, load, verify_capture
from event_transfer import ordered, past, transfers
from incremental_sources import evaluation
from incremental_study import STUDY, TRANSFER, verify_study
from support_replay import expand
from support_sources import evaluation as earlier_test


def unpack(record, comparisons):
    """Identical decisions alias a single row. Restore explicitly declared zero differences."""
    row = expand(record)
    changes = row["contrasts"]
    require(set(changes).issubset(comparisons))
    for pair in comparisons:
        a, b = pair.split("-")
        if pair not in changes:
            require(row["arms"][a]["matched"] == row["arms"][b]["matched"])
    return dict(row, contrasts={k: changes.get(k, [[0, 0, 0], [0, 0, 0]]) for k in comparisons})


def verify(training, regression, previous, new, scratch):
    data, scores, prior = load(STUDY), load(TRANSFER), load(PRIOR)
    seal = data["seal"]
    require(digest(seal) == scores["seal"])
    pairs = scores["comparisons"]
    require(len(pairs) == len(set(pairs)) and {"fixed-original", "revised-fixed", "revised-blind",
                                                "revised-prior_revised", "refit_fixed-prior_fixed"} <= set(pairs))
    outstanding = set(scores["earlier"])

    def check(name, stream, group):
        outstanding.remove(name)
        return verify_capture(name, stream, unpack(scores[group][name], pairs), seal, prior)

    history = {k: check(k, ordered(stream, scratch), "earlier") for k, stream in past(training)}
    verify_study(data, [case for k in sorted(history) for case in history[k]])
    for k, stream in transfers(regression):
        check(k, ordered(stream, scratch), "earlier")
    for k, stream in earlier_test(previous, scratch):
        check(k, stream, "earlier")
    require(not outstanding)
    outstanding = set(scores["records"])
    for k, stream in evaluation(new, scratch):
        check(k, stream, "records")
    require(not outstanding)
    print("Verified all prior and new recordings. No model or policy update.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for folder in ("training", "regression", "previous", "new"):
        parser.add_argument(folder, type=Path)
    parser.add_argument("--scratch", required=True, type=Path)
    verify(**vars(parser.parse_args()))
