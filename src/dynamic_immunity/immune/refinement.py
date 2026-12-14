"""Induce new literal-boundary features from words introduced by a research model.

Only punctuation and an existing, model-authored stem can become program text.
Raw values, arbitrary tokens from traffic and source paths are not retained.
"""
from __future__ import annotations

import ast
from collections import defaultdict
import json
import re

from .. import memory
from ..innate import extractors
from . import discovery

DELIMITERS = frozenset("<>[](){}$;|/:.=!@")
TOKEN = re.compile("[a-z]{3,24}")


def qualifies(frozen, result):
    """Separate follow-up. Require fresh gains and retain every previous safety limit."""
    extractors.require(frozen["fingerprint"] == result["fingerprint"] == extractors.compile_source("web", frozen["source"]).key)
    scores = result["panels"]
    extractors.require(set(scores) == {"wcp", *discovery.BLIND["web"]})
    for name, row in scores.items():
        discovery.validate_score(row, "web", (73924, 65166) if name == "wcp" else discovery.BLIND["web"][name])
    if any(row["lost"] or row["new_cost"] * 10000 > row["negative"] for row in scores.values()):
        return False
    return scores["wcp"]["gained"] >= 5 and sum(scores[k]["gained"] for k in discovery.BLIND["web"]) >= 5


def vocabulary(study):
    discovery.frozen(study)
    extractors.require(study["card"]["surface"] == "web")
    words = set()
    for batch in study["rounds"]:
        for draft in batch["drafts"].values():
            for node in ast.walk(ast.parse(draft["source"])):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    words.update(TOKEN.findall(node.value))
    return words


class Boundaries:
    """Fit an OR of contextual features using diverse support and a hard counterexample veto."""
    def __init__(self, study):
        self.vocabulary = vocabulary(study)
        self.support = defaultdict(set)
        self.groups = defaultdict(set)
        self.vetoed = set()
        self.parent = memory.fingerprint(study)
        self.controls = 0

    def candidates(self, fields):
        pieces = set()
        for text in fields:
            for m in TOKEN.finditer(text):
                token = m[0]
                if token not in self.vocabulary:
                    continue
                left = text[m.start()-1:m.start()] if m.start() else ""
                right = text[m.end():m.end()+1]
                if left in DELIMITERS:
                    pieces.add(left + token)
                if right in DELIMITERS:
                    pieces.add(token + right)
                if left in DELIMITERS and right in DELIMITERS:
                    pieces.add(left + token + right)
        return pieces

    def miss(self, fields, group):
        for token in self.candidates(fields):
            # Count different contexts, not copies of the same input.
            for text in fields:
                start = text.find(token)
                if start >= 0:
                    self.support[token].add(memory.fingerprint(text[max(0, start-20):start+len(token)+20]))
                    self.groups[token].add(group)

    def prepare(self):
        self.pool = {s for s, contexts in self.support.items() if len(contexts) >= 4}

    def control(self, fields):
        self.controls += 1
        # Test the exact substring semantics of the deployed matcher.
        self.vetoed.update(s for s in self.pool if any(s in value for value in fields))
        self.pool.difference_update(self.vetoed)

    def finish(self):
        extractors.require(self.controls > 1000)
        # Prefer wider support and avoid spending several clauses on one stem.
        ranked = sorted(self.pool, key=lambda k: (-len(self.groups[k]), -len(self.support[k]), -len(k), k))
        chosen, stems = [], set()
        for token in ranked:
            stem = TOKEN.search(token)[0]
            if stem in stems:
                continue
            stems.add(stem)
            chosen.append(token)
            if len(chosen) == 8:
                break
        report = {"parent": self.parent, "observed": len(self.support), "vetoed": len(self.vetoed),
                  "controls": self.controls, "support": [len(self.support[k]) for k in chosen]}
        if chosen:
            source = "def extract(text):\n    return has(text, " + json.dumps(chosen) + ")"
            signal = extractors.compile_source("web", source)
            report.update(source=source, fingerprint=signal.key)
        return report
