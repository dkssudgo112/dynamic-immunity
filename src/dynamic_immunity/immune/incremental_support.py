"""Learn an additive rule only from the incidents that still need it."""
from __future__ import annotations

from collections import Counter, defaultdict

from .event_review import _accepted
from .transfer_support import SupportStudy


class IncrementalStudy(SupportStudy):
    """Keep all normal vetoes. Freeze the parent's decisions before each fit.

    Zero is the abstention value, so mapping a covered positive to zero
    excludes it both in the full fit and in each withheld-record check.
    Count earlier hits on the unmodified signal for overlap diagnostics.
    """

    metrics = SupportStudy.metrics + (
        "prior_dependent_gain", "prior_dependent_cells", "one_source_short", "minimum_sources",
    )

    def _fit(self, values, before):
        evidence = list(values)
        owners = defaultdict(set)
        counts = Counter()
        veto = {0}
        for i, (record, actor, incident, _) in enumerate(self.cases):
            value = values[i]
            if not incident:
                veto.add(value)
            elif i in before:
                evidence[i] = 0
            else:
                owners[value].add((record, actor))
                counts[value] += 1

        cells = _accepted(evidence, self.cases)
        removed = set(_accepted(values, self.cases)).difference(cells)
        lost = sum(counts[v] for v in removed)
        near = sum(counts[v] for v, pairs in owners.items() if v not in veto and len(pairs) == 2)
        weakest = min((len(owners[v]) for v in cells), default=0)
        return evidence, cells, (lost, len(removed), near, weakest)
