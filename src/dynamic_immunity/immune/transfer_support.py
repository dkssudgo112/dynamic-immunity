"""Separate unsupported observations from errors when an entire recording is withheld."""
from __future__ import annotations

from collections import Counter, defaultdict

from .event_review import METRICS, Study
from .program import check


class SupportStudy(Study):
    """Additional evidence for the next research step, never a relaxed alert rule.

    The fitted cells, earlier alerts and three-owner/two-record thresholds are
    exactly those of Study. A proposed refinement must also survive the normal
    cases withheld with each recording. Only the new alerts are compared.
    """

    metrics = METRICS + ("short_sources", "short_records", "short_both", "near_normal")
    max_offers = 6

    def _eligible(self, stats):
        return super()._eligible(stats) and not stats["false_without_capture"]

    def _holdout(self, values, gain, before):
        # Count unique record/source pairs. Repeating an event cannot supply
        # another independent source. Remove all normal vetoes in the same fold.
        owners = defaultdict(set)
        records = defaultdict(set)
        vetoes = defaultdict(set)
        for value, (record, actor, y, _) in zip(values, self.cases, strict=True):
            if y:
                owners[value].add((record, actor))
                records[value].add(record)
            else:
                vetoes[value].add(record)
        within = Counter((value, rec) for value, pairs in owners.items() for rec, _ in pairs)
        stable = false = short_sources = short_records = short_both = near_normal = 0
        for i, (record, _, y, _) in enumerate(self.cases):
            value = values[i]
            if not value or i in before or (y and i not in gain):
                continue
            if len(vetoes[value]) > int(record in vetoes[value]):
                continue
            sources = len(owners[value]) - within[value, record]
            groups = len(records[value]) - int(record in records[value])
            if sources >= 3 and groups >= 2:
                stable += y
                false += 1 - y
            elif not y:
                # One further independent source in another record would
                # satisfy both thresholds. This is a risk marker, not an alert.
                near_normal += int(sources >= 2)
            elif groups >= 2:
                short_sources += 1
            elif sources >= 3:
                short_records += 1
            else:
                short_both += 1
        check(stable + short_sources + short_records + short_both == len(gain))
        return stable, false, short_sources, short_records, short_both, near_normal
