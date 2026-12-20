"""One change to the sealed follow-up task: which normal-relative cases should teach the next round?"""
from __future__ import annotations

from dynamic_immunity.control.model import require
from dynamic_immunity.immune.corroboration import FIXED, Study
from dynamic_immunity.immune.normal_history import FIELDS, SUPPORT, NormalStudy, valid_projection
import corroboration_study as common

SYSTEM = """Design compact evidence projections and the next learning procedure for offline defense.
Only anonymous training summaries are available. No tools, code or free text. Every policy preserves
two scheduled reviews per active hour and every original advisory. For each adjudicated incident there
is at most one additional opportunity after confirmation (one hour after review). The first subsequent
event with the same action within 24h is protected. A different event with the same actor may qualify
if at least one prior second has been seen since activation, and it has the same peer, a repeated peer,
gap <=300s or two earlier observations in an hour. Primary warning decisions are delayed one hour.
The previous study saw normal and incident outcomes with identical observations when action was
unavailable. Artificially hiding an action during training is weak support on its own. Test which
comparisons with previously confirmed normal events help recover missed incidents on new actors and
dates, without any new normal or unknown warnings. Few negatives and one dominant actor. Never assume
a missing reference or an unusual interval establishes risk. Use only observed evidence.

Output two DISTINCT sets of 3 to 8 distinct numeric feature indices, each INCLUDING 16 and 22 and at
least one of 0..15 except 4. Each proposed set defines cells by exact equality of those bits. Do not
repeat proposals. The engine learns cells with at least two distinct (record, actor) pairs from
not-yet-covered positives and support in both temporal halves across records. No cell with both 16
and 22 zero. Any normal or unknown in either original or masked view vetoes that cell. In a separate
fit on first halves only, any new normal or unknown in second halves vetoes the proposal. Parent
alerts survive. Prefer useful recovery on different subjects and on sparse inputs. Consider different
normal-relative timing signals. There is no benefit in matching a subgroup without any observations.

32 bits: 0 peer equals incident peer, 1 peer repeated since activation, 2 same known action as incident,
3 repeated known action, 4 missing action, 5/6/7 gap <=60/300/3600 seconds, 8 two earlier seconds in last
hour, 9 three earlier seconds in five minutes, 10 at least three peers, 11 two observations with one peer,
12 same for known action, 13 within five minutes of activation, 14 over an hour since activation,
15 earlier approved incident on actor, 16 prior original warning confirmed true, 17 prior warning false,
18 normal review since activation, 19 previous two nonzero intervals similar. Mask sets 4 and clears 2,3,12.
20 past normal actor, 21 peer in normal history, 22 has measured normal intervals, 23 at least three such
intervals, 24 current gap <=1/4 normal median, 25 between 1/2 and 2x median inclusive, 26 >2x median,
27 below shortest observed normal gap, 28 clock time within one hour of a normal time of day, 29 has a
measured normal gap on this peer, 30 like 24 on this peer, 31 like 25 on this peer. Normal history uses
up to 12 distinct seconds of strictly earlier adjudicated normal events within 90 days, on that actor.
A gap is elapsed time to the preceding distinct second of activity on this actor. Median is lower median.

Choose NEXT round's focus: missed, no_prior (without 16), after_hit (16), masked misses, or overlap
(normal controls). Choose next support filter for which positive examples can teach a cell. all = both
views, observed = unmasked only, timed = 22, departure = 22 without 25 or 31, accelerated = 24 or 27 or
30, confirmed = 16, new_peer = 22 without 21, cold = no 16, well_sampled = 23, masked_shift = unmasked
or 16 or 24 or 27. Negatives are never filtered. Choose a 15-integer order vector (-32 to 32) for the
next proposal ranking. Higher dot product wins, nonpositive abstains. Fixed uses all, missed and ranks
lexicographically by the first four metrics. Both paths share the same proposal pool and evidence.

Profiles are [count,32 bit percentages] or [] below 5. History entries are [features,fixed,revised],
starting with four manual references. Each result is [15 metrics,future error count,eligible].
Incremental metrics in order: actors, masked actors, later hits also reproduced by fitting on earlier
data, hits, masked hits, recordings, hits outside largest contributing recording, hits shared across
views, actors not covered before, hits with prior confirmed warning, hits without one, late hits, cells,
weakest cell's independent pairs, cells vetoed by negative history. Use failures to choose both an
immediate defensive projection and a different procedure for the next round. Output only JSON."""


def nonai():
    # Fixed before model authoring. All methods get the same number of projections.
    combos = [[0, 1, 2, 3, 21], [5, 6, 8, 13, 24], [0, 1, 8, 25], [2, 3, 6, 14, 27],
              [0, 3, 5, 15, 23], [1, 3, 7, 10, 26], [0, 5, 13, 28], [1, 4, 6, 8, 29],
              [3, 6, 10, 24, 27], [0, 1, 3, 6, 13, 23], [1, 2, 3, 13, 15, 25],
              [0, 2, 4, 6, 15, 26], [1, 5, 6, 8, 14, 24], [0, 1, 3, 5, 8, 27]]
    return [sorted([*row, 16, 22]) for row in combos]


def schema():
    return common.schema(fields=FIELDS, support=SUPPORT, minimum=3)


def validate(answer):
    common.validate(answer, fields=FIELDS, support=SUPPORT)
    require(all(valid_projection(answer[k]) for k in ("left", "right")))
    return answer


def run(rows, author):
    rows = list(rows)
    trial = common.run(rows, author, study=NormalStudy, manual_pool=nonai, check=validate, system=SYSTEM)
    # Remove measured intervals under otherwise identical fixed fitting. Keep the previous
    # decision point in comparisons so each difference can be attributed to a specific round.
    for arm, lab, allowed in (("legacy", Study(rows), set(range(20))),
                              ("presence", NormalStudy(rows), {*range(20), 22})):
        parent = "base"
        for step in trial["steps"]:
            pool = {k: [x for x in values if x in allowed] for k, values in step["pool"].items()}
            step["parents"][arm] = parent
            parent, _ = lab.select(parent, pool, FIXED)
            key = arm + "_" + parent
            step["chosen"][arm] = key
            trial["policies"][key] = lab.paths[parent][0]
            trial["coverage"][key] = [sum(m == v for _, m in lab.decisions[parent][0]) for v in (0, 1)]
    return trial
