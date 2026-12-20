"""A disjoint May–October task, read in the same local chronology."""
from pathlib import Path

from dynamic_immunity.control.model import require
from refinement_sources import read_month

INPUTS = Path(__file__).with_name("ranking_inputs.json")
FRESH = ("201405", "201406", "201407", "201408", "201409", "201410")


def month(directory, key, scratch):
    require(key in FRESH)
    # The pinned June archive omits June 23. Preserve the gap in calendar time.
    absent = (23,) if key == "201406" else ()
    return read_month(directory, key, scratch, INPUTS, test=key == FRESH[-1], absent=absent)
