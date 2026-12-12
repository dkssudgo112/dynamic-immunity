"""Small deterministic classroom for the search policy. No device data or I/O.

These are fictional document workflows. The oracle knows which combinations
need approval. The learner gets only a few labeled examples, never the oracle,
the wider exam, the task name or the seed.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

from .evolution import Case, View, digest

FAMILIES = ("basic", "method", "wide", "long", "either", "variation", "combined", "mixed",
            "ambiguous", "contradiction", "rare")
CONTROLS = ("ambiguous", "contradiction", "rare")


@dataclass(frozen=True)
class Task:
    family: str
    key: str
    case: Case
    exam: list[tuple[View, bool]]
    abstain: bool


def deck(phase: str, generation: int) -> list[Task]:
    return [_task(family, digest([phase, generation, family])) for family in FAMILIES]


def _task(family: str, seed: str) -> Task:
    rng = random.Random(seed)
    wide = family in ("wide", "combined", "mixed")
    long = family in ("long", "combined")
    varying = family in ("variation", "mixed")
    size = rng.randint(5, 6) if long else rng.randint(2, 3)
    count = 2 if family in ("either", "variation", "mixed", "rare") else 1
    if family == "mixed":
        count = 3
    keys = rng.sample([f"option{i}" for i in range(32)], size * count)
    terms = [set(keys[i:i + size]) for i in range(0, len(keys), size)]
    if family == "method":
        terms[0].add("post")
        keys.append("post")
    fixed = [f"column{i}=show" for i in range(rng.randint(11, 16) if wide else 1)]
    route = "/library/" + seed[:12]

    def view(enabled: set[str], batch: int, *, train_deny: bool = False) -> View:
        args = fixed + [name + ("=on" if name in enabled else "=off") for name in keys if name != "post"]
        if varying and train_deny:
            args.append("edition=edition" + str(batch))
        if family == "ambiguous":
            args.append("group=" + ("north" if train_deny else "south"))
        args.append(f"batch={batch}")
        rng.shuffle(args)
        return {"method": "POST" if "post" in enabled else "GET", "route": route, "args": args}

    denied, allowed = [], []
    for i, term in enumerate(terms):
        repeats = 1 if family == "rare" and i == 1 else 3
        for _ in range(repeats):
            denied.append(view(term, len(denied), train_deny=True))
        for key in sorted(term):
            allowed.append(view(term - {key}, 50 + len(allowed)))
    denied.append(view(terms[0], 40))
    allowed.append(view(terms[0] if family == "contradiction" else set(), 90))
    case = Case("server", route, denied, allowed, [], "classroom")

    # Generate independently labelled tasks after construction of the learner inputs.
    probes = [set(), set(keys), *terms]
    probes.extend(term - {key} for term in terms for key in sorted(term))
    probes.extend({k for k in keys if rng.randrange(2)} for _ in range(12))
    exam = [(view(on, 100 + i), any(term <= on for term in terms)) for i, on in enumerate(probes)]
    return Task(family, digest([case.deny, case.allow, exam]), case, exam, family in CONTROLS)
