"""Small synthetic, multi-tool ledgers. This fixture never contacts a provider."""
from pathlib import Path

from ..control.gaps import manifest, write_batch
from ..control.model import digest


def create(folder):
    folder = Path(folder)
    folder.mkdir(mode=0o700)
    scope = digest("demo organization")
    tools = ["edr", "iam", "waf"]
    stack = manifest(scope, tools)
    for i, period in enumerate(("train", "check", "drift", "incoming")):
        events, decisions, reviews = [], [], []
        start = 1700000000 + i * 86400

        def event(person, second, fact, verdict, values):
            ref = dict(scope=scope, id=digest([period, person, second]))
            events.append(dict(ref, at=start + second, actor=digest([period, person]), fact=fact))
            for tool, decision in zip(tools, values, strict=True):
                decisions.append(dict(ref, tool=tool, decision=decision))
            if period != "incoming" and verdict:
                reviews.append(dict(ref, verdict=verdict, reviewed_at=start + second + 900))

        for person in range(8):
            # Each single prerequisite also occurs before legitimate activity.
            if person != 3:
                event(person, 10, "iam.risk", "normal", ("na", "clear", "na"))
            if person != 4:
                event(person, 80, "host.process", "normal", ("clear", "na", "na"))
            verdict = "normal" if person in (3, 4) or (person == 2 and period == "drift") else "incident"
            if person == 5:
                values = ("alert", "na", "clear")
            elif person == 6:
                values = ("clear", "na", "block")
            elif person == 7:
                # A confirmed incident with no WAF reading is unresolved.
                values = ("clear", "na", "unknown")
                event(person, 50, "web.sensitive", verdict, values)
                continue
            else:
                values = ("clear", "na", "clear")
            event(person, 120, "web.sensitive", verdict, values)
        write_batch(folder / period, stack, events, decisions, reviews)
    return dict(mode="synthetic", enforcement=False, model_calls=0,
                batches=["train", "check", "drift", "incoming"])
