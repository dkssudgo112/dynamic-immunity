"""Two synthetic review rounds. No source scanner, live feeds, model calls or approvals."""
from pathlib import Path
import time

from .. import config
from ..control.gaps import manifest, write_batch
from ..control.long_cases import DAY
from ..control.model import canonical, digest
from ..feeds import code_review


def create(directory, mode, *, long_term=False):
    home = Path(directory).resolve()
    home.mkdir(mode=0o700)
    root = home / "ledgers"
    root.mkdir(mode=0o700)
    stack = manifest(digest(["synthetic", mode]), ["audit", "endpoint"])
    plan = dict(mode=mode, directory=str(root), scope=stack["scope"], author="local", automatic=False)
    if long_term:
        plan["history_days"] = 180
        end = int(time.time()) - DAY
    if mode == "source":
        project = home / "project"
        project.mkdir(mode=0o700)
        (project / "reports.py").write_text("# Synthetic export service\n", encoding="utf-8")
        report = home / "claudecode-results.json"
        report.write_bytes(canonical(dict(repo="demo/reports", pr_number=1,
            analysis_summary=dict(review_completed=True), filtering_summary=dict(kept_findings=1),
            findings=[dict(file="reports.py", severity="HIGH", line=1, category="synthetic")])))
        plan["source"] = code_review.pin(None, project, {"reports.py": "database.bulk"}, report)
    else:
        plan["targets"] = ["database.bulk"]
    for i, period in enumerate(("train", "check", "feedback-2", "check-2", "incoming")):
        events, decisions, reviews = [], [], []
        start = end - ((4 - i) * 200 + 155) * DAY if long_term else 1700000000 + i * DAY

        def add(person, second, fact, verdict="normal", outcome="clear"):
            ref = dict(scope=stack["scope"], id=digest([period, person, fact]))
            at = start + second
            events.append(dict(ref, at=at, actor=digest([period, person]), fact=fact))
            decisions.append(dict(ref, tool="audit", decision=outcome))
            decisions.append(dict(ref, tool="endpoint", decision="clear"))
            if period != "incoming":
                reviews.append(dict(ref, reviewed_at=at + 900, verdict=verdict))

        for person in range(10 if i >= 2 else 8):
            outcome = {5: "block", 6: "alert", 7: "unknown"}.get(person, "clear")
            if long_term:
                if person != 3:
                    add(person, DAY, "iam.risk")
                add(person, 12 * DAY, "cloud.policy")
                if person != 4:
                    add(person, 35 * DAY, "host.process")
                day = 155 if person >= 8 else 60
                if person == 7 and period != "incoming":
                    day = 20
                normal = person in (3, 4)
                add(person, day * DAY, "database.bulk", "normal" if normal else "incident", outcome)
                if not normal and period != "incoming" and person != 7:
                    # Downstream event in the labelled replay only. It is never a prerequisite.
                    add(person, (day + 30) * DAY, "network.egress", "incident", "na")
                continue
            if person != 3:
                add(person, 10, "iam.risk")
            if person != 4:
                add(person, 80, "host.process")
            second = 50 if person == 7 and period != "incoming" else 460 if person >= 8 else 120
            add(person, second, "database.bulk",
                "normal" if person in (3, 4) else "incident", outcome)
        write_batch(root / period, stack, events, decisions, reviews)
    config.init_home(home, dict(mode="observe", feeds=dict(osv_enabled=False, kev=False),
                                defender=dict(providers=[]), defense_reviews={"reports": plan}))
    return dict(mode=mode, synthetic=True, service="reports", rounds=2, external_calls=0, enforcement=False)
