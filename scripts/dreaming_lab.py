"""Accelerated SQLite soak test. Uses simulated days and an isolated home, never a live installation."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from dynamic_immunity import config, dreaming, memory, outcomes
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import evolution

DAYS = 2192  # Six calendar years from January 2020.


def run():
    start = 1577836800
    now = start
    promotions = withdrawals = restarts = recalled = 0
    with tempfile.TemporaryDirectory(prefix="defense-memory-") as temp:
        home = Path(temp)
        config.init_home(home, {"mode": "observe", "defender": {"providers": []}})

        def open_home():
            return Engine(home, clock=lambda: now)

        engine = open_home()
        try:
            # Learn a real candidate on local fictional workflows. No manual
            # edits to the library, the receipts or the promotion criteria.
            evolution.run(engine)
            method = engine.store.get("research_last")["methods"]["active"]
            for elapsed in range(DAYS):
                now = start + elapsed * dreaming.DAY
                if elapsed and elapsed % 31 == 0:
                    engine.store.close()
                    engine = open_home()
                    restarts += 1
                memory.prune(engine)
                outcomes.prune(engine)
                if elapsed == 370:
                    # Simulate loss of short-term search state after the
                    # original measurement is outside the retention window.
                    assert not memory.report(engine.store, kind="research")["entries"]
                    engine.store.put("evolution", {})
                snapshot = dreaming.run(engine)
                assert "skipped" not in snapshot
                assert "skipped" in dreaming.run(engine)
                assert not engine.store.antibodies()
                promotions += sum(lesson["since_day"] == snapshot["day"] for lesson in snapshot["deep"].values())
                withdrawals += len(snapshot["withdrawn"])
                if elapsed == 373:
                    assert snapshot["challenge"]["candidate"] == method
                    assert snapshot["challenge"]["trials"][0]["source"] == "library"
                    next_search = evolution.run(engine)["search"]
                    assert next_search["memory"]["candidate"] == method
                    recalled = elapsed
                # Three problem days, then a clean counterexample. Only
                # simulated channels supply evidence in this installation.
                phase = elapsed % 37
                if phase <= 3:
                    verdict = "gaps" if phase < 3 else "ok"
                    memory.record(engine, "arena", "simulation", verdict, seed=elapsed)
                    memory.record(engine, "drill", "replay", verdict, samples=12)
            stats = memory.report(engine.store, kind="dream")
            months = dreaming.months(engine)
            assert len(months) == dreaming.MONTHS and stats["counts"]["dream"] <= 367
            assert promotions > 0 and withdrawals > 0 and recalled
            assert not engine.store.antibodies()
            integrity = engine.store._all("PRAGMA integrity_check")[0][0]
            assert integrity == "ok"
            return {"source": "simulated clock and practice data in a temporary SQLite home",
                    "days": DAYS, "successful_sweeps": DAYS, "duplicate_sweeps_skipped": DAYS,
                    "database_reopens": restarts, "lessons_confirmed": promotions,
                    "lessons_withdrawn": withdrawals, "method_nominated_after_search_reset_day": recalled,
                    "retained_daily_receipts": stats["counts"]["dream"], "retained_months": len(months),
                    "live_rules_created": 0, "sqlite_integrity": integrity}
        finally:
            engine.store.close()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable checks.")
    print(json.dumps(run(), indent=2))
