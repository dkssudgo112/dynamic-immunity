# Benchmarks

Offline measurements of the learning loop. Everything runs in memory against a private engine with a
simulated clock: no socket is opened and no real system is touched.

| Script | What it does | Needs |
|---|---|---|
| `learning_robustness.py` | Scripted rule writers, careful and careless, against poisoning, veto and planted-sample cases on a server and an agent | nothing |
| `live_writer.py` | The same server incident, with a connected model writing the rule | a connected model; each run is a handful of model calls |

```bash
PYTHONPATH=src python benchmarks/learning_robustness.py --reps 20 --json out.json --markdown out.md
PYTHONPATH=src python benchmarks/live_writer.py --runs 5 --coverage none --provider claude
```

`results/` holds the runs that [docs/evaluation.md](../docs/evaluation.md) reports. That page explains the
cases, the metrics and what the numbers do not show.
