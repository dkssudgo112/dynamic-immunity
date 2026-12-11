# Benchmarks

Offline measurements of the learning loop. Everything runs in memory against a private engine with a
simulated clock: no socket is opened and no real system is touched.

| Script | What it does | Needs |
|---|---|---|
| `learning_robustness.py` | Scripted rule writers, careful and careless, against poisoning, veto and planted-sample cases on a server and an agent | nothing |
| `live_writer.py` | The same server incident, with a connected model writing the rule | a connected model; each run is a handful of model calls |
| `command_forms.py` | 139 command lines and 16 pairs of calls: does the agent gate tell "fetched content is executed" from a mention of it, or from a download that is read as data? | nothing; a second |
| `signals.py` | A decoy credential in other spellings, text hidden in invisible characters, `/proc` reads, scanner default headers | nothing; a second |
| `arena.py` | The arena over several seeds: a simulated attacker and the defence, generation by generation | nothing; about two minutes for 10 seeds |

```bash
PYTHONPATH=src python benchmarks/learning_robustness.py --reps 20 --json out.json --markdown out.md
PYTHONPATH=src python benchmarks/live_writer.py --runs 5 --coverage none --provider claude
PYTHONPATH=src python benchmarks/command_forms.py --misses
PYTHONPATH=src python benchmarks/signals.py --misses
PYTHONPATH=src python benchmarks/arena.py --seeds 10
```

`results/` holds the runs that [docs/evaluation.md](../docs/evaluation.md) reports. That page explains the
cases, the metrics and what the numbers do not show.
