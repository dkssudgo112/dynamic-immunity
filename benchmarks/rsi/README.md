# Does an AI that changes its own learning method defend better?

This experiment tests the project's core hypothesis on generated services. A model writes a learner, sees where it
failed, and rewrites it for several generations. Later attacks on services it has never seen decide the score.

The first registered run did **not** support the hypothesis. Later generations improved, and seeing failures helped, but
revising the written procedure made no difference (-0.1 points) and three safety limits were missed. The full record,
including rejected designs, is in [docs/rsi-trial.ko.md](../../docs/rsi-trial.ko.md) (Korean). Numbers are in
[results/rsi](../results/rsi).

A follow-up replaces the written procedure with `study`, a program the model writes to analyse its own experience.
Its rules are committed before its results exist.

| File | Purpose |
|---|---|
| `sites.py` | Generates fictional services with authorization bugs and serves them on 127.0.0.1 |
| `grade.py` | Installs learned rules through the product's checks and grades them; methods without a model |
| `trial.py`, `main.py`, `assess.py` | First registered run and its decision rules |
| `method.py`, `proof.py` | Follow-up run and its decision rules |
| `explore.py`, `explore3.py` | Design exploration on services already used; supports no claim |
| `live.py`, `live_main.py` | Learned rules behind the product's HTTP proxy |
| `outsider.py`, `decepticon.py`, `insider.py` | Attacker without source, attacker guided by Decepticon, defender with source |

## Run

Python 3.10 or later and a logged-in `claude` CLI are required. Model calls cost money: the first run used about 27 USD.

```bash
PYTHONPATH=src python3 benchmarks/rsi/proof.py proof.json freeze
PYTHONPATH=src python3 benchmarks/rsi/proof.py proof.json run
```

Answers are cached under `runs/rsi/`, which Git ignores. Rerunning the same command resumes. `run` refuses to start if
code or settings changed after `freeze`.

## Safety

Models run without tools or files. They write requests as text, and this code sends them only to 127.0.0.1. Services,
records and traffic are synthetic. When a model declines to write attacks, it is not asked again and the gap is
reported. Use these scripts only against the bundled services.

`decepticon.py` reads prompt files from a separate clone of [Decepticon](https://github.com/BitterSecurity/Decepticon)
v2.2.2 (Apache-2.0) in `runs/external/Decepticon`. None of its text or code is copied into this repository, and its
agents and containers are not run.
