# Does an AI that changes its own learning method defend better?

This experiment tests the project's core hypothesis on generated services. A model writes a learner, sees where it
failed, and rewrites it for several generations. Later attacks on services it has never seen decide the score.

The first registered run did **not** support the hypothesis. Later generations improved, and seeing failures helped, but
revising the written procedure made no difference (-0.1 points) and three safety limits were missed. The full record,
including rejected designs, is in [docs/rsi-trial.ko.md](../../docs/rsi-trial.ko.md) (Korean). Numbers are in
[results/rsi](../results/rsi).

The follow-up replaces the written procedure with `study`, a program the model writes to analyse its own experience.
Its rules were committed before its results existed, and it met all of them (30 blocks, 30 unseen services):

| Later attacks stopped | First generation | Sixth generation |
|---|---|---|
| Rewrites its `study` every generation | 36.1% | 59.7% |
| Keeps its first `study` (added after the verdict) | 36.1% | 57.9% |
| Keeps the original method, plain counts | 36.1% | 56.2% |
| Sees no failures (12 blocks) | 35.2% | 46.9% |
| Strongest method without a model | | 50.6% |

Legitimate requests stopped stayed at 0.49%. Limits of this result:

- Test services are new but come from the same generator and share its regularity. Other environments, real services
  and third-party replication are untested.
- The method without a model was tuned on too narrow a grid. Retuned afterwards it stops 54.6%; the lead is then 5.1 points.
- The comparison with a kept first `study` (+1.8 points) was registered after the main result was known.
- First-generation detections are kept by design. Of what generations 2 to 5 stopped, 2.9% to 5.5% was lost by the sixth.

| File | Purpose |
|---|---|
| `sites.py` | Generates fictional services with authorization bugs and serves them on 127.0.0.1 |
| `grade.py` | Installs learned rules through the product's checks and grades them; methods without a model |
| `trial.py`, `main.py`, `assess.py` | First registered run and its decision rules |
| `method.py`, `proof.py`, `after.py` | Follow-up run, its decision rules and the kept-first-study comparison |
| `choose.py` | Next design, not yet run |
| `explore.py`, `explore3.py` | Design exploration on services already used; supports no claim |
| `house.py`, `house_method.py`, `house_plain.py`, `house_room.py` | Learning from the cases of other services, without a model |
| `live.py`, `live_main.py` | Learned rules behind the product's HTTP proxy |
| `outsider.py`, `decepticon.py`, `insider.py` | Attacker without source, attacker guided by Decepticon, defender with source |

## Run

Python 3.10 or later and a logged-in `claude` CLI are required. Model calls cost money: the first run used about 27 USD, the follow-up about 98 and `after.py` about 42.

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

## Learning from the cases of other services

A first measurement without a model and without registered criteria. Do the cases of earlier services help to write the first rules for a new one? `house.py` invents companies whose services forget the same check everywhere: which roles of parameters an unchecked path involves (scope, state, owner and so on) is the same in a whole company, while names and values differ. `reflect` looks back at a case and counts which roles set the attacks apart. `recall` explains a new attack and prefers what earlier cases had.

| Cases | Later attacks stopped | Together with the rules made without cases |
|---|---|---|
| None | 60.4% | |
| 1 service of the same company | 71.9% | 74.4% |
| 2 | 73.2% | 75.3% |
| 4 | 75.1% | 77.0% |
| 7 | 75.8% | 77.2% |
| 10 | 76.0% | 77.2% |
| 10 services of another company | 48.0% | 63.4% |

48 invented companies, four services each that the method had not met. Between 0.21% and 0.39% of the ordinary requests were refused.

- The cases of another company make the rules worse. So the rules made without cases always have to be kept as well.
- The premise is built into the generator. Whether the services of a real company forget the same checks is not known.
- With the same idea in plain Python, ten services bring 52.7% to 75.9% at the best of three settings, and knowing the habits of the company beforehand brings 91.6%.

```bash
python3 benchmarks/rsi/house_plain.py        # about ten seconds
python3 benchmarks/rsi/house_room.py         # the table above, about three minutes on 48 processes
```

`reflect` and `recall` run in the bounded language of the product (`immune/program.py`), but nothing in the product calls them yet.

## Next design: keep a learning method only if it teaches better

In `method.py` a new `study` replaces the old one every generation without a comparison. `choose.py` writes two answers
with the kept method and two with its successor, and replaces the method only when both new answers beat both old ones,
including on services no author has seen. The comparison arms spend the same number of calls. On stored exploration data,
treating methods of the same generation and arm as equal, this rule replaced one by chance in 60 of 360 comparisons
(17%; the comparisons overlap). It has not been run with a model yet, supports no claim, and is not connected to the product.
