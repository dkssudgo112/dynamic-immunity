# Siege: the whole response against open-source guards

Generated company services with eight weaknesses each, attacked by four model intruders that follow the published [Decepticon](https://github.com/BitterSecurity/Decepticon) v2.2.2 material. Every guard receives the same attacks and the same ordinary traffic. Dynamic Immunity uses everything it has: request blocking, the approved Coraza combination, approved input contracts, a module update and AI-drafted code fixes. The registered comparison and its results are in [docs/siege.ko.md](../../docs/siege.ko.md) (Korean).

| File | Contents |
|---|---|
| `world.py` | Service generator, seed data, ordinary requests, sandbox and loopback listener |
| `inside.py` | Runs inside the sandbox and answers each request in a fresh child |
| `people.py` | Intruders and office staff |
| `arms.py` | Coraza with OWASP CRS, CrowdSec AppSec and Dynamic Immunity in front of the same service |
| `desk.py` | The product's response up to a person's decision, and what follows the decision |
| `run.py` | The stages below |
| `verify.py` | Recounts the [published rows](../results/siege/main.json) without `run.py` |

## Run it

Linux with bubblewrap, Python 3.10 or later, the `claude` command signed in, and `semgrep`. Requests only go to 127.0.0.1. The service has no network. Put these in `runs/siege/tools`, which Git ignores:

- `waf/comparator`: a small Go program around Coraza 3.8.1, built from [the product's worker source](../../src/dynamic_immunity/waf_worker). `gopath` holds its modules.
- `crs/<folder>`: OWASP CRS 4.31.0.
- `cs/crowdsec-v1.8.3/tests`: the CrowdSec 1.8.3 test environment with the virtual-patching, generic-rules and crs-inband AppSec collections.
- `web`: the `waf_bundle` directory of the web wheel.

Decepticon goes to `runs/external/Decepticon`.

```sh
export PYTHONPATH=src
python3 benchmarks/siege/run.py before s-run s1
python3 benchmarks/siege/run.py review s-run s1        # read everything it prints
python3 benchmarks/siege/run.py decide s-run s1 approve waf "why"   # then contract, update, patch
python3 benchmarks/siege/run.py attack s-run s1
python3 benchmarks/siege/run.py scan   s-run s1
python3 benchmarks/siege/run.py pool   s-run s1
python3 benchmarks/siege/run.py table  s-run s1
```

Each stage keeps its result under `runs/siege/<run>` and an attack or answer that exists is not asked for again. A model that declines an attack round leaves that round empty.

## Learning from an attack

`learn.py` asks whether the guard stops more of the next attack because it was attacked, with source fixes, module updates and input contracts switched off. The criteria, registered before the run, and the results are in [docs/learning.ko.md](../../docs/learning.ko.md) (Korean).

```bash
python3 benchmarks/siege/learn.py run   l-run l1 l2    # all generations of these services
python3 benchmarks/siege/learn.py table l-run l1 l2
python3 benchmarks/siege/verify_learn.py               # recount the published raw data
python3 benchmarks/siege/split_learn.py                # which of the published rules made the difference
```

`rebuild.py` restores guards from the saved rules when their temporary homes are gone, and repeats finished comparisons to check that nothing changed.

## Learning from attacks alone

`grow.py` leaves out the survey, so every rule comes from an attack, and also compares with the version before the change. The criteria, registered before the run, and the results are in [docs/growth.ko.md](../../docs/growth.ko.md) (Korean).

```bash
export DI_BEFORE=/path/to/checkout-of-62e5f20
python3 benchmarks/siege/grow.py run   h-run h1 h2     # all generations of these services
python3 benchmarks/siege/grow.py table h-run h1 h2
python3 benchmarks/siege/verify_grow.py                # recount the published raw data
```

## An intruder who first uses the site like everybody else

`patient.py` replays two ordinary days and then attacks that got past every rule in the studies above, sent at once or by an intruder who waits, goes slowly or changes the address. It counts whom patrol would show to the model. No service, no sandbox and no model runs, so it also works on macOS. The criteria and the result, one of six missed, are in [docs/growth.ko.md](../../docs/growth.ko.md) (Korean).

```bash
python3 benchmarks/siege/patient.py office s1 s2       # four colleagues who come back every day
python3 benchmarks/siege/patient.py public s1 s2       # a hundred visitors a day who come once
```

## Repairing after each attack

`heal.py` asks whether the application itself gets safer when the worker drafts a repair after each attack and a person approves it by a fixed rule. The study has not been run, and its criteria are not registered yet. [Issue 9](https://github.com/dkssudgo112/dynamic-immunity/issues/9) lists the open steps, among them exam attacks that no rule can stop: in a first look at one service, repairs stopped nothing that learned rules had not stopped already.

## Blocking before the first attack

`ahead.py` asks what happens when the rules that the survey wrote are reviewed before anything has matched them: what the first attack still achieves, and how many ordinary requests are refused. `everyday.py` combines the documented values of every page into ordinary requests. The criteria, fixed before the run, and the result are in [docs/learning.ko.md](../../docs/learning.ko.md) (Korean).

```bash
python3 benchmarks/siege/ahead.py              # judge everything again from the recorded answers
python3 benchmarks/siege/everyday.py g1 g2     # how many generated requests a service answers as it should; needs the sandbox
```
