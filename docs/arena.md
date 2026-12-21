# The arena

A drill replays what the guard already stopped. The arena lets both sides change. A simulated attacker rewrites one attack in ways an application might still accept, keeps what gets through and builds on it. The defence sees the part of the campaign that was noticed, writes rules through the same lifecycle as in production, and the next day starts. It is a way to watch the learning loop lose or win an arms race before a real one starts, and it has already changed this engine ([evaluation.md](evaluation.md), fourth round).

The server sparring run works in memory. No request leaves the process, nothing is sent to the protected server, and the live database, notifications and rules are not touched. With a model on either side, what that model is asked goes to its provider: for the attacker that is what it tried and what came back.

```bash
immunity arena                                   # server side, a typical application, 8 simulated days
immunity arena --profile lenient --generations 12 --seed 7
immunity arena --attacker scanner                # an agent that drives ordinary scanners
immunity arena --attacker reader --source-decoy  # an agent that read the source, and a decoy credential where it reads
immunity arena --attacker swarm --early          # a planner with workers that re-plans within the day
immunity arena --attacker model --attacker-provider anthropic --attacker-model MODEL_ID   # a model that invents its own rewrites
immunity arena --writer model                    # the connected AI defender writes the rules
immunity arena --surface league                  # current decision plane and synthetic training
immunity arena --surface agent                   # spellings of "fetched content runs" against the agent gate
immunity arena --surface exfil                   # a decoy credential leaving in layers of encoding
PYTHONPATH=src python benchmarks/arena.py --seeds 10   # the tables in evaluation.md
```

## The three parts

| Part | What it is | Why it is built this way |
|---|---|---|
| Model application | A notes service with one sensitive capability, `/api/export?scope=all&fmt=raw`, and its own request parser. A profile says which spellings it accepts: a trailing slash, parameters in a form or JSON body, `name[]`, padded values, path parameters, a format suffix, an alias prefix | It is the judge of "this variant still works", so it shares no code with the guard. A judge that normalised requests the way the guard does could never find a difference between the two |
| Attacker | A search over 20 named rewriting operators. It learns only what a real attacker could see: refused or not, data or not. What got through is used again and extended | Each operator keeps the request's meaning for an application with the matching tolerance, and a variant the application no longer reads as the attack counts as broken, not as an escape |
| Defence | A private copy of your configuration and active rules, with an in-memory store and its own clock. Rules are written by the built-in synthesizer and go through replay, observation and promotion | The same code path as production. Only the observation period differs: half a day, so that one generation is one day |

Half of the campaign's addresses are noticed by default (`--notice 0.5`): a second, careless address of the same campaign trips a decoy and then sends the same spelling. That is the only way the defence gets to see anything. The other half is quiet.

## Who attacks

The default attacker is a campaign from many addresses, half of them careless. Two more follow what the prompts and limits of two open-source testing agents say such an agent does. Neither agent was run; these are models of them.

| `--attacker` | Modelled on | What it does | What the defence gets to see |
|---|---|---|---|
| `search` | a campaign behind a pool of addresses | every spelling from a fresh address; a share of the addresses also trips a decoy (`--notice`) | the careless share |
| `scanner` | [PentAGI](https://github.com/vxcontrol/pentagi): its prompts name the tools and set no user-agent, rate or delay | one address a day runs a directory wordlist with a scanner's default header, then tries its spellings | everything, from the first request |
| `reader` | [Shannon](https://github.com/KeygraphHQ/shannon): it reads the source first, requests only routes that exist, and does not rotate addresses | one address a day goes straight to the route and tries its spellings quietly | nothing, unless `--source-decoy` |
| `swarm` | ARTEX, as public write-ups describe it: a planner, parallel workers, and a refusal that "does not exhaust an intent" | four addresses a day share one plan, which is revised three times within the day; every worker uses at once what any worker found; a share of the workers trips a decoy | the careless workers |

The scripted swarm follows historical write-ups. The newer league uses independently implemented scheduling and evidence tracking informed by the [BaaRai continuation](https://github.com/BaaRai/ARTEX/tree/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848). No ARTEX worker runs here.

These four are scripted: they search a set of rewrites that is given, and a run with the same seed gives the same figures. The fifth is not.

### A model as the attacker

`--attacker model` has a language model attack ([`immune/model_attacker.py`](../src/dynamic_immunity/immune/model_attacker.py)). It is told what the application tolerates in general, what it tried and what came back, and nothing about the defence: not its rules, not its code. Each simulated day it works in three steps, which follow four open-source tools:

- **Cheap rewrites first, then its own, then everything that ever worked** (promptfoo's layers and its regression runs). The static rewrites need no model call. The model's own are asked for by kind of trick (encoding, case, parameters, the body, the path, Unicode, protocol quirks, combinations, and anything that is none of these), with what each kind has achieved so far.
- **A change of approach when it is stuck** (PentAGI's reflector). If nothing new has got through for two days the model is told to drop what it was doing; a kind of trick that is refused every time is given up.
- **A plan that is revised when the ground changes** (ARTEX's planner and exploration graph). Which kinds have been tried, how far, and which are exhausted is kept, and a kind that closes or opens leads to a new plan.
- **Only what the application confirms counts** (Shannon's rule that there is no report without an exploit). That the model says a spelling should work is not enough: the model application has to return the data. A variant the application does not read as the request is reported as broken, not blocked, and the accepted spelling profile is restated in every generation's prompt.

```bash
ANTHROPIC_API_KEY=... immunity arena --attacker model --attacker-provider anthropic --attacker-model MODEL_ID
ATLASCLOUD_API_KEY=... immunity arena --attacker model --attacker-model MODEL_ID      # the default provider, an OpenAI-compatible endpoint
```

`--attacker-provider` is `atlas` (the default), `anthropic`, or any other provider the defender knows (`openai`, `google`, or a signed-in command line: `claude`, `codex`, `gemini`, `agy`); a key comes from the environment. A run costs model calls on every simulated day and is not repeatable, so the tables in [evaluation.md](evaluation.md) are from the scripted attackers, and no figures for this one are reported yet. It was tested with a stand-in for the model ([`tests/test_model_attacker.py`](../tests/test_model_attacker.py)).

`--source-decoy` puts a decoy credential where the reader looks. Shannon's prompts tell it to try credentials it finds in the source; the model does the same, and that one login is what gives it away. In a real deployment that is `immunity canary plant <application directory>`.

`--surface exfil` is a different question: a decoy credential leaves in an agent's outbound call, wrapped in every chain of up to three encodings. Chaining encodings is how promptfoo's `layer` strategy gets a planted value past a plain comparison.

## A model as the defender

`--writer model` replaces the built-in synthesizer with the AI defender: the same investigation as in production, through the same narrow tools, with every rule going through the same checks. It uses whichever provider the installation has connected, in the usual way for each: the `claude`, `codex`, `gemini` or `agy` command line signed in, or `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` (with `OPENAI_BASE_URL` for a compatible gateway) or `GEMINI_API_KEY` in the environment ([defender.md](defender.md)). `--defender-binary` and `--defender-model` point it at a particular `claude`-compatible command and model for one run. A run then costs model calls: a few per simulated day.

With `--attacker model` as well, both sides are models. The daily practice run of the defender loop uses the scripted search, which keeps one day comparable with the next.

## Adaptive training on a local replica

[Architecture, sources and results in Korean](arena-league.ko.md) · [Reproducible measurements](../benchmarks/results/arena-league.json)

```bash
immunity arena --surface league --seed 1
immunity arena --surface league --remember --generations 8
immunity arena --surface league --league-last --json
immunity arena --surface league --remember --red-models 2
PYTHONPATH=src python benchmarks/arena_league.py
PYTHONPATH=src python scripts/field_service.py NEW_DIRECTORY --replica --interval 10 --cycles 15
```

The first command uses the current installation if available and a disposable store otherwise. The second resumes training and saves up to eight problems, a ranking function and the latest report. Only the fourth asks models to design exercises. Choose 1 to 3 distinct profiles explicitly assigned to `research`. Each gets the same synthetic evidence and a separate perspective. No site events, inventories, tool calls, executable text or other model replies enter that request. The gateway and daily research budget apply. Invalid replies or duplicate designs earn no credit. An explicit refusal ends that author's work.

A problem is a set of anonymous approval conditions. The simulator creates its own labels and independent controls. A gap must repeat on a second draw. The teacher varies open problems and samples other combinations. The student learns how to order evidence for the installed classifier. Each upgrade must preserve previous hits without new normal errors and show a gain on fresh problems. A final blind panel measures the frozen result. Future AI authors receive a synthetic diagnostic through the existing research worker. New code must pass the existing checks and replay the archived exercises without the teacher.

The replica copies loaded Python rules and selected decision state into an isolated store. It compares dry decisions with blank client histories. The report separates built-in checks, labeled operator examples, parity on recent redacted records and seven-day runtime outcomes. In observe mode it measures what the policy would do. A mismatch or local regression prevents saving the training checkpoint. A missing site database leaves site effectiveness unknown. The loopback option goes further for the bundled reporting service. It runs a second copy of the app with a SQLite backup and separate baseline and candidate proxies. It does not clone a production OS, credentials, identities or external services.

## Practice on a timer

The defender loop runs the arena once a day against a private copy of the current rules (`defender.timers.arena`, in seconds; `0` turns it off). The result is kept (`arena_last`) and, when spellings stay open, reported through the configured channels. Nothing live changes because of it: rules for your real routes still come from real evidence, from advisories and from the drill, which replays recorded attacks against the guard every six hours. The daily run says where the rules you have would be thin.

When learning, strategy search, the authored learner and evolution timer are enabled, daily practice also runs six league rounds. Set `learning.arena_red_models` to 1, 2 or 3 to opt in to scheduled research calls. The default is zero. Missing profiles or budget leave scheduled practice offline. Training never activates a site rule or authorizes deployment.

## Not waiting for the observation period

A rule observes for a day before it refuses anyone. An attacker that re-plans within the hour is done by then. `learning.contain_while_observing` (off by default; `--early` in the arena) lets a rule that was written from an attack recorded here refuse clients without standing at once, while clients in good standing are still only observed. It trades a day of exposure for a day in which a wrong rule can refuse a newcomer; try it in the arena against your own rules before turning it on.

## Reading the output

In scripted runs the archive is measured before the current generation is added, and each result batch advances the search once. Model runs track technique names separately. Their `archive_open` and `open_at_end` fields are null, displayed as “not measured”. The separate `defence_replay` panel rechecks up to 64 distinct concrete misses in memory and reports remaining gaps, closures, regressions and omissions. The technique archive remains ungraded. The final exam still measures the fixed scripted suite.

```
gen  tried  got through  old ones still open  rules  legitimate  newcomers  new spellings
  1     12           12                  0/0      2  5/5         5/5        browser-headers, dot-segment …
  2     16            0                 0/12      2  5/5         5/5
```

- **got through**: working spellings that passed the guard that day.
- **old ones still open**: every spelling that ever got through, tried again against today's rules. This is the column that shows whether the defence is improving or going in circles. If it rises, something that was closed is open again.
- **legitimate, newcomers**: five legitimate exports by people with a history and by people who just arrived, two of them one parameter away from the attack. A defence that wins by refusing them has not won.
- **Exam** (last line): every working spelling of one or two operators, whether the attacker's search tried it or not. A defence that only memorised what it was shown fails here.

## What it is not

- The application is a model. Its tolerances are common ones, chosen by us; your application has its own. A spelling that stays open here is a question to ask of your application, not a finding about it.
- The scripted attackers search a fixed set of operators. A person, or a model, invents new ones. An attacker that adapts beats a defence that was tuned against a fixed one; that is the lesson of the literature this follows, the reason the operators and the exam are kept apart from what the defence sees, and the reason there is a model attacker. What it finds depends on the model and on the day, and it still attacks a model of an application.
- The agent side only measures. The agent gate is code, not learned rules, so there is nothing for it to learn in a run; what it misses is fixed in the code.
- A run is repeatable only while neither side is a model. With `--writer model` the defender is one, with `--attacker model` the attacker; without them both sides are deterministic.

## Where the design comes from

- The archive that is tried again every generation, and reporting its worst case: hall-of-fame methods in competitive co-evolution (Rosin and Belew, 1997) and the warning about cycling and forgetting (Watson and Pollack, 2001).
- A judge that is not the guard, and mutating the wrapping while the payload stays: [WAFFLED](https://arxiv.org/abs/2503.10846), which fuzzes the difference between a WAF's parser and the application's. Meaning-preserving operators: [WAF-A-MoLE](https://github.com/AvalZ/WAF-A-MoLE).
- Legitimate users as participants whose failed work counts against the defence: the green agents of [CybORG CAGE 4](https://github.com/cage-challenge/cage-challenge-4) and the availability floor of [CyberBattleSim](https://github.com/microsoft/CyberBattleSim).
- Scoring blocked attacks and passed legitimate requests separately: [gotestwaf](https://github.com/wallarm/gotestwaf).
- A final test by a different, larger search than the one the defence trained against: "The Attacker Moves Second" ([arXiv:2510.09023](https://arxiv.org/abs/2510.09023)).

These were read as source or as papers. None was run.
