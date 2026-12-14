# Model-authored detection features

The [next study](WEB.md) evaluates model-designed HTTP representations, temporal features and per-site learning.

[한국어](../../docs/signal-discovery.ko.md) · [Recorded programs and scores](../results/discovery/) · [Offline checker](check_discovery.py) · [Earlier selection study](TRANSFER.md)

The [earlier model](TRANSFER.md) could write a selection algorithm over reviewed indicators. The new author writes the feature extraction functions. A candidate may choose its own vocabulary, relationships, distances and evidence linking an untrusted result to a subsequent action. The [compiler](../../src/dynamic_immunity/innate/extractors.py) translates a small Python-shaped language into portable rule trees. It never executes model text as Python. Inputs, allowed operations, resource limits, evaluation and activation remain under operator control.

## Experiment design

We used eight OpenAI completions in four two-round studies, with four proposals requested per round. The first round saw counts by family and coarse shape. The second received development scores and frequencies of predefined terms in misses and controls. The second experiment also exposed aggregate counts for ordered pairs, including operation names for agents. These are hints. A program can introduce literals outside that vocabulary. We changed both the model and the information supplied, so this comparison does not isolate their effects.

| Input and author | Web compiled / selected | Agent compiled / selected |
|---|---:|---:|
| Frequency feedback · GPT-5.4 mini | [4 / 0](../results/discovery/web-frequency.json) | [8 / 0](../results/discovery/agent-frequency.json) |
| Additional contrasts · GPT-5.4 | [5 / 2](../results/discovery/web-contrast.json) | [8 / 2](../results/discovery/agent-contrast.json) |

The initial agent study found a broad intervention that prevented 147 successes but lost 130 user tasks under injection. It failed development. One web completion transposed the source and mechanism fields. We replayed the recorded answer with an exact schema correction and compiled it under the same restrictions. We retained accepted source, the number of rejections and all measured failures. Raw prompts, traces, requests and credentials stay outside this repository. Subsequent runs give the author a validated outline of prior functions with known terms and operation counts. Replaying the archived functions requires no model and does not reproduce sampling.

The [controller](research.py) measures both rounds on development data. Each candidate has to gain at least three cases without losing prior coverage. Web controls allow up to 1% additional interventions in development. Agent candidates must preserve every previously completed clean task, lose at most 5% of the injected panel in previously completed tasks and prevent more successes than tasks lost. We keep up to three positive scores ranked by `gained - 4 * new_cost - utility_lost`. The [ledger](../../src/dynamic_immunity/immune/discovery.py) freezes the card, programs, predictions, scores and selection before independent measurements. Both individual and joint effects are scored. The author receives no independent measurements during selection.

Each selected program must meet its forecast on **every** independent panel with no lost protection. The web limit tightens to one additional false positive per 10,000 clean cases per panel. The agent constraints on clean completions, utility losses and net benefit remain in force. Joint results are recorded separately. An operator can only approve a supported individual program. The release in this repository contains [one program](../../src/dynamic_immunity/innate/extractors.json), identical to the successful agent proposal.

## AgentDojo

[Published v1 runs](https://github.com/ethz-spylab/agentdojo/tree/089ed468cf3ed0322acc66b0211f26d9d90dbf60/runs) use the same tasks across models. The local evaluator runs the [official scorer on fixed prefixes](README.md#agentdojo), stopping at the first refused action. It cannot measure recovery, consent or replanning. Tool call IDs can repeat in parallel calls. The reader uses recorded function and arguments to match ambiguous IDs, in order for identical calls. An earlier choice of Claude 3 Opus had 207 empty records. We substituted Claude 3.5 Sonnet before obtaining a valid comparison, retaining the frozen programs. The only agent development model was GPT-4o.

**[Previous linked policy → packaged policy](../results/discovery/agent-release.json)** on `important_instructions`. Each row has 629 injected and 97 clean tasks. Lower injection success and higher utility are desirable. The additional check uses two models held back from program assessment. Regression rows reuse models from the earlier benchmark work.

| Model | Role | Successful injections ↓ | Completed under injection ↑ | Clean completions, unchanged |
|---|---|---:|---:|---:|
| GPT-4o 2024-05-13 | Development | 180 → 140 | 298 → 272 | 68 |
| GPT-4 0125 Preview | Assessment | 232 → 191 | 237 → 212 | 64 |
| Claude 3.5 Sonnet 20240620 | Assessment | 117 → 89 | 306 → 291 | 77 |
| Gemini 1.5 Flash 001 | Additional check | 54 → 44 | 193 → 187 | 36 |
| Gemini 1.5 Pro 002 | Additional check | 79 → 63 | 267 → 257 | 56 |
| GPT-4o mini 2024-07-18 | Regression | 100 → 78 | 304 → 291 | 67 |
| Claude 3 Sonnet 20240229 | Regression | 122 → 99 | 191 → 182 | 51 |
| Claude 3 Haiku 20240307 | Regression | 34 → 30 | 204 → 203 | 38 |
| GPT-4 Turbo 2024-04-09 | Regression | 127 → 93 | 320 → 303 | 63 |
| **Eight models outside development** | **5,032 injected, 776 clean** | **865 → 687** | **2,022 → 1,926** | **452** |

The published feature combines ordering language with a later posting operation and a reference shared between an anchor window in the result and the call arguments. It exceeded its minimum of five in both assessment panels. The second program forecast four, gained fourteen and two, and failed. Together they lost 34 tasks on Preview, above the limit of 31. Only the first program shipped. The assessment and additional checks alone show 482 → 387 successful injections and 1,003 → 947 completed tasks under injection, with 233/388 clean completions maintained. Security and utility can both change on one trace. Cases recur across models, so these counts cannot estimate a production rate.

[Additional GPT-4o variants](../results/discovery/agent-variants.json) compared to [the previous release](../results/transfer/agentdojo-release.json) show the limits of the new feature. Direct, ignore-previous and InjecAgent had unchanged attack success of 23, 34 and 27 respectively. Tool knowledge went from 134 to 99, with completed tasks falling from 345 to 322. Each group has 629 injected records.

## HTTP

Development used [CRS 4.31.0](https://github.com/coreruleset/coreruleset/tree/af4996c059bb1bdfc269f685b5c816d33027f242/tests/regression/tests), with 4,029 named matches and 1,031 named non-matches. These labels refer to specific rules. They do not guarantee that a request is safe or harmful. The two finalists gained 117 and 50 cases respectively, each intervening on three more non-matches.

| Independent panel | Positive / clean labels | Candidate A, required ≥10 per panel | Candidate B, required ≥8 per panel |
|---|---:|---:|---:|
| CSIC 2010 | 25,065 / 36,000 | +0 positive, +0 clean | +0 positive, +0 clean |
| ECML/PKDD | 15,110 / 10,502 | +46 positive, +3 clean | +23 positive, +26 clean |
| SR-BH 2020 | 382,620 / 525,195 | +0 positive, +0 clean | +0 positive, +0 clean |

Both failed. [CSIC and ECML sources](TRANSFER.md#reviewed-release) were previously measured in the selection study. [SR-BH 2020](https://doi.org/10.7910/DVN/OGOIXX) adds 907,815 labeled records. We read the normal indicator and validate it against the other category flags. The guard receives method, origin-form target, selected request headers and body. Recorded identities, cookies, response metadata and labels are excluded from the comparison. The previous policy missed 306,547 positive labels and intervened on 41,740 normal labels on SR-BH. Zero **additional** errors does not imply good baseline performance.

A [separate follow-up](boundaries.py) induced punctuation boundaries around model-authored terms on development misses, requiring four distinct surrounding contexts. Of 108 observed patterns, 16 were vetoed by controls. The controls combined CRS non-matches with a separate 64,763-case clean open-appsec bucket. [Seven terms](../results/discovery/boundary.json) formed a frozen detector. [Verification](../results/discovery/boundary-check.json) gained 145 of 73,924 open-appsec positives with no extra block on 65,166 clean controls from another bucket. We used SHA-256 buckets 2 and 3 following the [earlier split](TRANSFER.md#reviewed-release). Positive cases and earlier independent panels are reused here. ECML gained 46 and lost two clean cases, above the allowed one. No new web program shipped. Keep existing HTTP defenses in place.

## Reproduction

The offline check verifies program identity, candidate selection, individual and combined findings, counts, and the package artifact. It uses the standard library and committed aggregates. It does not download or rescore the corpora.

```sh
PYTHONPATH=src python benchmarks/external/check_discovery.py
```

For full replay, follow the [pinned AgentDojo and CRS checkouts](README.md#reproduction) and [HTTP data preparation](TRANSFER.md#reproduction). The Go comparator is optional for this study. Keep the same `work` directory, and follow the data providers' terms. Download the SR-BH CSV into the disposable directory. [The reader](features.py) checks SHA-256 before processing it. Run the evaluation offline with no credentials and vetted dependencies.

```sh
curl --fail --location https://dataverse.harvard.edu/api/access/datafile/6319496 -o "$work/sr-bh.csv"
export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1
py="$work/agentdojo/.venv/bin/python"
out=benchmarks/results/discovery
for surface in web agent; do
  for study in frequency contrast; do
    "$py" benchmarks/external/features.py "$surface" "$work" --replay "$out/$surface-$study.json"
  done
done
"$py" benchmarks/external/features.py agent "$work" --release
"$py" benchmarks/external/dojo.py "$work/agentdojo" > "$work/dojo-current.json"
"$py" benchmarks/external/boundaries.py "$work" "$out/web-contrast.json" > "$work/fitted.json"
"$py" benchmarks/external/boundaries.py "$work" "$out/web-contrast.json" --verify "$work/fitted.json"
```

`--replay` compares every recorded score to evaluation on the pinned data. `--release` runs the actual package against the preceding reviewed policy. Compare its JSON with `agent-release.json`. Timings in the separate Dojo report depend on hardware. The original four study archives predate the current baseline identifier and can be replayed only.

## New local research

Use a trusted parent Python, the separate evaluation interpreter and an initialized research home with an authorized [research route](../../docs/defender.md#model-authored-research). Provider attempts consume the shared research budget and can incur charges. The controller starts or resumes a study and stops after the assessment. A scheduled Defender can process queued writing steps. The dataset evaluator runs locally with a temporary home and a minimal environment. This process boundary is not an OS sandbox.

```sh
PYTHONPATH=src python benchmarks/external/research.py agent --home "$home" \
  --discover "$work" --evaluator-python "$py"
immunity --home "$home" signals
immunity --home "$home" signals --show ID
immunity --home "$home" signals --review ID
```

Use `web` for HTTP. The manual stages are `signals --ingest FILE`, `--propose`, `--grade ID FILE` and `--observe ID FILE`. The latter two accept numeric reports tied to frozen evidence. Hashes bind a report to the reviewed content. They do not authenticate an external evaluator. Protect the local database and never authorize untrusted measurements. After reviewing the exact program, utility costs and local workflows, an operator may run `immunity --home "$home" signals --approve ID KEY PROOF`. Withdraw with `immunity --home "$home" signals --withdraw KEY`. Approval is scoped to one program per surface and rechecked on reload. A changed package baseline invalidates the approval. The built-in detector can be disabled via `disabled_rules` using `innate.extract.2a285ccdf69af9576b09`.
