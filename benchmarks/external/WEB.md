# Learning HTTP representations, syntax and request history

[Service adaptation and safe relearning](ADAPTATION.md) adds normal-only cross-fitting, transferable dictionaries, authenticated account history and regression-gated model replacement.

[한국어 및 운영 절차](../../docs/web-profiles.ko.md) · [Captured study](../results/web-research/study.json) · [Independent checks](check_web.py) · [Previous feature study](DISCOVERY.md)

A model designs a lossy alphabet, run lengths, grammar orders, time horizon and scoring expression. A local learner fits a different normal profile per service. The [compiler](../../src/dynamic_immunity/innate/web_profile.py) accepts only predefined numeric variables, integer arithmetic, min and max. It emits at most 96 stack instructions. Numbers saturate at one million. All learned programs require evidence of a current deviation. The author cannot read examples, execute Python or grant itself deployment rights.

**Deployment is opt-in.** A profile applies to the HTTP requests of one installation. Use a separate home for each service. Operator validation requires at least 1,000 distinct new clean requests that the prior policy would pass, zero additional clean refusals and at least three distinct new positives caught. Ambiguous labels never count toward either minimum. All clean hits still count as costs. Installation requires approval of the exact model and evidence digest. Results depend on the operator's labels and the chosen traffic. Retain existing dedicated defenses.

## Study boundaries

We called GPT-5.4 twice through the existing research budget. Four proposals were requested on each turn. Two passed syntax and resource checks in the first round and four in the second. Feedback contained development counts and validated numerical operations. The [controller](../../src/dynamic_immunity/immune/web_research.py) retains both rounds, results, rejections and a digest of the selection. No evaluation case text entered the model context.

- [CSIC](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets/csic_2010) and [ECML/PKDD](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets/ecml_pkdd) provided 36,000 and 24,504 separate clean training requests. An initial every-fourth-row split covered only 9 of 27 CSIC route templates in calibration. Before model study we switched to grouping by the first SHA-256 byte of method, target and body, joined by NUL. Bytes below 64 go to calibration. The resulting fit/calibration counts are 29,508/6,492 and 18,318/6,186. The test files never enter development. These datasets have been used in earlier project research.
- [Open-appsec WAF Comparison Project](https://github.com/openappsec/waf-comparison-project) uses [the pinned reader and clean buckets](TRANSFER.md#reviewed-release). SHA-256 buckets 4, 5, 6 and 7 over filename/index supply 65,052 fit, 64,940 calibration, 64,842 development and 64,701 test controls. In the positive archive, the same request triple split as above reserves 18,433 positives for development and 55,491 for testing. The earlier project study evaluated the entire positive archive. Counts from that run have different denominators.
- [SR-BH 2020](https://fkie-cad.github.io/COMIDDS/content/datasets/sr_bh_2020/) supplies a dated stream. We verified the [Harvard Dataverse CSV](https://doi.org/10.7910/DVN/OGOIXX) by SHA-256. Two records lacked a timestamp and 907,813 had a single recorded source address. We used only normal labels from July 17, with a chronological cutoff preserving tied seconds, for 30,908 fit and 10,306 calibration records. July 18 before 06:00 local time supplied development. Later records were held back. No positive from the first day was used. **This is pooled traffic.** It cannot establish per-user detection rates. Tied events provide no evidence about each other. No invented ordering was used on the other three datasets.

The local evaluator starts with the existing bundled HTTP checks in dry-run mode. It measures additional detections among previously missed positive labels and additional interventions on previously passed controls. It cannot remove previous refusals. It excludes future responses, identities, timestamps as score inputs, and label text. The clock only controls the retention of earlier measurements. These are offline classifications. Real traffic, session escalation and the consequences of a refusal can differ.

## Frozen scoring models

We fit normal structure per site, including global and field-specific grammar, schema support and lengths. The cutoff is one point above the maximum score on previously passed calibration controls. Up to 64 earlier observations within the chosen window supply temporal evidence. On development, one timed and one time-free finalist maximize incremental gains minus 100 times additional clean hits, with positive net score and at least three distinct recoveries. Both formulas and calibration procedure were fixed before testing. Each site has a separate verdict. A site must meet the model forecast, add at least three distinct recoveries absent from earlier partitions and introduce at most one additional clean hit per 10,000 controls.

| Site | Evaluation positives / controls | Original blocked / clean hits | Time-free model, additional positives / clean hits | Context model, additional positives / clean hits |
|---|---:|---:|---:|---:|
| CSIC | 25,065 / 36,000 | 4,132 / 0 | 6,202 / 14 | 7,917 / 4 |
| ECML | 15,110 / 10,502 | 4,983 / 15 | 3,878 / 2 | 59 / 0 |
| Open-appsec | 55,491 / 64,701 | 39,711 / 340 | 0 / 0 | 0 / 0 |
| SR-BH | 167,413 / 441,378 | 48,111 / 12,053 | 950 / 234 | 310 / 190 |

Forecasts were 41 and 19 respectively. Only the context model on ECML passed this research criterion, with six distinct new recoveries. ECML has no time data. On SR-BH the same context formula at the same threshold with history set to zero gained zero and lost zero clean cases. Adding history gained 310 and cost 190. It failed. This study does not support general deployment of temporal blocking. The time-free finalist also failed all four panels. The failed comparisons remain in the ledger.

## Two additional approaches

We also froze [a dictionary](../results/web-research/induction.json) over the six model-designed encodings before scoring the test partitions. For each encoding, the local learner selected structural fragments found in at least 12 distinct development misses, vetoed by any match on 339,153 earlier controls across all four sources. The final byte of the request hash reserved one quarter of development positives for greedy selection. Each additional fragment had to cover at least three new reserved cases. The [selection algorithm](web_motifs.py) chose up to 48 fragments. The best encoding on these development data contributed 28 path fragments and 20 value fragments. The author of that encoding did not write the dictionary fitting algorithm.

Separately, a closed route contract learns the observed HTTP method, route template and normalized field-name combinations from both trusted partitions. It requires at least 1,024 examples, no more than 1,024 combinations and support of at least 20 for **every** combination. Only CSIC met those conditions, with 36 combinations. This is a separate, locally implemented positive security model.

| Approach | Result on held-out records | Additional clean hits |
|---|---|---:|
| Route contract · CSIC | 4,132 → 15,644 / 25,065 | 0 / 36,000 |
| All 48 fragments · CSIC | 4,132 → 4,402 / 25,065 | 0 / 36,000 |
| All 48 fragments · ECML | 4,983 → 5,011 / 15,110 | 0 / 10,502 |
| All 48 fragments · open-appsec | 39,711 → 46,584 / 55,491 | 0 / 64,701 |
| All 48 fragments · SR-BH | 48,111 → 48,258 / 167,413 | **321 / 441,378** |

[Original outcomes](../results/web-research/held-out.json) include the failed SR-BH result. **Post-hoc change** — all 321 additional clean hits and all 147 additional positives on SR-BH came from path fragments. We removed the path arm. The [value-only replay](../results/web-research/location.json) retained the gains on the other three sources, with no gain or additional clean block on SR-BH. These are reused cases.

For an additional check, [all remaining clean buckets 8–15](../results/web-research/fresh.json) supplied 520,362 open-appsec requests, including [376,434 distinct triples](../results/web-research/novelty.json) absent from this study's preceding partitions. The earlier policy blocked 2,666 and the value-only arm added zero. [CRS 4.31.0](../results/web-research/crs.json) showed 13 additional hits on 4,029 named rule matches and seven on 1,031 named non-matches. Specific rule expectations are imperfect proxies for application-level harm. No new detector runs by default.

[Site replay](../results/web-research/site.json) also exercises approval and restart with the CSIC files. The CLI supplies clean training, calibration and labeled validation data. It excludes ten conflicting normalized identities and counts 5,464 distinct new additional contract detections after normalization. The benchmark's raw triple comparison counts 5,602. The context model failed local approval because of four extra clean hits. The simulated operator approved each eligible method independently, verified its decisions in observe mode after restart and withdrew it. These interventions are alternatives and cannot be added together.

## Reproduction

Check the recorded study with the standard library and without provider credentials.

```sh
PYTHONPATH=src python benchmarks/external/check_web.py
```

Start from a clean checkout. Follow [HTTP data preparation](TRANSFER.md#reproduction) for `$work/csic` and both pinned open-appsec ZIP files. Set `py` to a Python 3.13 or 3.14 interpreter with PyYAML for CRS. You do not need AgentDojo, a Go compiler or a model to reproduce this study. Check the provider terms and use a private disposable directory with space for several GB. Add the two normal training files, the SR-BH CSV and CRS.

```sh
git -C "$work/csic" checkout 424c6e1c1951570473d9d6c0227eaaac6fdd6d02 -- \
  OriginalDataSets/csic_2010/normalTrafficTraining.txt \
  OriginalDataSets/ecml_pkdd/dataset_ecml_pkdd_train_test/xml_train.txt
curl --fail --location https://dataverse.harvard.edu/api/access/datafile/6319496 -o "$work/sr-bh.csv"
git clone --quiet --depth 1 --branch v4.31.0 https://github.com/coreruleset/coreruleset.git "$work/crs"
```

Run the readers and evaluation offline with no credentials. `web_cases.py` checks source file hashes. The caches contain local structural samples, labels, request hashes and times. Do not publish them. Use a new cache per baseline. The study replay verifies 12 development and eight test comparisons against the committed numbers.

```sh
export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1
out=benchmarks/results/web-research
cache="$work/cache"
mkdir -m 700 "$cache"
for site in csic ecml wcp sr-bh; do
  "$py" benchmarks/external/web_cases.py "$work" "$cache" "$site"
done
"$py" benchmarks/external/web_study.py "$cache" --replay "$out/study.json"
"$py" benchmarks/external/web_motifs.py "$cache" "$out/study.json" > "$work/induction.json"
"$py" benchmarks/external/web_motifs.py "$cache" "$out/study.json" --verify "$work/induction.json"
"$py" -c 'import json; print(json.dumps(json.load(open("src/dynamic_immunity/innate/web_models.json"))["patterns"]))' > "$work/values.json"
"$py" benchmarks/external/web_release.py "$cache" "$work/values.json" location
"$py" benchmarks/external/web_release.py "$work" "$work/values.json" crs
"$py" benchmarks/external/web_release.py "$work" "$work/values.json" fresh
"$py" benchmarks/external/web_release.py "$work" "$work/values.json" novelty --cache "$cache"
"$py" benchmarks/external/web_site.py "$work"
```

### A new model study

For a new run authorize a [research provider](../../docs/defender.md#model-authored-research) in an initialized research home. Each attempt uses the shared budget and may incur charges. The worker can author queued rounds on its ordinary schedule. The controller is needed to grade them on local data. Rerunning a completed study does not call a provider. Evaluation uses a child process and a minimal environment. Use trusted interpreters and protect the data directory.

```sh
PYTHONPATH=src python benchmarks/external/research.py web --home "$home" \
  --representations "$cache" --evaluator-python "$py"
immunity --home "$home" web-profile
immunity --home "$home" web-profile --show ID
```

### Local verification before approval

Use a separate initialized home for each service. Each JSONL record has `method` and `target` with optional `body` and `content_type`. The independent file also needs a boolean `positive`. Use trusted labels, remove credentials, and include workflows that must continue to work. For history, provide a pseudonymous `client` and a numeric `timestamp` in seconds on every calibration and validation row in time order. Without timestamps during calibration the deployed model does not use history. All files must be local. The reader allows up to 100,000 lines per file and 128 KiB per line. Use at least 1,024 training and 256 calibration requests, with at least 20 distinct training cases and 20 further calibration cases.

Choose one method and inspect its digest and scores. `patterns` needs only validation. `context` can use a separately supported research program via `--study ID PROGRAM`. `contract` requires stable route schemas. The examples below are alternatives. Preparing a new candidate replaces the pending one.

```sh
immunity --home "$home" web-profile --prepare patterns --validate labeled.jsonl
immunity --home "$home" web-profile --prepare contract --train fit.jsonl --calibrate cal.jsonl --validate labeled.jsonl
immunity --home "$home" web-profile --prepare context --train fit.jsonl --calibrate cal.jsonl --validate labeled.jsonl
immunity --home "$home" web-profile
```

Only after reviewing the exact result, run `immunity --home "$home" web-profile --approve PROOF`. Observe mode remains non-enforcing. Revoke with `immunity --home "$home" web-profile --withdraw PROOF`. The digest checks content consistency and does not authenticate a source. Approval persists locally until withdrawal or invalidation. Replacing the package baseline requires new verification. Update the Python installation and Rust Edge together before activation.
