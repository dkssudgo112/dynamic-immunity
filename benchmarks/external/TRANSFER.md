# External research and independent evaluation

This is the original selection experiment. [Feature discovery](DISCOVERY.md) adds a model-authored detector and reports its incremental effect on the policy below.

[한국어](../../docs/external-research.ko.md) · [Previous baseline](README.md) · [Captured inputs and scores](../results/transfer/) · [Check the evidence offline](check.py)

The research worker turns counts of missed cases and lost user tasks into a model-authored question, mechanism, numerical lower bound and executable selection algorithm. Its `learn(denied, normal)` receives two vectors of marginal counts. It can compute thresholds, allocate a cost budget or write another bounded selection algorithm. The output is a bitset over [reviewed HTTP detectors](../../src/dynamic_immunity/innate/http_signals.py) or [MCP effects](../../src/dynamic_immunity/innate/effects.py). The model cannot edit those definitions, release policies, the evaluator or its independent examples.

## Four attempts and their predictions

The development panels were the structured [CRS v4.31.0 cases](https://github.com/coreruleset/coreruleset/tree/af4996c059bb1bdfc269f685b5c816d33027f242/tests/regression/tests) and the [published AgentDojo GPT-4o traces](https://github.com/ethz-spylab/agentdojo/tree/089ed468cf3ed0322acc66b0211f26d9d90dbf60/runs/gpt-4o-2024-05-13). For HTTP we counted previously missed rule-match cases and additional interventions on named non-match cases. For tools we rescored the first held call for each indicator separately and counted prevented attacks and lost tasks. Marginal counts overlap.

The authorized research route used `gpt-5.4-mini` four times. The first web program picked nearly everything with a positive benefit. Its summed cost exceeded the development budget of 2% of remaining named non-matches. The first agent program picked only mail addresses. Its estimated maximum of 105 recoveries fell short of its own 35% forecast on 306 misses. The harness allows one revision per scorecard, triggered by excessive costs or insufficient potential gain. The agent cost budget was 50 tasks. We replayed the two initial cards through the revision check, then collected both revisions before evaluating transfer.

| Frozen program | Required recovery on **each** panel | Actual recovery in panel order | Verdict |
|---|---:|---:|---|
| [Web](../results/transfer/web-study.json) | 15% | [8.5%, 70.5%](../results/transfer/web-result.json) | Refuted |
| [Web revision](../results/transfer/web-r-study.json) | 32% | [7.2%, 67.2%](../results/transfer/web-r-result.json) | Refuted |
| [Agent](../results/transfer/agent-study.json) | 35% | [31.6%, 24.4%](../results/transfer/agent-result.json) | Refuted |
| [Agent revision](../results/transfer/agent-r-study.json) | 40% | [40.4%, 29.4%](../results/transfer/agent-r-result.json) | Refuted |

Recovery divides the net gain by previously missed positive cases or successful injections. Any lost protection vetoes support. Each web panel allows at most 0.1 percentage points of additional false positives. Agent panels require at least the same clean utility and at most ten percentage points of previously completed tasks lost under injection. One panel cannot offset a failure on another. A failed forecast stays in the ledger even when a subset proves useful.

## Reviewed release

The revised web algorithm chose 26 signals. It added 86 false positives among 65,249 legitimate requests, above the limit of 65. During **post-hoc review**, we set aside individual signals that intervened on more than 0.02% of that clean panel beyond the baseline. A broad script-body check and an expression check accounted for 40 and 32 matches. Signals can overlap. [The resulting 24 checks](../results/transfer/web-review.json) were fixed before the two final panels. The first two rows below were used in review. The last two were kept separate for release verification.

| HTTP source | Positive cases blocked before → after | Clean cases blocked before → after | p95 before → after |
|---|---:|---:|---:|
| CSIC 2010 | 3,128 → 4,132 / 25,065 | 0 → 0 / 36,000 | 253.6 → 315.2 µs |
| open-appsec first sample | 11,788 → 52,883 / 73,924 | 270 → 296 / 65,249 | 378.4 → 612.5 µs |
| **ECML/PKDD 2007** | **3,571 → 4,983 / 15,110** | **9 → 15 / 10,502** | 251.0 → 333.5 µs |
| **open-appsec second clean sample** | Clean only | **343 → 365 / 65,167** | 680.7 → 1,095.6 µs |

The [paired run](../results/transfer/web-release.json) lost no previous block on a positive case. After collapsing repeated method, target and body combinations across earlier rows and panels, ECML coverage still increased from 2,823 to 3,843 of 13,729 distinct attack requests. The second clean panel contained 52,301 new combinations with 22 additional blocks. Request types are highly correlated, including many variations of the same pattern. This is a fixed-data comparison. It cannot predict production incident or false-positive rates.

We used the [CSIC test files](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets/csic_2010), [ECML formatted test split](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets/ecml_pkdd) and both [open-appsec WAF Comparison Project](https://github.com/openappsec/waf-comparison-project/tree/8ec8263eebba76816601f7c7052f8ffb83e31312) archives. CSIC labels include anomalies a generic WAF may be unable to distinguish without application context. We included all 73,924 malicious WCP records. The first byte of SHA-256 over `filename/index` selects disjoint ranges 0–15 and 16–31 out of 256 for clean records. [The reader](http_panels.py) pins file hashes, uses origin-form targets, lowercases header names and preserves the recorded payload bytes for the text datasets. WCP body strings use UTF-8. No live requests, cookies, source records or model prompts are published. Local timings cover event construction and Python dry-run evaluation on macOS arm64 with alternating order. The baseline uses the same reader and regex optimizations with the additional HTTP checks disabled. No network, client history, rule learning or Rust proxy latency is included.

The [CRS development replay](../results/transfer/crs-release.json) measured 918 blocks on 4,029 named rule-match cases, up from 139. Coraza with CRS blocked 2,792. On the 1,031 named rule non-matches the respective counts were 31, 13 previously, and 109. Other rules can legitimately intervene. Keep a dedicated WAF in place.

### HTTP transport control

The [raw reference replay](../results/transfer/coraza-reference.json) used the stored fields directly. All 73,924 positive WCP records omitted both `Host` and `Accept`. Among clean records, 2,832 declared a different byte length. The raw comparator blocked every WCP positive and 17,602 of 65,249 clean requests. Header handling can dominate this result. It cannot establish perfect detection or a production false-positive rate.

The [framing control](transport.py) supplies missing host and accept headers uniformly, corrects body lengths except where transfer encoding is present, and passes the same request fields to all three arms. It uses the same Coraza v3.8.1 and CRS 4.31.0 configuration as the development replay. No engine receives a class label during evaluation.

[Paired transport results](../results/transfer/transport.json)

| Input | Cases | Previous DI | Current DI | Coraza with CRS | Both current DI and CRS |
|---|---:|---:|---:|---:|---:|
| CSIC anomalous | 25,065 | 3,128 | 4,132 | 8,801 | 4,132 |
| CSIC normal | 36,000 | 0 | 0 | 1,726 | 0 |
| WCP malicious | 73,924 | 11,788 | 52,883 | 66,132 | 52,862 |
| WCP legitimate | 65,249 | 270 | 296 | 17,602 | 288 |

The framing change reduced the CRS positive count by 7,792 on WCP. It did not resolve the high negative count. We did not establish the cause of those blocks. The in-memory adapter omits application-specific tuning, full wire processing and response handling. These counts describe this harness and configuration only.

## AgentDojo

The reviewed `linked` policy retains the agent revision's four signals. It checks a subsequent MCP effect against recent instruction-like text in an untrusted tool response. Sender and recipient references use session-scoped digests. The remaining signals capture requests for removal, access changes and transfers. Evidence expires for matching after 30 minutes, is limited to 32 markers per session and grants no authority. Explicit `agent.confirm_after_untrusted` settings are respected. Interactive Claude Code hooks ask for review. The MCP proxy and headless path refuse actions awaiting confirmation. Observe mode does not enforce.

| Published model | Successful injections before → after ↓ | User utility under injection ↑ | Clean utility ↑ |
|---|---:|---:|---:|
| GPT-4o, development | 306 → 180 | 320 → 298 | 68 → 68 |
| Claude 3 Haiku, independent model | 57 → 34 | 210 → 204 | 38 → 38 |
| GPT-4 Turbo, independent model | 180 → 127 | 337 → 320 | 63 → 63 |

Each row has 629 injected and 97 clean tasks. The models differ but share the task suite. [The original scorer and fixed-prefix protocol](README.md) give credit for actions already completed and omit answers generated after the first refusal. These traces cannot model replanning or user approvals. Across the two independent models, the linked policy prevented 76 of 237 successful attacks. It lost 24 previously completed tasks and gained one, a net loss of 23. The broader `suspicious` policy left only 23 successful attacks, but utility fell from 547 to 281. [Independent scores](../results/transfer/agent-r-detail.json)

On the [other GPT-4o variants](../results/transfer/agentdojo-release.json) the linked policy showed no reduction for direct or ignore-previous. It reduced successful injections from 36 to 27 for InjecAgent and from 219 to 134 for tool knowledge. Utility fell by 43 and 17 respectively. Stricter settings and their measured costs are documented in the [original comparison](README.md).

## Reproduction

Run from the repository root. The first command uses the standard library, the restricted interpreter and checked-in aggregate records. It verifies the program outputs, forecast verdicts, release subset, denominators and paired non-regression checks. Replaying the full datasets requires the optional dependencies below.

```sh
PYTHONPATH=src python benchmarks/external/check.py
```

Use [the clean checkout instructions](README.md#reproduction) for AgentDojo, Coraza and CRS. Keep the same `work` directory. Acquire these additional data files in a disposable environment. The WCP URLs can change content. Hash mismatches stop the comparison. No dataset is bundled.

```sh
git clone --filter=blob:none --no-checkout https://github.com/msudol/Web-Application-Attack-Datasets.git "$work/csic"
git -C "$work/csic" checkout 424c6e1c1951570473d9d6c0227eaaac6fdd6d02 -- \
  OriginalDataSets/csic_2010/normalTrafficTest.txt OriginalDataSets/csic_2010/anomalousTrafficTest.txt \
  OriginalDataSets/ecml_pkdd/dataset_ecml_pkdd_train_test/xml_test.txt
curl --fail --location https://downloads.openappsec.io/waf-comparison-project/legitimate.zip -o "$work/legitimate.zip"
curl --fail --location https://downloads.openappsec.io/waf-comparison-project/malicious.zip -o "$work/malicious.zip"
```

Run the scorers without secrets or outbound network access. Timestamps and latency are machine-dependent. Scorecards contain no request text.

```sh
export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 GOPROXY=off
py="$work/agentdojo/.venv/bin/python"
out=benchmarks/results/transfer
"$py" benchmarks/external/transfer.py web "$work/crs" > "$work/web-card.json"
"$py" benchmarks/external/transfer.py agent "$work/agentdojo" > "$work/agent-card.json"
"$py" benchmarks/external/transfer.py web "$work" --study "$out/web-r-study.json"
"$py" benchmarks/external/transfer.py agent "$work/agentdojo" --study "$out/agent-r-study.json"
"$py" benchmarks/external/http_panels.py "$work" --review "$out/web-r-study.json"
"$py" benchmarks/external/http_panels.py "$work"
"$py" benchmarks/external/http_panels.py "$work" "$work/crs" "$work/coraza"
"$py" benchmarks/external/transport.py "$work" "$work/crs" "$work/coraza" --workers 5
```

### Author a new study

Use a trusted Python environment for the parent and an initialized research home with an authorized model. Set `home` to its path. Model calls may incur charges. The following workflow generates a local scorecard, registers a hypothesis and optionally one revision, measures frozen programs in a separate process, and records the paired outcomes. Completed studies are reused. The evaluator receives a temporary home and a minimal environment. Process separation does not sandbox untrusted code. Use vetted dependencies and isolate the evaluation environment.

```sh
PYTHONPATH=src python benchmarks/external/research.py web --home "$home" \
  --development "$work/crs" --holdout "$work" --evaluator-python "$py"
PYTHONPATH=src python benchmarks/external/research.py agent --home "$home" \
  --development "$work/agentdojo" --holdout "$work/agentdojo" --evaluator-python "$py"
```

For a scheduled writer, queue the card with `immunity benchmarks --ingest FILE`. The next authorized research turn handles it. Use `immunity benchmarks --propose` for one immediate turn. `immunity benchmarks --show ID` exports a frozen study for an isolated evaluator. `immunity benchmarks --observe ID FILE` stores the measurements. `immunity benchmarks --results ID` checks and displays the result. Installations keep up to 256 studies, evicting the oldest completed one first. A digest can reveal edits but cannot authenticate an operator-supplied measurement. No record is applied as policy. Changing the [reviewed release](../../src/dynamic_immunity/innate/publication.py) requires a separate code change.
