# Improve supplemental alerts with code reviews and operational feedback

See [long-term intrusion signals and site protection](persistence.md) for 30–365 day windows and inventory checks.

[한국어](adapt.ko.md) · [CLI](cli.md#adapt) · [Ledger format](gaps.md) · [AI permissions and budgets](ai-gateway.md)

`immunity adapt` manages one temporal rule per named service. For example, it can flag a bulk database read after an identity risk signal and a process launch for the same subject. It requires explicit clearance by the applicable products, independent validation and human approval. This path can issue alerts only. Blocking, patches and deployment retain their separate controls.

| Setting | Inputs | Failure handling |
|---|---|---|
| `source` | Mapped findings from a pinned Claude review or an existing DI survey, plus runtime evidence | Missing or changed review or mapped files stop the supplement. No automatic mode switch. |
| `runtime` | Allowed facts, existing product decisions and independent outcomes | Reject source settings. Exclude missing decisions from confirmed misses. |

## Try two approvals in a separate home

Install this checkout with `python -m pip install .`. These synthetic examples use a local proposal, a simulated review in source mode and no external channels. Use fresh directories.

```sh
immunity adapt demo demo-runtime --mode runtime
immunity adapt demo demo-source --mode source
immunity --home demo-runtime adapt learn reports
immunity --home demo-runtime adapt scan reports
immunity --home demo-runtime approvals show ID
immunity --home demo-runtime approvals approve ID --by demo-admin
immunity --home demo-runtime adapt scan reports
immunity --home demo-runtime adapt status reports
```

Replace `ID` with the returned `approval`. Expect zero alerts before approval and three after. Repeat from `learn` with the new ID. Two more alerts appear without repeating the first three. Two prior detections and one incomplete decision are counted separately. Repeat in `demo-source` to exercise the file binding. The evaluated incidents and live alert examples are different periods.

## Without source

In the private DI home's `config.json` register the service under `defense_reviews`. Replace both placeholders, using the 64-character lowercase hex scope in that service's `train/stack.json`. Keep product aliases and subject identifiers consistent.

```json
{
  "defense_reviews": {
    "reports": {
      "mode": "runtime",
      "scope": "<scope>",
      "directory": "<absolute-ledger-directory>",
      "targets": ["database.bulk"],
      "author": "local",
      "automatic": false
    }
  }
}
```

Choose targets from the [fact list](../src/dynamic_immunity/control/model.py). Prerequisites can span identity, host, cloud, network, backup or other domains. Register separate plans for simultaneous rules.

## With source

Verify the review's provenance and corresponding checkout first. Use the [results-file](https://github.com/anthropics/claude-code-security-review/blob/0c6a49f1fa56a1d472575da86a94dbc1edb78eda/action.yml#L56) from the [official Anthropic Action](https://github.com/anthropics/claude-code-security-review) or export manually confirmed findings from an existing Claude Code security review in this format. Free-form `/security-review` output is never parsed for instructions.

```json
{
  "analysis_summary": {"review_completed": true},
  "findings": [{"file": "reports.py", "line": 42, "severity": "HIGH"}]
}
```

Choose one command. The survey option reads the last `immunity survey` result for this project in this home. Neither option runs a scanner or sends source code.

```sh
immunity --home HOME adapt pin --root PROJECT --map database.bulk=reports.py --claude claudecode-results.json
immunity --home HOME adapt pin --root PROJECT --map database.bulk=reports.py --survey
```

The output is a private configuration fragment containing paths. In the example plan set `mode` to `source`, remove `targets` and insert the resulting `source` property. Repeat `--map` for additional files. Only operator-selected files with kept findings enable targets. DI never opens paths supplied by findings. It ignores exclusions, descriptions and recommendations.

Hashes bind the supplied files and review as of registration. Confirm that the review was produced for this commit through trusted CI or review records. For a new version, review and pin it again and use a new plan. Keep the home, paths, evidence, aliases and approvals private.

## Learning and independent checks

Publish complete [four-file ledgers](gaps.md) atomically under `directory`. Each contains `stack.json`, `events.jsonl`, `decisions.jsonl` and `reviews.jsonl`. Keep labels and holdouts outside the proposal model's write access.

| Order | Folder | Purpose |
|---|---|---|
| 1 | `train` | Learn from independently confirmed misses and normal controls. |
| 2 | `check` | Evaluate the frozen proposal and deterministic comparison on a later period. |
| 3 | `feedback-2`, `check-2` | Train with earlier periods plus feedback, evaluate on a new holdout. |
| Later | `feedback-3`, `check-3`, etc. | Continue in order. Preserve previous ledgers unchanged. |
| Operational | `incoming` | A snapshot after the latest check. Alert on unreviewed matches. A normal verdict on a match pauses the supplement. |

Each period must follow all previous reviews and use distinct event IDs. Replace the incoming snapshot with enough history for prerequisites. Previously alerted IDs are suppressed. Include corrected false alerts with their prior events and review timestamps in the next feedback. Each completed round consumes its test once. Limits are 16 rounds, 50,000 cumulative training events and 50,000 events per check or incoming snapshot.

Both training and validation need at least two incident subjects and two normal controls. Validation needs new subjects in both groups. Any additional false positive, unreviewed match or incomplete match disqualifies the proposal. A replacement must keep every prior correct supplemental alert and either recover additional misses or reduce false alerts on both training and validation. Existing product actions remain intact.

## Automation and withdrawal

- `author` defaults in the demo to `local` for the deterministic comparison. Set `ai` to send only fact vocabulary, time windows, counts, the previous rule and aggregate feedback via an [authorized research route](ai-gateway.md). The review provider and proposal model are independent choices. No fallback across modes.
- Reload Defender after configuration. Only plans with `automatic` set to true are checked by the timer, every 300 seconds by default. Scheduled AI also requires enabled learning, research authorization, budget and an enabled `evolve` timer. A failed model call is never retried automatically on the same input. After checking the settings, retry with `learn`.
- Use `approvals show ID` and the normal authorized approval channels or CLI. Activation requires the worker to recheck the durable decision, expiry, plan, evidence and independent replay. Restrict home and CLI access to administrators.
- `adapt status NAME` shows results and the latest 100 alerts. Configured channels receive counts. `adapt withdraw NAME` cancels pending requests and stops this supplement. [Update approvals](response.md) and central policy controls remain separate.
