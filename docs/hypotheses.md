# Testing a research hypothesis for a year

[External research](../benchmarks/external/TRANSFER.md) checks transfer to separate corpora. The calendar described here applies to synthetic learner studies.

[한국어](hypotheses.ko.md) · [Registry](../src/dynamic_immunity/immune/hypotheses.py) · [Tests](../tests/test_hypotheses.py) · [External comparisons](../benchmarks/external/README.md)

The research model explains why a change should work, predicts a lower bound and writes the new `learn` and `revise` programs in one completion. The registry tracks the prediction for `learn`. The existing competition still judges `revise` by the next child it produces. Both programs use the [restricted interpreter](../src/dynamic_immunity/immune/program.py).

```mermaid
flowchart TD
    A["Current learner and last 16 generations"] --> C["Research model"]
    B["Past misses and measured forecasts"] --> C
    C --> D["Freeze claim, threshold, incumbent and candidate"]
    D --> E["Selection, independent audit and retention checks"]
    D --> F["Paired comparisons on days 0, 1, 7, 30, 90, 180 and 365"]
    E --> G["Rule proposals, replay and observation"]
    G --> H["Activation, rejection and operator withdrawal"]
    H --> B
    F --> B
    F --> I["Memory dreaming"]
    I -->|"Optional topic sharing"| C
```

## Evidence and boundaries

The model receives bounded failure counts, classroom examples, generated parent code, a research brief and a summary of up to 256 recent research entries. Up to eight prior forecasts contribute structured measurements, verdicts and structural counts such as loops and branches. Local `proposal.basis.references` link to those studies. Earlier free text, logs, operator examples, incident narratives and feed text stay out of this path. Treat the claim as untrusted display text. Dream topic sharing requires `dreaming.share_research_focus`.

The program pair, predicted mechanism, scope, threshold, calendar and curriculum version are recorded before the candidate sees a score. The incumbent is the comparator even when another parent inspired the proposal. A repeated syntax tree pair cannot register again with a different prediction. Different syntax can still express the same idea.

| Step | Evidence |
|---|---|
| Predict | Set a minimum gain of 1–50 hits (`extra_hits`) or a 10–90% decrease in interpreter steps (`steps_saved_pct`) on all families or a named family. |
| Try to refute | Require hits in scope. Reject a lost hit anywhere, harm to a normal case, invalid execution or a lost current HTTP contract that the baseline could solve. The two programs see identical fresh synthetic problems. |
| Repeat | Measure at most once per 24-hour window relative to registration. Never backfill missed days. The first success is `promising`. At least three successes spanning 30 days and a measurement in the latest due window give `supported`. Missing that window makes positive evidence `inconclusive`. A failure stays `refuted` even when a later panel passes. |
| Compare with operations | Track activation and rejection transitions separately. An operator-confirmed false positive marks the learner `withdrawn` and stops scheduled checks and reuse. A favorable forecast grants no deployment rights. |

Repeated synthetic checks measure stability on the curriculum. The current operator contracts may change between observations. Neither a synthetic score nor an activation count establishes effectiveness on live traffic.

## Operation

```sh
immunity status
immunity hypotheses
immunity hypotheses --show ID
immunity hypotheses --before NUMBER
immunity hypotheses --run
immunity memory --kind hypothesis
immunity evolve --invent
```

Only the final command above calls an authorized research model and may incur charges. Scheduled authors and manual requests share existing budgets. The default six-hour evolution timer retests up to 16 due studies per pass, including when no model is connected. Use `--run` to drain a backlog. Disabling learning, strategy search or authored learners pauses these checks. Check `remaining` and the oldest delay in `status`. Pass `next_before` to fetch the next 20 studies.

In each installation's `immunity.db`, `hypotheses` holds the proposal and `hypothesis_checks` holds dated results. Linked hashes expose missing or changed records. They cannot authenticate a database rewritten by an adversary. The ordinary journal retains up to 10,000 entries per kind for 366 days. Closed studies expire after 730 days from registration. At 4,096 studies, registration drops the oldest closed study or declines a new entry if all are open. Dreaming takes at most one daily vote on the learner channel from measured follow-ups. Registrations, missed windows and repeated verdict labels do not vote.

## Reproduction

[Four captured model forecasts](../benchmarks/results/hypotheses-model.json) came from two generations of `gpt-5.4-mini`. The second saw the first two summaries. All four lost hits. Codex reviewed those failures and proposed retaining singleton contrasts while letting the fixed verifier handle a redundant normal-row check. The reviewed version keeps the six-clause limit.

The [calendar and regression results](../benchmarks/results/research-calendar.json) cover five hypotheses at seven simulated dates with database restarts. Actual year-long field data remains outstanding. Across 32 separate decks the new learner retained 1,313 hits and reduced interpreter steps from 200,341 to 138,313. End-to-end latency is a separate measurement. Enterprise decisions and 6,200 sparse tasks were unchanged, including 33 and 7 false positives and 26,019 and 21,053 misses across the two sparse evaluation sets. The [bundled learner](../src/dynamic_immunity/immune/initial_agent.json) applies when there is no saved research state. Existing learned programs and live rules stay in place.

```sh
PYTHONPATH=src python benchmarks/research_calendar.py --retention
```
