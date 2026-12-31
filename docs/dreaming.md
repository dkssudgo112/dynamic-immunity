# Memory dreaming for long-running installations

[한국어](dreaming.ko.md) · [Implementation](../src/dynamic_immunity/dreaming.py) · [Tests](../tests/test_dreaming.py) · [Memory and recovery](memory.md)

Defender consolidates recurring observations into questions for the next experiment. It runs locally on a background timer. Request handling does not wait for a sweep. A sweep cannot change a live rule, authorize an action or start an AI request.

## Inspect a sweep

Run these commands in the worker's home, or specify `immunity --home HOME dream`.

```bash
immunity dream
immunity dream --topic coverage
immunity dream --preview
immunity memory --kind dream --limit 7
immunity dream --months
```

Inspect `health` for freshness and `advice` for the currently eligible recommendation. The snapshot includes source counts, the days supporting and contradicting each topic, rejection reasons, expiration times, retained methods and candidate comparisons. Day numbers count UTC days from 1970-01-01. Timestamps are Unix seconds.

`--preview` recomputes without writing. `immunity dream --run` commits a sweep once per UTC day. A missed interval produces one new assessment of available evidence. The worker does not invent results for days it missed.

## From evidence to experiments

1. **Light** reads the last 28 complete UTC days. Each observation channel gets one vote per day per topic. Indexed presence checks for operator and runtime outcomes, log readers and advisory checks keep high-volume sources bounded. Other inputs have a limit of 128 entries per kind per day. A day exceeding this limit is excluded for that kind. Malformed records and excluded days appear under `light.incomplete`. Missing evidence never counts as a successful day.
2. **REM** groups recurring observations by precision, coverage, transfer to new examples, collection continuity and recovery. The most recent week has weight 4, the preceding week 2, and the previous fortnight 1. Problem days add weight and days with only clean signals subtract it. Practice can guide the choice of tests. Production metrics remain separate.
3. **Deep** requires at least three distinct problem days and two channels with at least two days each. The earlier days must include two channels, with a later day confirming a previous channel. The score must reach 6, the last problem must fall within seven days, and a newer clean day suspends the recommendation. Channel counts describe different measurements and do not establish independent identities or causation. Collection and recovery findings are for operator review only.

A confirmed research focus can add selection exercises. An existing precision requirement takes precedence. An independently promoted local method can enter the library after improving on its predecessor on a separate transfer panel while preserving every previous hit, with no invalid results or false positives. Repeating a source audit gives the same panel and cannot renew the method's lifetime.

A sweep tests at most two methods for admission and compares at most two recalled or recombined candidates with the current method. One improving candidate can occupy one existing selection slot once per day. The subsequent independent audit and release gates still apply. Revoked components are excluded. The library retains up to 16 methods for 730 days from the original measurement. The [daily journal](memory.md) and the last 60 months of aggregate counts have separate retention limits. Monthly totals never feed back into the learner.

## Configuration and supervision

Merge these defaults into the existing `config.json` and restart the worker.

```json
{
  "dreaming": {
    "enabled": true,
    "suppress": [],
    "share_research_focus": false
  },
  "defender": { "timers": { "dream": 21600 } }
}
```

- The worker checks every six hours. Set the timer to 0 for manual operation. Disabling `dreaming.enabled` or `learning.enabled` also prevents using previous recommendations. Add any of `precision`, `coverage`, `transfer`, `collection` or `recovery` to `suppress` to withhold that topic.
- A topic of the first three also reaches the [guide](defender.md#by-itself) with `experience.auto` on: the model that rewrites it is told which of the three gaps to look for first, in a sentence that ships with the program. With `experience.hub` the service sends the name of the topic along.
- For research, the default does not send a new field to a model. Opting in to `share_research_focus` adds one fixed category to an existing [authorized research request](ai-gateway.md). The consolidation process accepts no instructions from log lines, advisory descriptions or provider replies.
- Use `immunity defender status` to check the worker lease, pending work and the last sweep. A snapshot two UTC days old is stale. A clock reversal pauses recommendations. The worker renews a 90-second lease every 30 seconds during long tasks. A new owner recovers interrupted work. A late response from a previous attempt cannot acknowledge its replacement. After three interrupted attempts a job stays failed.
- The resident worker backs off for up to 60 seconds on transient SQLite and filesystem errors. A sweep commits the daily receipt, checkpoint and monthly summary together. External effects still need their own idempotency controls.

The three phases follow the design of [OpenClaw's memory consolidation](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/docs/concepts/dreaming.md). This implementation uses a fixed vocabulary and local evaluations. It reads no OpenClaw accounts or transcripts.

Reproduce the [simulated six-year run](../benchmarks/results/dreaming.json) with `PYTHONPATH=src python scripts/dreaming_lab.py`. The lab tests persistence and bounded retention in a temporary SQLite home. It does not measure years of real uptime or production detection accuracy.
