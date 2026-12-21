# Defense memory

See [the research registry](hypotheses.md) for frozen predictions, seven dated checks, operator withdrawals and the separate retention limits for studies.

[한국어](memory.ko.md) · [Implementation](../src/dynamic_immunity/memory.py) · [Restart tests](../tests/test_defense_memory.py)

Each installation keeps its own collection checkpoints and experiment history in `immunity.db`. The worker can resume after a restart without loading a model. Local request checks do not search the history.

[Defense knowledge graph](knowledge.md) connects incident reviews, rule transitions and approvals.

## Inspect progress

Use [memory dreaming](dreaming.md) to inspect recurring problems, independent retests and long-term trends. `immunity memory --kind dream` lists the daily receipts.

Use the same home as the worker. These commands open the database read-only.

```bash
immunity memory --kind sensor
immunity memory --kind feed --subject osv
immunity memory --kind rule
immunity memory --kind research --subject search
immunity memory --kind experiment --limit 5
immunity evolve --lineage
immunity outcomes --days 30 --daily
```

`sources` reports checkpoint revisions, last attempt (`checked`), last successful poll (`last_ok`), and processing progress. Times are Unix seconds. `entries` lists recent measurements, newest first. Use `--subject` with an identifier from the output or `--before` with the returned `next_before` value to continue through the history. The page size is 1–200 entries.

| Kind | What to look for |
|---|---|
| `sensor` | File offset, bytes outstanding, matches, historical counts, rotations and missing files |
| `feed` | Per-source status, inventory and advisory counts, OSV inventory fingerprint and next detail position |
| `incident` | Pseudonymous incident reference, surface, event count, review and response status |
| `rule` | Rule signature, lifecycle states, and predecessor ID on renewal |
| `experiment` | Dataset and attempt fingerprints, candidate families and signatures, coverage and conflicts |
| `research` | Search plans, parent identifiers, before and after scores, selection and audit panels, learner and research procedure decisions |
| `drill` and `arena` | Replay and simulation measurements, kept separate from production outcomes |

## Resume safely

Scheduled `immunity defender once` processes release their inbox lease on completion. They skip recovery when a different worker holds a live lease. The initial run can register a timer before its first sensor poll is due.

A configured host log starts at EOF on first registration. Later polls use a home-specific key derived from the path and pattern, a file identity, hashes of the prefix and cursor boundary, a byte offset and partial-line state. Each poll reads at most 1 MiB per file and applies up to 128 live matches. A revision check rejects a competing reader's stale batch. The SQLite transaction commits the cursor and event writes together. External alert delivery is separate.

Unavailable files keep their previous position. Replacement or truncation increments the gap counter and restarts from the beginning of the new file. Deleted data cannot be reconstructed. After a gap longer than `sensors.max_resume_age_seconds` (default 3,600), pre-existing matches count as historical evidence without raising a current client's risk. This uses elapsed time since the last successful poll, independent of timestamp formats in the log.

The [advisory monitor](../src/dynamic_immunity/feeds/monitor.py) tracks configured OSV, nginx, vendor and KEV checks independently. Each scan rechecks the inventory. Direct malicious-package matches take priority. When more than 25 detail requests are needed, the next pass rotates through the remaining advisory IDs. A partial response keeps the prior successful timestamp. A notification still needs a matching registered operation and operator approval before an update can run.

## Reuse evidence

A repeated failure can be recognized after the short working set rolls over. A different strategy may revisit a training miss. Additional operator-confirmed normal examples can resolve ambiguity. Changing the learner alone cannot reopen a failed independent evaluation. Preview runs leave the experiment history unchanged.

An expired local learned rule needs new matching, flagged, non-drill evidence after its deadline. A replacement gets a fresh ID, replay checks and observation window. Manual retirement, false positives, contract changes, fleet withdrawals, and unknown historical reasons never authorize a retry. Neither a simulated score nor an advisory grants release authority.

## Retention and upgrades

Back up the installation and restart all workers on the same version. The first writable open adds the new tables and retirement field. Existing free-text notes are never treated as authority to reactivate a rule. New history starts at upgrade time.

The worker prunes `memory_journal` daily and every 256 inserts to 366 days and 10,000 rows per kind. An attempt forgotten by both the journal and the working set may be evaluated again. Pruning does not delete `memory_sources` checkpoints, existing rules, approvals or learner state. The journal omits raw log lines, external descriptions, model responses and credentials. The original event and advisory stores can contain sensitive data. Protect the database and backups.

The separation of ingestion checkpoints and bounded history was informed by OpenClaw's [ingestion state](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/extensions/memory-core/src/dreaming-ingestion-state.ts) and [session ingestion](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/extensions/memory-core/src/session-ingestion.ts). This implementation uses local SQLite transactions and imports no OpenClaw data.
