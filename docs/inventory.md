# Connect an authorized inventory

[Connecting unfamiliar products and comparing expected assets](connecting-products.md) covers field mappings, `--scope`, `--peer`, per-operation evidence and history.

For OpenTelemetry, [connect existing pipelines or create a Collector](telemetry.md). Observe services from logs, metrics and traces, then verify enforcement independently.

Use [role-based enrollment](managed-assets.md) when one authoritative directory manages multiple system types. It supports new members without per-asset signing configurations.

See [automatic enrollment from management feeds](catalogs.md) for shared audit logs, CMDB joins, Kubernetes admission, VM power state and VDI heartbeat checks.

[한국어 가이드와 설정 예시](inventory.ko.md) · [Local lab evidence](inventory-labs.md) · [Approval and rollout](onboarding.md)

Run one watcher in a private observer home per tenant. Give it a directory of audit exports, a trusted JSON inventory, or a CSV export of the CMDB. No address scanning or implicit credential discovery takes place. Protect the inventory like a collector configuration. Only an operator should be able to change destinations, grants and training paths.

```bash
mkdir -p .immunity/exports .immunity/reviewed
python -c 'import json,time; print(json.dumps({"time":int(time.time()),"actor":"sample","event":"read"}))' > .immunity/exports/ledger.jsonl
immunity --home .immunity/observer onboard connect .immunity/exports --tenant example --reviewed .immunity/reviewed
immunity --home .immunity/observer onboard connections --history
```

Append `--interval 10` to `connect` for continuous reconciliation. The watcher notices new and removed assets, resumes complete JSONL records, checks for schema changes and reports failures through configured notification channels. Removing an entry stops future polling and design work. Active releases retain their own rollback process.

## Sources

Run `immunity --home .immunity/observer onboard connect .immunity/systems.json` with a file like this one. Resolve files relative to its directory.

```json
{
  "tenant": "example",
  "systems": [
    {"id":"erp","source":{"file":"exports/erp.jsonl"},"design":{"training":"reviewed/erp.json"}},
    {"id":"db","source":{"sqlite":"db.sqlite","table":"audit"},"domain":"database"},
    {"id":"build","source":{"url":"https://ci.example.invalid/job/release/lastBuild/api/json","key_env":"DI_PRODUCT_CI","auth":"basic"}},
    {"id":"vault","source":{"spec":"vault/spec.json","origin":"https://vault.example.invalid","oauth":"vault/reader"}},
    {"id":"archive","source":{"file":"snapshots.json"},"max_age":86400}
  ]
}
```

- In directory mode the filename stem is the system ID. Use lowercase letters, digits, hyphens, underscores and dots, starting with a letter, at most 64 characters. Keep only one export per ID in this folder. Directory and JSON inventories support up to 4,096 systems. CSV inventories use `--tenant` and up to 512 rows with `id,file,url,domain,key_env,auth,envelope` columns as needed. Choose exactly one file or URL per row.
- Files support JSON objects and arrays, headered CSV, JSONL and NDJSON. SQLite reads a bounded ordinary table in read-only mode. Snapshots accept 512 rows, 2 MiB and 64 KiB per record. Prefer append-only logs for larger feeds. The default event freshness limit is 300 seconds. Change `max_age` for infrequent jobs. Source data never chooses a destination.
- Direct GET reads one exact HTTPS path, or loopback HTTP on `127.0.0.1`. No redirects, query strings or embedded credentials. Select a nested array with `"envelope":"/data/items"`. The default is anonymous, or Bearer with a `DI_PRODUCT_` key reference. For Basic authentication the variable holds the complete username and API token separated by a colon. Use a dedicated reader credential of at least 32 bytes. For pagination, parameters, OAuth or binary protocols supply the [registered collector](extensions.md), fixed origin and either `oauth` or `key_env`. Use `arguments` for parameters. Network reads run in groups of up to eight.
- Detection uses [built-in field maps](../src/dynamic_immunity/control/adapters.py) and then looks for unique operation, identity and time fields. An inferred mapping supports observation only. The watcher keeps fingerprints for up to 1,024 recent records per source and reports new operation types after eight distinct observations. These statistics confer no permission or label.

## Design, delivery and checks

`--reviewed DIR` matches trusted `SYSTEM.json` panels to the inventory by ID. A per-asset `design` takes precedence. Supply [independently adjudicated cases](onboarding.md) via `training` and optional `feedback` JSONL. Paired requests select a bundled hook or generate a callback kit. Supply `openapi` and optionally `source` for an API, or `intent` for a pinned rollout contract. Restrict predictors with `fields`. Local generation is the default. Explicit `--provider` selection may incur costs, with a shared four-call budget per design home per UTC day. New panels retrigger learning. Unchanged panels rehearse every six hours. Inspect `design.directory` under the observer home and the aggregate `shadow` results. The signed approval, pilot and deployment roles still run independently. Install an enforcement hook only at a trusted pre-operation boundary after the product checks native permissions.

For cross-domain delivery set top-level `"forward":"collector.json"`. Use the [collector contract](enterprise.md#trust-and-integration-contract) with `audience` set to `central`, matching source IDs, independent keys and explicit signal maps. Only approved fresh facts go to `connections/central.jsonl`, signed and pseudonymized. Deliver this to the independent receiver's `control.spool`. Keep the identity key at the collector. Use one writer per file and rotate after handoff before the 128 MiB limit. The central receiver deduplicates evidence IDs.

Direct entries in `systems` default to central delivery only. For an existing policy site, add e.g. `"site_keys":{"office":{"billing":"DI_OFFICE_DB"}}` to the private collector file. The site receives the same pseudonymous facts signed specifically for `office` in `connections/site-office.jsonl`. Provision its `node` and `audience` as `office`, match the tenant and identity key, and mirror only the selected sources with their site-specific `key_env`. Give central only its own verification keys. Never distribute the collector file. Choose distinct signing keys for every source and destination, and separate site names from managed `fleet_sites`. A single audit feed can only represent one trust zone.

Deliver each file to its receiver's `spool`. Check `filtered` for nonmatching record types and `unmapped` for operations outside the signal map. `emitted` and `site_emitted` count durable appends. Confirm ingestion separately at the receiver. Check `delivery_errors` per destination. A retry deduplicates previously appended records within the bounded window. Removing a route stops subsequent delivery and leaves issued restrictions to expire.

For local gate health, add `"monitor_env":"DI_MONITOR_APP"` to the production site's private configuration and run `onboard watch site.json --port 9461`. Use a separate random secret of at least 32 bytes. Set the inventory asset's `monitor` object with `node`, `port`, `key_env` and the deployed 64-character `contract` hash. The read-only monitor authenticates fresh loopback responses. A healthy gate must match the contract, node, tenant and system, have current service health within 30 seconds and be on a healthy general release. `recent_gate_checks` counts systems reporting checks in the past five minutes on that revision. Monitoring never submits an operation.

Inspect `total`, `reachable`, `observing`, `healthy_gates`, `recent_gate_checks` and `attention` separately. Add `--require-gates` to fail a coverage check when any asset lacks recent verified gate activity. Single passes exit 2 on missing coverage, empty or invalid inventory, or stale data. A watcher retries. `connections --history` reads local state with the most recent 256 summaries and daily totals for 90 UTC days. Daily counts represent sampled asset observations. When status is `expired` or `inventory_error`, individual details are historical. A recent call proves activity on that path only.

Each entry in `checked_by_target` counts assets with a current check for that operation, including vetoes. `unchecked_by_target` covers missing checks only for signed product monitors declaring their operation list. Legacy monitors can report aggregate activity without any per-operation proof. Use `--scope` and `onboard coverage --gaps` for required operations and missing assets. On expiry, previous results remain available in history. [Reproduce all 46 eligible callbacks](../scripts/coverage_lab.py) with local signed monitors and synthetic inputs.
