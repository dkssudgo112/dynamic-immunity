# Connect a product without a built-in connector

[한국어와 실행 예제](connecting-products.ko.md) · [Skill](../.agents/skills/immunity-connect/SKILL.md) · [Inventory](inventory.md) · [Deployment](onboarding.md)

## Install the skill in the application's workspace

Use the CLI installed from this repository. Pick one command for the target workspace.

```bash
immunity onboard skill /path/to/application --agent codex
immunity onboard skill /path/to/application --agent claude
immunity onboard skill /path/to/application --agent agy
```

[Codex](https://developers.openai.com/codex/skills/) and [Antigravity](https://antigravity.google/docs/ide/skills) share `.agents/skills/immunity-connect`. [Claude Code](https://code.claude.com/docs/en/skills) uses `.claude/skills/immunity-connect`. The installer uses bundled files. It leaves identical files in place and refuses a different local copy. In a new session, ask the agent to connect your application.

> Use $immunity-connect to connect this payroll service to Dynamic Immunity. Prepare a private adapter from the sanitized audit sample and API spec. Write and test a bridge in this project if the product requires one. Verify receipt of a new event using the approved reader. Leave production permissions unchanged.

In Claude Code, invoke `/immunity-connect`. Other agents can use the skill and its two references directly. The agent needs access to product documentation or code and an authorized way to receive audit data. Background research models are configured separately.

## Prepare a private adapter

```bash
immunity onboard fields --sample sample.json
immunity onboard adapter office payroll PRIVATE/payroll-v1 --sample sample.json \
  --event /detail/opCode --actor /principal/ref --time /clock/utcMs --milliseconds \
  --domain service --file audit.jsonl
immunity onboard adapter-test PRIVATE/payroll-v1/inventory.json other.json
```

Use sanitized samples. `fields` reports eligible field paths and type counts, which can still include sensitive field names. Choose distinct paths for the operation, authenticated actor and original timestamp. Seconds and timezone-qualified ISO timestamps work without `--milliseconds`. The mapping pins the types of all three fields. The CLI only writes the new inventory. Supply a separate live feed.

Files can be JSON, CSV, NDJSON or JSONL with at most 512 records per read. Terminate each line in NDJSON and JSONL. For a fixed GET replace `--file` with `--url https://audit.example.org/v1/events --key-env DI_PRODUCT_READER` and supply a dedicated bearer token in the environment. Add `--envelope /items` for an array inside an object. Optionally supply `--openapi api.json --operation listEvents` to check the declared GET path. The local contract cannot select the origin. `--sample` and `adapter-test` work offline. The explicit `--read` option in place of `--sample` reads the fixed endpoint once. See [advanced collectors](extensions.md) or the [bridge workflow](../.agents/skills/immunity-connect/references/bridge.md) for custom formats, SDKs and pagination.

```bash
immunity --home PRIVATE/observer onboard connect PRIVATE/payroll-v1/inventory.json
immunity --home PRIVATE/observer onboard connections --history
```

Use a dedicated home. Match the adapter digest, event time, `records` and `activity.new_records` against the product. Confirm a fresh authorized event on a later poll. A snapshot replay may add zero new records. Check `schema_drift`, `source_error` and `stale` before resuming. An explicit `--reviewed PRIVATE/reviewed` lets the observer train on separately reviewed `payroll.json` examples and report `shadow.would_deny`. Projections cannot authorize enforcement or sign risk signals. [Pre-operation hooks and rollout](onboarding.md) require additional evidence, independent approval and an actual product integration point.

## Compare expected assets to observed paths

Option 14 or `coverage-config` prepares a reference file without contacting a product. Keep it independent of the observation inventory.

```bash
printf '%s\n' '{"kind":"records","file":"assets.csv","key":"/id","role":"/role"}' > roster.json
immunity onboard coverage-config office estate reference --roster roster.json --role reports=service
printf 'id,role\npayroll,reports\narchive,reports\n' > reference/assets.csv
immunity --home PRIVATE/observer onboard connect PRIVATE/payroll-v1/inventory.json --scope reference/scope.json
immunity --home PRIVATE/observer onboard coverage --summary --history
immunity --home PRIVATE/observer onboard coverage --gaps --resolve reference/scope.json
```

The missing archive causes exit code 2. `--resolve` looks up matching generations only in the supplied local records or Ansible file. The comparison uses pseudonyms by default. Individual system IDs can appear in ordinary connection reports, so use aliases.

- Use `--require reports=service.read,service.write` to require recent proof for both operations. A denial counts as a check. The 300-second window applies to each operation separately, subject to shorter health and receipt lifetimes. Legacy multi-operation receipts without individual timestamps receive no operation credit.
- Use `--catalog branch` for single-part catalog membership. To compare another trusted local home of the same tenant add `--peer east=HOME` to `connect` and use `"observer":"east"` in the relevant path. Comparison reads SQLite snapshots without loading peer code or independently validating remote signatures.
- For automatic file enrollment use `--exports`. Supply a trusted roster and place matching exports in the generated `audit` directory. `--learn` requires reviewed examples in `reviewed/ROLE.json`. One observation candidate is reused per approved role. Keep reference data and labels outside the live folder. Links and duplicate basenames are rejected.
- See the [multi-path example](connecting-products.ko.md) and [directory definitions](managed-assets.md). A scope can declare up to 32 groups, 4,096 assets and 16,384 paths. `require_generation` requires matching resource creation identifiers. `backend` requires a separate successful stream connection. For [inspected channels](stream-commands.md), combine `service.access` with the required operation targets. A sudden empty directory preserves the last denominator. A failed directory is unverified. Omitting `--scope` on the next poll clears the current comparison.
- `checked` requires all declared paths and at least one verified operation. `observe_only` covers passive requirements. `met` applies only to the declared scope. Check business success independently. `--history` filters the latest 256 polls and shows up to 90 UTC days of sums. Divide daily counts by `polls` for averages. The dashboard and the `immunity_coverage_assets`, `immunity_coverage_operations` and `immunity_coverage_verified` gauges expose counts and freshness without asset labels.

[Adapter integration tests](../tests/test_connect_skill.py) · [SQLite site](../benchmarks/results/coverage-site.json) · [Local design](../benchmarks/results/coverage-local.json) · [OpenAI design](../benchmarks/results/coverage-openai.json)
