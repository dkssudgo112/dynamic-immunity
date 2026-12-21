# Virtual patching until verified repair

[Advisory watch](watch.md) can poll new bulletins and prepare both approval requests after independent checks.

[한국어](virtual-patching.ko.md) · [CLI](cli.md#virtual) · [Updates](response.md) · [Code review](adapt.md) · [AI routing](ai-gateway.md)

Temporarily veto a specific operation on a known affected deployment. Coverage is limited to the gates and fields actually connected. Continue the permanent repair and verify each outcome separately.

**Migration**  Legacy CVE drafts from `feed` are observation only, including previously auto-promoted drafts when loaded by the new engine. The normal learning cycle and model review cannot authorize a temporary veto. Review existing protections before switching workers. Grants do not travel through Fleet. Restart old workers to use the new path.

## Try it locally

Install this checkout in a virtual environment and run the synthetic walkthrough.

```sh
python -m pip install .
immunity demo cve
```

The example uses a scripted author and simulated approvals and health reports. The loopback proxy shows HTTP 200 before approval, 403 on the selected request after the pilot, and 200 for ordinary use. A separately approved update of a fixture package ends in `FIXED`.

For a source-free database home, use a disposable monitoring key for this example only. Provision production keys separately. Replace `ID` with the new approval identifier.

```sh
export DI_VIRTUAL_HEALTH="$(python -c 'import secrets; print(secrets.token_hex(32))')"
immunity virtual demo db-lab --mode runtime --target database.read
immunity --home db-lab virtual prepare export --news db-lab/news.txt
immunity --home db-lab virtual status export
immunity --home db-lab approvals show ID
immunity --home db-lab approvals approve ID --by lab-admin
immunity --home db-lab virtual status export
```

Approval starts a pilot. Without a health report the lease runs out after 300 seconds. Stop earlier with `immunity --home db-lab virtual withdraw export`. Try `immunity virtual demo code-lab --mode source --target web.request` for a separate synthetic source review.

## Bind the service

Dedicate one DI home to one service. No caller-controlled header selects the service. Reference an existing [response plan](response.md) by its update name. A repair artifact is optional during temporary qualification. Require a fresh runtime identity, file hash and known exposure plus a matching OSV or pinned publisher record. Handle malicious packages as incidents. News can only narrow the search by advisory ID.

```json
{
  "virtual_service": "orders",
  "virtual_patches": {
    "export": {
      "update": "orders",
      "advisory": "CVE-2099-90001",
      "mode": "runtime",
      "target": "database.read",
      "author": "local",
      "automatic": false,
      "training": {"file": "<absolute-training-path>", "sha256": "<sha256>"},
      "validation": {"file": "<absolute-validation-path>", "sha256": "<sha256>"},
      "health": "<absolute-health-path>",
      "health_env": "DI_VIRTUAL_HEALTH",
      "pilot_percent": 20,
      "soak_seconds": 60,
      "ttl_seconds": 3600
    }
  }
}
```

- `runtime` rejects a source property and skips project and review access during qualification. Omit `project` from the separate update plan if that also needs to run without source.
- `source` requires a [pinned Claude or survey review](adapt.md) in the source property. For example, use the output of `immunity --home HOME adapt pin --root PROJECT --map database.sensitive=reports.py --claude review.json`. A kept finding must match the operation's domain. The reviewer confirms version and relevance. Missing evidence stops the plan.
- `local` builds deterministic exact conditions from the training cases. `ai` uses an authorized research model to select from eligible conditions using aggregate counts, field names and previous outcomes. It receives no source, raw selectors, subject IDs or holdout. `feed` accepts supported exact conjunctions from an observing draft for the same advisory and package version on the web or agent path. This uses the separately authorized advisory role. Homes with virtual plans do not attach their stored survey profile to feed prompts.
- The last 32 terminal results and selector fingerprints per plan inform subsequent proposals. Failed checks, false positives and service failures disqualify the failed conjunction and broader subsets. An unchanged denied request is not automatically resubmitted. Pin revised evidence and repeat independent review.

### Independent panels

Make two separately curated JSON files of this form. Use the deployed artifact hash as `runtime_sha256`. Event and subject aliases must each be unique within and across panels. Provide at least two subjects per outcome per file and a legitimate case on the same resource. Web and agent checks include relevant local must-allow examples and trusted normal samples.

```json
{
  "binding": {"service":"orders","advisory":"CVE-2099-90001","target":"database.read","version":"1.0.0","runtime_sha256":"<sha256>"},
  "cases": [
    {"id":"a1","subject":"s1","expect":"protect","fields":{"resource":"orders","qualifier":"private_notes"}},
    {"id":"a2","subject":"s2","expect":"protect","fields":{"resource":"orders","qualifier":"private_notes"}},
    {"id":"a3","subject":"s3","expect":"allow","fields":{"resource":"orders","qualifier":"title"}},
    {"id":"a4","subject":"s4","expect":"allow","fields":{"resource":"other","qualifier":"private_notes"}}
  ]
}
```

Each file has a 512-case, 1 MiB limit. Use non-secret selectors with no personal information. All selected fields must match, ignoring case. Ensure independent collection, labels and write permissions. Pinning cannot establish ground truth.

| Target | Fields | Gate |
|---|---|---|
| `web.request` | `path_clean`, one `args` name=value pair, `method` | Python proxy or authorization engine. Require path and argument |
| `agent.tool` | `tool`, `source`, one classification in `labels` | DI tool event. Require tool and another condition |
| `mcp.call` | `mcp_server`, `mcp_tool`, `source` | MCP proxy. Require server and tool |
| `database.read` etc. | `resource`, `qualifier` | SQLite table and column, or insert/delete for those writes |
| `host.execute`, `network.egress`, `iam.grant`, `cloud.write`, `jenkins.deploy` etc. | `resource`, `qualifier` | Trusted integration before the named operation |

Web plans select Python automatically. Explicit standalone Rust Edge is refused. The referral edge delegates to the engine. Restart existing servers and check actual routing. For SQLite use `virtual_database(engine, path, actor)` from `dynamic_immunity.control.gates`. At a site with central policy, retain both gates via `guarded_database(site, path, actor, virtual_engine=engine)`. Check all actual connections.

For other [registered operations](../src/dynamic_immunity/control/model.py), call `immunity --home HOME virtual check network.egress` with a server-derived object such as `{"actor":"account-alias","resource":"registered-service","qualifier":"restricted-destination"}` on stdin. Derive identity and operation values at the trusted application boundary. Exit 1 denies, 2 is an error. Even on 0, continue native authorization. Python integrations can use `dynamic_immunity.ops.virtual_patch.check_operation`. No remote OS or network appliance changes are made by these calls. Immutable backup and recovery operations remain separately controlled.

## Cover multiple risk patterns

One orders table can have two restricted columns, `private_notes` and `archive_notes`, and a permitted column, `title`. An existing site plan can now cover both restrictions under one service, version, advisory and operation.

1. Keep the existing single condition and ticket format when one condition suffices. Otherwise group up to eight alternatives using observed training tuples only. Each alternative requires all its fields. A match on any alternative counts. Values from different rows never form a new tuple.
2. Never reuse a training event across alternatives. Each must uniquely protect at least two subjects in training and two more in validation. Both panels need a legitimate example on the corresponding resource. A missed risk or a single false positive prevents approval. Search is bounded and can miss feasible combinations.
3. `ai` requires an authorized research route. `auto` permits local selection if that route is unavailable. An invalid response or failed validation cannot authorize a patch. Legacy `feed` drafts support single conditions only. See the [research evidence](research-evidence.md).
4. In `virtual status NAME`, `record.proposal.selector.any` and `record.checks.validation.groups` share an order. Each `unique` count is exclusive to that alternative. Approval and withdrawal cover the entire group. A confirmed false positive retires it. Failure history excludes each component and broader equivalents because attribution within a group is uncertain.

Add `--grouped` to the earlier `virtual demo` command using a fresh directory to exercise both columns. Two synthetic controls cannot estimate a production false positive rate.

## Priority and approvals

| Situation | Minimum observation before requesting approval | Internal preparation target |
|---|---:|---:|
| External with current KEV match or confirmed miss for that advisory | No added delay | 15 minutes |
| Other external, KEV or confirmed miss | 30 minutes | 1 hour |
| Internal | 1 hour | 6 hours |
| Isolated | 24 hours | 24 hours |

These targets run from `started` to `due`. Actual timing depends on available inputs and worker execution. With `automatic` enabled, Defender checks plans every 60 seconds by default. Monitoring continues for registered plans even if new automatic preparation is disabled. Run `immunity --home HOME defender run` or poll `virtual monitor NAME`. Pending matches are counted without a veto.

Inspect the conditions and checks in `virtual status NAME`. Review `approvals show ID` or use the normal approval channel. The worker rechecks the stored vote, expiry, deployment, review and both panels before activation. Approval covers an initial 1–25% deterministic cohort and expansion on healthy observations. Observe-only engines cannot block.

## Monitoring and removal

Give the independent monitor and verifier a dedicated secret of at least 32 bytes. Keep it out of models and notification channels. Supply the actual approval ID and `proof`, Unix observation time and measured results.

```json
{"approval":"<approval>","proof":"<proof>","observed":1700000000,"healthy":true,"false_positives":0,"samples":12}
```

Use successful output from `immunity virtual attest DI_VIRTUAL_HEALTH < report.json` to atomically replace the plan's health file. Supply the first report within 300 seconds after approval. Expansion requires at least two healthy observations with samples separated by the configured soak interval. Continue publishing fresh reports less than 300 seconds apart. Duplicate or unrelated reports cannot renew protection.

- A reported failure or false positive withdraws only this overlay. Expired health or authorization stops vetoes even before the next worker tick. Set a maximum lifetime of 600–604800 seconds from approval.
- Use `virtual withdraw NAME --false-positive` for confirmed mistakes, or omit the flag for ordinary withdrawal. Inspect `enforcing`, `hits` and `history` locally.
- [Permanent repair](response.md) requires its own `respond prepare NAME`, checks and approval. A successful verified deployment for the same incident and matching runtime version and hash retire the overlay as `fixed`. During deployment, the old grant cannot cover the new binary or renew its lease. Verified rollback to the original version preserves valid temporary protection. Investigate `stale` as unavailable or changed evidence. It does not establish repair.
