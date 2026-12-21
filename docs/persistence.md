# Long-term intrusion signals and local protection

[한국어](persistence.ko.md) · [Alert approval](adapt.md) · [Independent validation and deployment](enterprise.md) · [Control CLI](cli-control.md)

An added authentication method may precede a sensitive query by months. Track the sequence, check the current state against a reviewed baseline and require fresh independent evidence for local containment. Each feature is opt-in.

| Path | Evidence | Result |
|---|---|---|
| Central timeline | Authenticated signals across sources, domains and trust zones | A case for one tenant and actor |
| Long-term alert | Detector decisions and separate adjudication | An AI or local rule tested on a later period and approved by a person |
| Inventory | Pinned baseline and a collector-signed complete snapshot | Report added, changed or missing entries even without other activity |
| Local containment | Repeatedly confirmed additions plus current evidence from a separate zone | A time-limited veto on specific operations under a separately signed policy |

## Disposable example

Install the current checkout with `python -m pip install .`. Use a fresh directory. Replace `ID` with the new approval ID each time. Approval commands below are for this simulated home only.

```sh
immunity adapt demo history-lab --mode runtime --long-term
immunity --home history-lab adapt learn reports
immunity --home history-lab approvals show ID
immunity --home history-lab adapt scan reports
immunity --home history-lab approvals approve ID --by lab-admin
immunity --home history-lab adapt scan reports
immunity --home history-lab adapt status reports
```

The synthetic timeline includes an identity risk on day 1, a cloud policy signal on day 12, host activity on day 35 and a bulk read on day 60. Labelled replay also includes network activity 30 days after the read. That downstream event is absent from the operational example. The rule can warn at the read.

Expect zero alerts before approval and three after. Repeat from `learn` with a new approval to include reads on day 155 and see two more alerts. Stop with `adapt withdraw reports`. For simulated code review use `--mode source` with a separate fresh directory. Both examples run without model or external channel calls.

## Timeline and alert settings

- The central `control.history_days` defaults to 14. Select 30, 90, 180 or 365 for longer review. Inspect `immunity control timelines`. Signals must be more than five minutes apart. More than 64 candidates defer the decision. Processing prunes signals at the selected horizon and cases at the larger of 90 days or that horizon. Short-term estimates are withheld for pairs spanning more than 14 days.
- A [defense plan](adapt.md) has a separate `defense_reviews.NAME.history_days` setting. Omitting it retains the existing one-hour maximum. Use a new plan name and choose 30, 90, 180 or 365 days for long-term alerts. Runtime mode uses allowed facts alone. Source mode also rechecks the pinned review and files. With `author` set to `ai`, only aggregates reach the authorized, metered research model.
- Require two ordered prior signals and a target across three domains for the same actor. The first precedes the target by more than 14 days. Presence-only and unresolved prerequisites do not count. Equal timestamps cannot establish order. Repeated activity cannot erase a valid earlier sequence.
- The independent check begins after all training reviews close and uses disjoint subjects. Unknown verdicts never count as normal. An added false alert or loss of previously correct detections prevents replacement.
- Supply chronological `incoming` snapshots. Only the two approved prerequisite types are carried forward under pseudonyms in the local DB. The target must occur in the new input. More than 50,000 events including history stops evaluation. Successful scans prune history at the configured horizon. Withdrawal removes the carryover. Inspect the alert's `timeline` and `span_seconds` with `adapt status`. Manage the original files and approval history separately.

## Inventory during quiet periods

Periodically export a complete snapshot from an authorized directory, asset manager or EDR. The verifier consumes supplied records. The operator provides collection and delivery. Merge the following into existing control settings or a dedicated control file. Align tenant, identity key, source and zone across the collector and receiver. Sign separately for each audience.

```json
{
  "tenant": "example",
  "audience": "central",
  "identity_env": "DI_IDENTITY",
  "history_days": 180,
  "inventory": {
    "source": "inventory-sensor",
    "zone": "identity-audit",
    "key_env": "DI_INVENTORY",
    "baseline": "<absolute-baseline-file>",
    "fingerprint": "<reviewed-fingerprint>",
    "snapshot": "<absolute-current-file>"
  }
}
```

1. Provision a dedicated inventory authentication key distinct from the identity key and other sources' keys. Use a separate source and trust zone. Keep raw inventory at the trusted collector. Supply a stable account ID as `actor` and a stable object ID as `object`. Never include secrets, authentication tokens or file contents.
2. Feed a reviewed JSON array of normal entries to `immunity control --config COLLECTOR baseline-state < approved.json`. Save the output as the protected baseline. Independently pin its `fingerprint` in trusted settings. Keep baseline administration separate from the collector.
3. Use `immunity control --config COLLECTOR attest-state < observed.json` for current inventories. Replace the sample `observed` with the actual observation time in Unix seconds. Set `complete` to true only if collection succeeded in full. Atomically replace the receiver's snapshot with successful output.
4. The existing central and site workers poll the file. For manual processing run `immunity --home HOME control --config RECEIVER tick`. Replace the last argument with `inventory` to inspect state. Investigate collection gaps, clocks, configuration or signatures on `unavailable`. Displayed details may reflect the last successful observation.

```json
{
  "observed": 1700000000,
  "complete": true,
  "items": [
    {"actor":"account-a","kind":"agent","object":"endpoint","state":"enabled"},
    {"actor":"account-a","kind":"credential","object":"device-b","state":"present"}
  ]
}
```

Accepted kinds are `account`, `credential`, `privilege`, `startup`, `agent`, `logging`, `configuration`, `integrity` and `deployment`. The state is `present`, `enabled`, `disabled` or a precomputed 64-character lowercase hex fingerprint. Limit each input to 4,096 entries and 2 MiB. Keep observations less than 300 seconds old. Future observations are refused.

## Enforcement boundaries

The central worker reports the initial difference. An added active account, credential, privilege or startup entry qualifies for the internal `service.persistence` fact only when observed again at least a day later within the configured horizon. A clean intervening snapshot resets it. Two observations cannot prove continuous presence. Changes, deletions and disabled entries are review only. Ordinary collectors cannot send this fact.

At the site require fresh authenticated signals for the same account from a separate zone and domain. A clause could require `network.unusual`, `service.persistence` and `vdi.risk` and cover only `database.read`. Follow [independent qualification, approval and staged deployment](enterprise.md). The validation signature binds the reviewed baseline fingerprint, tenant, source, zone and retention period. A changed baseline needs fresh review. Approval of an AI alert grants no containment rights.

Only actor-scoped operations are eligible. Session presence, shared machines and old alerts cannot authorize a veto. The independent signal time and signed policy determine expiry. Inventory polling cannot renew a restriction. When inventory is unavailable, no new inventory-based restrictions are issued. Earlier leases expire or are rolled back. Enforcement covers integrated product gates only. This path cannot remove accounts or isolate arbitrary machines.
