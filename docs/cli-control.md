# `immunity control` · Enterprise policy

**English** · [한국어](cli-control.ko.md) · [Dynamic Immunity](../README.md) · [Operator manual](README.md) · [CLI reference](cli.md) · [onboard](cli-onboard.md)

Keep the collector, independent reviewer, publisher and site in separate homes. Set `--config FILE` before the operation name to use a trusted JSON file. Otherwise the CLI reads the home's `control` block. Read [the trust contract](enterprise.md#trust-and-integration-contract) before signing or installing a release.

```text
immunity [--home HOME] control [--config FILE] OPERATION [ARGUMENTS] [OPTIONS]
immunity control publish --help
```

Brackets mark optional arguments. Braces list alternatives. An ellipsis accepts additional values. Append `-h` or `--help` to inspect a command. Defaults shown here are parser defaults. A command may impose additional requirements for a selected mode.

| Task | Jump to command |
|---|---|
| [Signed evidence](#signed-evidence) | [`collect`](#control-collect) · [`ingest`](#control-ingest) · [`tick`](#control-tick) · [`cases`](#control-cases) · [`baseline-state`](#control-baseline-state) · [`attest-state`](#control-attest-state) · [`inventory`](#control-inventory) · [`timelines`](#control-timelines) · [`review-timeline`](#control-review-timeline) · [`label`](#control-label) · [`learn`](#control-learn) · [`candidate`](#control-candidate) |
| [Approval and rollout](#approval-and-rollout) | [`validate`](#control-validate) · [`request`](#control-request) · [`approve`](#control-approve) · [`publish`](#control-publish) · [`install`](#control-install) · [`probe`](#control-probe) · [`attest`](#control-attest) · [`status`](#control-status) · [`history`](#control-history) · [`actions`](#control-actions) |
| [Site enforcement](#site-enforcement) | [`serve`](#control-serve) · [`check`](#control-check) · [`fleet-serve`](#control-fleet-serve) · [`fleet-check`](#control-fleet-check) · [`fleet-hook`](#control-fleet-hook) · [`fleet-signal`](#control-fleet-signal) · [`database-serve`](#control-database-serve) · [`libvirt-serve`](#control-libvirt-serve) · [`gerrit`](#control-gerrit) · [`context`](#control-context) · [`opa`](#control-opa) · [`bridge`](#control-bridge) · [`ack`](#control-ack) · [`command-samples`](#control-command-samples) |
| [Active sessions](#active-sessions) | [`session-collect`](#control-session-collect) · [`session-ingest`](#control-session-ingest) · [`sessions`](#control-sessions) · [`session-review`](#control-session-review) · [`session-status`](#control-session-status) · [`session-reconcile`](#control-session-reconcile) |
| [Recovery](#recovery) | [`ticket`](#control-ticket) · [`restore-points`](#control-restore-points) · [`restore-request`](#control-restore-request) · [`restore-review`](#control-restore-review) · [`restore-sign`](#control-restore-sign) · [`restore-worker`](#control-restore-worker) · [`restore-status`](#control-restore-status) |

## Signed evidence

[Guide](enterprise.md) · [Back to commands](#immunity-control--enterprise-policy)

### `control collect`

Normalize and sign local JSON lines from stdin.

`immunity control collect SOURCE`

### `control ingest`

Verify a batch of up to 256 signed JSON lines from stdin.

`immunity control ingest`

### `control tick`

Consume signed events and process cases or local containment.

`immunity control tick`

### `control cases`

Show recent cross-domain cases.

`immunity control cases`

### `control baseline-state`

Read a reviewed array from stdin and print a pseudonymous baseline and fingerprint. See [long-term protection](persistence.md) for setup.

`immunity control baseline-state`

### `control attest-state`

Read an observed time and complete inventory and print authenticated evidence for the configured audience.

`immunity control attest-state`

### `control inventory`

Inspect the latest comparison and input freshness.

`immunity control inventory`

### `control timelines`

Review historical associations without enforcement.

`immunity control timelines`

### `control review-timeline`

Label a historical association.

`immunity control review-timeline CASE_ID {normal,incident}`

### `control label`

Adjudicate a case.

`immunity control label CASE_ID {normal,incident}`

### `control learn`

Propose an additive policy from labelled cases.

`immunity control learn`

### `control candidate`

Print the latest candidate for an independent review.

`immunity control candidate`

## Approval and rollout

[Guide](enterprise.md) · [Back to commands](#immunity-control--enterprise-policy)

### `control validate`

Evaluate a candidate on independent cases and sign.

`immunity control validate CANDIDATE EVIDENCE KEY`

### `control request`

Route a digest-bound approval through the outbox.

`immunity control request PACKET`

### `control approve`

Countersign an approved request.

`immunity control approve PACKET IDENTIFIER KEY`

### `control publish`

Publish to the canary, or the fleet with a witness.

`immunity control publish [OPTIONS] APPROVED KEY`

| Option | Behavior and values |
|---|---|
| `--proof PROOF` | Attach witnessed pilot evidence for fleet rollout |

### `control install`

Install one verified artifact.

`immunity control install ARTIFACT`

### `control probe`

Run local service and regression checks.

`immunity control probe [OPTIONS] EVIDENCE`

| Option | Behavior and values |
|---|---|
| `--unhealthy` | Report a failed health probe |

### `control attest`

Sign successful canary observations.

`immunity control attest KEY`

### `control status`

Show current local deployment and last tick.

`immunity control status`

### `control history`

Show the latest site deployment and action receipts.

`immunity control history`

### `control actions`

Show pending site-specific leases.

`immunity control actions`

## Site enforcement

[Guide](managed-gates.md) · [Back to commands](#immunity-control--enterprise-policy)

### `control serve`

Watch a site, optionally serving local HTTP authorization.

`immunity control serve [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--port PORT` | Expose authorization checks on loopback to scoped clients |
| `--interval INTERVAL` | Polling interval in seconds · Default `1` |

### `control check`

Veto a trusted operation, returning exit code 1 for a denial.

`immunity control check [OPTIONS] REQUEST`

| Option | Behavior and values |
|---|---|
| `--ticket TICKET` | Present a one-use recovery ticket |

### `control fleet-serve`

Check product actions against a signed, live directory over mutual TLS.

`immunity control fleet-serve [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--interval INTERVAL` | Polling interval in seconds · Default `1` |

### `control fleet-check`

Check a product action using the local workload certificate and JSON on stdin.

`immunity control fleet-check`

### `control fleet-hook`

Run a trusted product callback through the mutual TLS gate.

`immunity control fleet-hook {git-receive,gerrit-review,jenkins-deploy,linux-open} ARGUMENTS ...`

### `control fleet-signal`

Submit an independent sensor observation using its certificate and JSON on stdin.

`immunity control fleet-signal`

### `control database-serve`

Refresh short direct SQL permissions for one reviewed view plan.

`immunity control database-serve --sha256 SHA256 [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |
| `--interval INTERVAL` | Polling interval in seconds · Default `1` |

### `control libvirt-serve`

Run the local deny-only polkit relay.

`immunity control libvirt-serve --sha256 SHA256`

| Option | Behavior and values |
|---|---|
| `--sha256 SHA256` | Expected SHA-256 digest of the reviewed input · **Required** |

### `control gerrit`

Synchronous ref-update or commit-received hook.

`immunity control gerrit HOOK ...`

### `control context`

Encode the identity context for local OPA.

`immunity control context REQUEST`

### `control opa`

Compile the current local OPA bundle.

`immunity control opa PATH`

### `control bridge`

Write signed desired state for a local enforcement bridge.

`immunity control bridge PATH`

### `control ack`

Record a local bridge receipt.

`immunity control ack IDENTIFIER {applied,failed}`

### `control command-samples`

Read private unlabelled command projections for review.

`immunity control command-samples [OPTIONS] CHANNEL`

| Option | Behavior and values |
|---|---|
| `--limit LIMIT` | Maximum records to show · Default `100` |

## Active sessions

[Guide](sessions.md) · [Back to commands](#immunity-control--enterprise-policy)

### `control session-collect`

Sign active session evidence for the central collector only.

`immunity control session-collect SOURCE`

### `control session-ingest`

Accept one signed central session snapshot, including empty snapshots.

`immunity control session-ingest SOURCE`

### `control sessions`

Observe session directories or process explicitly approved responses.

`immunity control sessions [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--interval INTERVAL` | Repeat every N seconds, at least 5 |

### `control session-review`

Inspect an exact session request locally.

`immunity control session-review [OPTIONS] IDENTIFIER`

| Option | Behavior and values |
|---|---|
| `--match-actor` | Compare the actor object read from standard input |

### `control session-status`

Show recent pseudonymous session action receipts.

`immunity control session-status`

### `control session-reconcile`

Read back an unconfirmed action with an exact identity from stdin.

`immunity control session-reconcile IDENTIFIER`

## Recovery

[Guide](recovery.md) · [Back to commands](#immunity-control--enterprise-policy)

### `control ticket`

Issue a one-use recovery ticket.

`immunity control ticket REQUEST KEY`

### `control restore-points`

List eligible snapshots for a scoped recovery job.

`immunity control restore-points JOB`

### `control restore-request`

Request a quarantine restore with actor JSON on stdin.

`immunity control restore-request [OPTIONS] JOB`

| Option | Behavior and values |
|---|---|
| `--snapshot SNAPSHOT` | Full eligible snapshot ID. Defaults to the newest eligible snapshot |

### `control restore-review`

Inspect a local recovery plan and its approval.

`immunity control restore-review IDENTIFIER`

### `control restore-sign`

Sign a reviewed approval offline.

`immunity control restore-sign --digest DIGEST REVIEW KEY`

| Option | Behavior and values |
|---|---|
| `--digest DIGEST` | Digest of the exact plan under review · **Required** |

### `control restore-worker`

Process separately authorized recovery jobs.

`immunity control restore-worker [OPTIONS]`

| Option | Behavior and values |
|---|---|
| `--interval INTERVAL` | Polling interval in seconds |

### `control restore-status`

Inspect recovery claims and verified output receipts.

`immunity control restore-status`

---

[Operator manual](README.md) · [Deployment](deployment.md) · [Security](../SECURITY.md)
