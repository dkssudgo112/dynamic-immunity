# Respond to a security bulletin or an inventory finding

[Advisory watch](watch.md) can poll new bulletins and prepare both approval requests after independent checks.

[Virtual patching](virtual-patching.md) has its own approval and health checks while a permanent repair is being prepared.

[한국어](response.ko.md) · [CLI](cli.md#respond) · [Evidence](../src/dynamic_immunity/feeds/response.py) · [Staging](../src/dynamic_immunity/ops/staging.py) · [Workflow](../src/dynamic_immunity/ops/response.py)

`immunity respond` correlates a registered service with a published advisory, existing code review findings, runtime exposure and adjudicated detector records. It rehearses a pinned release before requesting human approval. The existing update worker runs the approved plan and checks recovery if deployment or post-deployment health checks fail.

## Reproduce the workflow locally

Install the source checkout into a virtual environment with `python -m pip install .`. The fixture needs Python 3.10+, venv, ensurepip and a pip that supports dry runs. It builds two small Python wheels, a synthetic bulletin, a reviewed example advisory and an isolated file-backed service. It uses no external channels, models or live servers.

```sh
immunity respond demo sample
immunity --home sample respond scan orders --news sample/news.txt
immunity --home sample respond prepare orders --news sample/news.txt
immunity --home sample respond status orders --html before.html
immunity --home sample approvals
```

Inspect the returned approval ID and the fixture home before approving. Approval can execute the registered local plan immediately. Substitute the actual ID below.

```sh
immunity --home sample approvals show APPROVAL_ID
immunity --home sample approvals approve APPROVAL_ID --by operator
immunity --home sample respond status orders --html after.html
```

To test recovery, run `immunity respond demo failure --fail-health` and repeat with that home, its own notice, new report names and a new approval ID. The second health check fails. The result must have `state=recovered` and `outcome.done=false` because the attempted upgrade did not persist.

## Trigger and evidence

- `respond scan [NAME]` checks the current installation. `respond prepare [NAME]` also qualifies a release and requests approval. Omitting the name checks every registered response plan. Use `--news FILE` or `--news -` to filter an immediate run by up to 64 CVE, GHSA, PYSEC or MAL references in a UTF-8 bulletin of at most 256 KiB. No recognized ID means a refused request. Links, instructions and commands in a notice have no authority.
- For ongoing checks set `automatic` to `scan` or `prepare` and run the Defender worker. The default is `off`. The enabled interval defaults to 300 seconds and can be set with `defender.timers.response`. A trusted news collector can invoke the CLI on arrival. No scraping service is started. Configured notification channels can receive messages and approval requests.
- `respond status NAME [--case ID] [--html FILE]` displays the incident, decision and execution receipt. HTML is a standalone Korean snapshot. A failed refresh preserves the previous findings and reports the failure separately.
- The default lookup sends package, ecosystem and version information to [OSV](https://google.github.io/osv.dev/post-v1-querybatch/). DI checks both current and candidate versions and requires a published fix. Network failures or incomplete responses prevent qualification. A local `record` pin selects an independently vetted OSV document with exact affected versions and fix events. That mode covers only the pinned record. Disable remote OSV queries with `feeds.osv_enabled=false`. Recent KEV catalog evidence from the existing feed affects urgency. Malicious-package signals require incident response and block routine upgrades.

## Operator contract

Use `sample/config.json` as a complete synthetic example. The [configuration example](response.ko.md#운영자가-등록하는-자료) shows the structure inside `updates.NAME`. Register `watch` with exact `source=osv`, `ecosystem` and `package`. The existing `command`, `verify`, `rollback` and `verify_recovery` argument arrays are all required. Never put secrets in command arguments. Add a `response` object with these fields.

| Field | Contract |
|---|---|
| `service`, `runtime` | Stable service alias and absolute path to a trusted live receipt with exactly `service`, `ecosystem`, `package`, `version`, `sha256`, integer Unix `observed` and `exposure`. Exposure is `external`, `internal`, `isolated` or `unknown`. Unknown exposure, future receipts or age over 900 seconds block approval. Refresh the receipt on rollout and rollback. Optional `installed_python` cross-checks installed distribution metadata. |
| `project` | Optional absolute `root` and relative `files`. DI links matching local survey file references, line numbers, CWE and severity to inventory evidence. File numbers start at 1. A matched path alone cannot establish exploitation. |
| `detections` | Optional `batch` pointing to a [gaps export](gaps.md), `scope` and absolute `links` path. Each link in the JSON array has `scope`, `service`, `version`, `advisory` and `id`. Only exact joins count. Counts distinguish previously detected events, confirmed misses and incomplete evidence. |
| `candidate` or `release_file` | A pin with a `version`, or an absolute path to an atomic trusted CI descriptor holding `service` and `candidate`. Supply at most one. A missing build leaves `awaiting_artifact`. Protect the publisher and the descriptor from untrusted writers. |
| `baseline`, `dependencies`, `test` | Pins for the running wheel, dependency wheels and independent Python test. Each pin consists of an absolute `file` path and a lowercase `sha256`. Optional `hooks` pins protect operator scripts. |
| `driver` | Optional pinned Python adapter for a dedicated isolated runner. Required outside the built-in PyPI path. It receives one argument per phase, in order, `compatibility`, `isolated_upgrade`, `dependency_check`. It provisions and tests a disposable environment and must leave `installed.json` containing the matching `case`, `version` and `sha256` in its temporary directory. The separate `test` must also succeed. |
| `checks`, `interval` | Post-deployment probes, 1–20 checks and 0–60 seconds between them. Defaults are three checks at five-second intervals. |

The numeric upgrade policy supports 2–4 version components. A major version increase requires `allow_major=true`. The Python path builds a fresh virtual environment with local wheels only, checks installation compatibility, upgrades the package, verifies metadata, runs [pip check](https://pip.pypa.io/en/stable/cli/pip_check/) and executes the independent test. Staging scripts receive JSON on stdin including `case`, `service`, `package`, `ecosystem`, `current`, `target`, `artifact` and `sha256`. Nonzero exit, missing evidence and timeout halt qualification.

A virtual environment isolates dependencies but cannot contain hostile code. Protect all pins, configuration, tests, publishers and deployment hooks. Use a restricted account and a dedicated runner for untrusted workloads. Site isolation and runtime receipts must be independently trustworthy.

Approval binds the evidence, settings and tested bytes. The worker rechecks them and claims each approval once. The four operational hooks receive JSON on stdin with `case`, `service`, `package`, `version`, `target`, `artifact` and `sha256`. Use the temporary artifact supplied by DI. Keep a durable, independently verified rollback copy. Successful recovery requires a healthy service and the original version and digest. If a worker dies during a change, investigate the uncertain result before another deployment. Monitor failures beyond the configured check window separately.

The design review used [Dependency-Track](https://github.com/DependencyTrack/dependency-track/blob/9e8b53f31865c8c81af08f87ae134580229cce2b/apiserver/src/main/java/org/dependencytrack/vulnanalysis/ReconcileVulnAnalysisResultsActivity.java#L448-L467) for evidence retention, [Renovate](https://github.com/renovatebot/renovate/blob/55504c791e4ec4681c8e0f9a24469697ebea549d/lib/workers/repository/process/lookup/vulnerability.ts#L52-L91) for filtering fixed releases and [Argo Rollouts](https://github.com/argoproj/argo-rollouts/blob/0c1c2cd923e07bb3b64cd8f3c0d61d8a66198d32/rollout/analysis.go#L106-L169) for separating pre- and post-promotion checks. No upstream implementation was vendored.
