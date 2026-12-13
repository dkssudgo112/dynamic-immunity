# Verify live operations on newly enrolled assets

[한국어](managed-gates.ko.md) · [Managed directories](managed-assets.md) · [Independent rollout](enterprise.md) · [Experiments](inventory-labs.md)

An approved site can accept new members of an existing role without restarting or provisioning a detector per asset. Each product calls a mutually authenticated endpoint after native authentication and authorization and **before** performing the operation. A successful check allows native processing to continue. An unavailable gate refuses work. Stage this on isolated workloads and verify availability, failover and rollback before putting a business-critical system behind it.

## Set up the observer and the site

Use a private [inventory](managed-assets.md) with a DNS-safe group such as `branch`. Specify a trusted shared audit feed, a role with the domain `database` and a reviewed signal channel `databases`. In this example the stable device ID is `db01`. Never derive the device ID or actor from untrusted client input.

```bash
immunity onboard fleet-config managed.json guarded-collector.json \
  --site office=databases --guard office
```

Set top-level `"forward":"guarded-collector.json"` in `managed.json` after reviewing it. Provision the printed environment variable names with independent secrets of at least 32 bytes. Use distinct roster, receipt and evidence keys. The collector and site must agree on the tenant identity key. The site needs only its own grants and trusted rollout public keys. Keep deployment signing keys separate. Each channel has at most one accountable guard.

```bash
immunity --home OBSERVER onboard connect managed.json --interval 10 --require-gates
```

The observer writes `site-office.jsonl` and `roster-office.json` under `OBSERVER/connections`. The site writes `checks-office.json` in the opposite direction. Across hosts, provide a private shared path or protected handoff preserving atomic file replacement and ordering. Limit write access to the respective producer. Rotate before 128 MiB after confirming handoff. A signed list binds the full evidence file digest, identity key proof, destination, authorized channels and member generations. The site remembers its highest sequence across restarts. The 30-second validity window requires a shorter poll interval. Temporary mismatches during file transfer can interrupt decisions.

Prepare the [site configuration](enterprise.md) with matching `tenant`, `node` and `audience`, existing targets, `identity_env`, trust pins and `probe_path`. Set `health_path` for independent service checks and `release_path` for watched releases. Do not set a separate `spool` on this worker. A SQLite connection requires all three of `database.read`, `database.write` and `database.admin` in the site and active release.

```bash
immunity onboard fleet-gate-config managed.json site.json office.json \
  --exchange OBSERVER/connections --cert server.pem --key server.key \
  --client-ca workload-ca.pem --dns-suffix admission.example.invalid --port 9443
immunity --home OFFICE control --config office.json fleet-serve
```

This creates a new file beside `site.json`, using certificate paths relative to that directory. Start on loopback. Use `--listen` only for an authorized interface with suitable network controls. Restart after configuration changes. A signed, independently qualified, healthy general release and fresh site probes are required. Immutable and separately authorized recovery operations cannot pass through this interface.

## Provision workloads and independent sensors

Issue one DNS SAN in the form `db01.branch.admission.example.invalid` from a dedicated trusted CA. IDs must be stable lowercase DNS-compatible names or numeric strings and must not be reassigned. The certificate determines the member. Changes in role, generation or a rapid rejoin invalidate earlier evidence and require a certificate valid from the new assignment or later. Manage revocation at the issuer as well.

An optional independent sensor uses its own key and pinned certificate. Put its JSON source in the original site file, for example `"edge":{"format":"json","zone":"network","domain":"network","key_env":"DI_SENSOR_EDGE","map":{"alert":"network.alert"}}` under `sources`. Set `--sensors sensors.json` during preparation, with `[{"source":"edge","cert":"sensor.pem","channels":["databases"]}]`. It must represent a different domain and trust zone. Only the sensor can choose an enrolled member in its authorized channels. This signal is local to the site. Accounts default to member isolation. Enable `link_actors` only for a verified shared account namespace. Sessions remain distinct.

A private product configuration looks like this. Use paths relative to the configuration, owner-only private keys and an HTTPS origin with a matching server certificate.

```json
{
  "tenant":"office","node":"office","channel":"databases",
  "origin":"https://127.0.0.1:9443",
  "cert":"db01.pem","key":"db01.key","ca":"server-ca.pem"
}
```

```python
from pathlib import Path
from dynamic_immunity.control.managed_client import Client
from dynamic_immunity.control.service import read

path = Path("client.json").resolve()
guard = Client(path.parent, read(path))
db = guard.database("records.db", authenticated_id)
if not guard.permits("database.export", actor=authenticated_id):
    raise PermissionError("Site did not authorize this export")
```

Include `database.export` in the site and signed policy to request this operation. For session targets include the authenticated `session`. Only exit code 0 permits a product callback to continue.

```bash
immunity control --config client.json fleet-check < operation.json
immunity control --config sensor-client.json fleet-signal < observation.json
immunity --home OBSERVER onboard connections --history
```

An operation file can contain `{"target":"database.read","actor":"local-id"}`. Sensor input contains `member` and a `record` object with an approved `event`, current Unix seconds in `time`, optional `actor`, `session` and `id`. Do not use bearer tokens as identifiers.

For a trusted server hook, run `immunity control --config client.json fleet-hook` with one of the following product adapters. Keep executable paths, credentials and approvals outside user-controlled jobs or repositories.

- `git-receive` checks the whole incoming update on stdin using a server-set `DI_GIT_ACTOR`.
- `gerrit-review -- "$@"` accepts the server's ref-update arguments.
- `jenkins-deploy` requires trusted `DI_JENKINS_ACTOR`, `JOB_NAME`, `BUILD_NUMBER`, `DI_DEPLOY_ENV` and `DI_CHANGE_APPROVED=yes`.
- `linux-open -- FILE --tier restricted --trusted-uid UID` requires Linux fanotify permission and one selected file. The new remote check path has no live kernel verification yet.

The observer accepts a recent receipt only for the preceding signed list and matching member identity. Inspect `systems[].gate.targets` and compare against actual product results. Any check within five minutes establishes activity only for the reported path. On failure, stop new rollout, check clocks, file delivery, certificate validity and `control status`, restore a reviewed configuration and confirm fresh site probes before retesting. Never reuse old snapshots after loss of observer state.

## Prepare HTTP defenses before opening a listener

```bash
immunity --home WEB prepare --wait 120
immunity --home WEB prepare --check-only
immunity --home WEB proxy --upstream http://127.0.0.1:8080 --listen 127.0.0.1:8443 --prepare 120
immunity --home WEB authz --listen 127.0.0.1:9191 --prepare 120
```

Choose one serving command. Configure approved `learning.contracts` with 3–40 distinct examples of each outcome for a single capability. Use `prepare --surface agent` to check agent examples without executing tools. The opt-in command uses the current local learner for up to six search rounds. It preserves the configured observation window (default 86,400 seconds). The wait is a limit on waiting for readiness, with work per pass additional. Multiple available reviewers hold promotions for the regular review path. A failed normal example, missed restriction or missing review prevents startup. The header-only authorization service cannot qualify body-dependent examples.

The [two-proxy comparison](../benchmarks/results/prepare-lab.json) used a 75-second observation window and controlled examples from the same workflows. It measures first-request behavior only. Check separate normal workflows and the actual deployment path before rollout.
