# Native host audit enrollment

[한국어 운영 가이드](host-audit.ko.md) · [Directory integration](managed-assets.md) · [Inventory status](inventory.md) · [Product checks](managed-gates.md)

Devices initiate the connection. Deploy one shared configuration per scope through the existing management system. Provision an independent client certificate, private key and state home per device. New senders appear on their first accepted report. A directory also identifies devices that have never connected.

## Select local channels

Choose option 7 of `immunity onboard`, or run the following command. Substitute approved addresses and source names and omit unneeded inputs.

```bash
immunity onboard host-config office nodes private/endpoints \
  --endpoint https://observer.example.invalid:9543 --listen 10.0.0.8 \
  --dns-suffix clients.example.invalid \
  --windows system=System --linux billing=billing.service --macos desktop=org.example.desktop
```

This prepares two inactive files, without network searches or installation. The default listener address is `127.0.0.1`. Use a dedicated issuing CA and DNS suffix. Optionally restrict enrollment with repeated `--peer pc7.clients.example.invalid`. Place credentials beside each configuration on the appropriate host.

| Process | Generated settings | Files provisioned separately |
|---|---|---|
| Observer | `observer/inventory.json` | `server.pem`, `server.key` and `client-ca.pem` |
| Host | `agent/host.json` | Individual `client.pem` and `client.key` plus `server-ca.pem` |

The server name must match the HTTPS endpoint. Each client certificate needs exactly one DNS SAN. Restrict private keys to the service identity with owner-only POSIX permissions or Windows ACLs. Do not clone private keys or state databases into machine images.

For additional filters, use `--inputs readers.json`. Do not repeat aliases across files and arguments.

```json
{
  "agent": {"os":"windows","channel":"Application","provider":"Example Agent","event_ids":[711]},
  "orders": {"os":"linux","unit":"orders.service"},
  "desktop": {"os":"macos","subsystem":"org.example.desktop","category":"sync"}
}
```

- Windows uses the local [Event Log API](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery). Select a channel and optionally an exact provider. Only explicitly approved IDs from that provider retain a distinct code, here `agent.id-711`. Other events map to severity classes. `ForwardedEvents` represents the relay. It does not establish the original machine identity.
- Linux uses [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) with `_SYSTEMD_UNIT`. For observation only, an alternative selector is `{"os":"linux","identifier":"app"}`. Check the reader's journal permissions.
- macOS uses [unified logging](https://developer.apple.com/documentation/os/logging) filtered by subsystem and optional category at the default persisted level. Debug logging is out of scope.

The local projection selects timestamp, channel and approved event class with a keyed identifier for deduplication. The observer receives no log messages, command lines, usernames or self-reported device names. Use separate integrations for identity and enforcement.

## Check and run

Supply at least one input for the local OS. The first command reads the selected sources under the service account and prints counts and status without transmitting or moving the cursor.

```bash
immunity onboard host-check agent/host.json
# On the observer
immunity --home observer-state onboard receive observer/inventory.json --interval 10
# On each endpoint
immunity --home endpoint-state onboard ship agent/host.json --interval 30
# On the observer in a second terminal
immunity --home observer-state onboard connections --history
```

Use identical tenant, group and channel definitions on the two sides. Drain outstanding reports before changing the selection. Use a separate observer state directory for each deployment scope.

## Require current directory membership

Before starting the receiver, prepare an `observer/directory.json` with a single [NetBox, ServiceNow, Ansible or local roster](managed-assets.md) group and host roles. Omit any shared audit feed.

```json
{
  "tenant":"office",
  "catalogs":[{
    "kind":"fleet","id":"office","zone":"workstations",
    "roster":{"kind":"records","file":"assets.json","key":"/id","role":"/role","incarnation":"/generation"},
    "profiles":{"desktop":{"domain":"host"}}
  }]
}
```

For `observer/assets.json` use entries like `[{"id":"pc7","role":"desktop","generation":1}]`. The host key must be a single lowercase DNS label. The corresponding certificate DNS name is `pc7.clients.example.invalid`. Change generation when reassigning an ID.

```bash
immunity onboard host-bind observer/inventory.json observer/directory.json observer/managed.json
immunity --home observer-state onboard receive observer/managed.json --interval 10
```

Only confirmed active roles can send. The first poll populates the directory. A failed listing or unexpected empty roster preserves prior IDs in error state and withdraws admissions. The observer rechecks pending reports after removal or reassignment. Records before the new assignment are counted separately in `prior_events`.

To forward evidence, define a role's approved `signal` and follow [signed channel setup](managed-assets.md). An example after independent validation of the provider and semantics is `{"domain":"host","signal":{"channel":"endpoint","map":{"agent.id-711":"host.process"}}}`. The fixture event 711 has no intrinsic security meaning. Signed mappings can select named Windows provider IDs or Linux service unit `warning` and `error` events. Heartbeats, forwarded log entries, arbitrary process identifiers and macOS subsystem names do not become signed security facts.

After a reassignment or a recent removal and rejoin, issue a new client certificate whose validity starts after the new membership takes effect. Revoke retired keys separately through the organization's PKI. Use distinct credentials for reporting and product checks.

For pre-operation checks, follow [workload admission](managed-gates.md) using a managed `host-audit` group. In the [local file access trial](../benchmarks/results/host-gate.json), a Windows XML fixture and an independent simulated network observation together vetoed an application read on only the selected host. The application owns the check. This does not install an OS-wide file filter.

## Interpret health

| Report | Meaning |
|---|---|
| `awaiting_agent` | Expected but no current enrollment report |
| `idle` | Healthy read, no new events on this pass |
| `reader_unavailable` | Check channel access, source availability, permissions and response size |
| `audit_gap` | Truncation or a long delivery outage could have lost data |
| `agent_stale` | Last report exceeded `max_age`, default 120 seconds |
| `reporting_hosts` | Hosts that checked in recently, including those reporting a reader failure |
| `catalog_events` and `recent_gate_checks` | Recent event coverage and actual policy checks respectively. A heartbeat provides neither |

The initial lookback is 300 seconds. Subsequent reads overlap the acknowledged position by ten seconds. Delayed or inaccessible records can be missed. The 512-record budget is divided among the enabled inputs on that OS. Narrow high-volume inputs or sample more frequently. Unacknowledged batches are retried. The receiver admits up to 64 batches per host per five-minute window and 32,768 pending reports per group, processing up to 128 hosts in one pass. `host_pending` counts outstanding batches. Default capacity is 512 members per group, configurable with `--member-limit` up to the per-home limit of 4,096.

See [test conditions](inventory-labs.md) for the differences between native ingestion and the directory scale test.
