# Keep TCP sessions authorized as the directory changes

[한국어](stream-access.ko.md) · [Directory sources](managed-assets.md) · [Managed sites](managed-gates.md) · [Envoy admission](mesh.md)

Option **13** in `immunity onboard` connects services such as [MySQL, which sends its greeting first](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase.html). The policy site checks the TLS identity and the current signed roster before opening the backend. It also rechecks established sessions. Each enrolled account can run a single agent to keep native client sockets in sync with the directory.

```mermaid
flowchart LR
    D["Kubernetes · NetBox · ServiceNow<br/>Ansible · CSV · JSON"] --> O["Read-only observer"]
    O -->|"Signed membership"| G["Policy site<br/>fleet-serve"]
    S["Independent sensor"] --> G
    G -->|"Scoped directory"| A["Account agent<br/>stream-agent"]
    U["Existing client"] -->|"Private sockets"| A
    A <-->|"mTLS · generation check"| G
    G <-->|"Private socket or mTLS"| B["Database · cache · internal service"]
    G -->|"Signed receipts"| O
    O -. "Optional pseudonymous samples" .-> R["Central review"]
```

## 1. Select the trust boundaries

Use a dedicated DNS zone, client CA, private directories and trusted role labels. A service ID is a single lowercase DNS label. Reserve `di-directory` for list requests. Use an incarnation field for reusable names. Review who may change names, labels, DNS and socket paths. Restrict direct access separately. Only sessions routed through this listener receive these checks.

**Never export a socket that grants access by local presence or the gateway's OS identity.** Review PostgreSQL [trust](https://www.postgresql.org/docs/current/auth-trust.html), peer authentication and MySQL socket-based accounts before connecting. Preserve native authorization for each login. The database trial uses read-only users and [PostgreSQL SCRAM](https://www.postgresql.org/docs/current/auth-password.html) on the private socket. Use [application checks](databases.md) or [account views](database-views.md) for finer-grained controls.

Place the following files in a private working directory outside the repository. This pilot starts on loopback.

`roster.json`

```json
{"kind":"records","file":"items.csv","key":"/id","role":"/role","incarnation":"/created"}
```

`items.csv`

```csv
id,role,created
ledger,reports,20261201
billing,orders,20261202
cache,cache-tier,20261203
```

`plan.json`

```json
{
  "listen": "127.0.0.1",
  "port": 8443,
  "clients": {
    "sales": "staff.example.invalid",
    "records": "staff.example.invalid",
    "caches": "staff.example.invalid"
  },
  "channels": {
    "sales": {"socket_dir": "/run/db-gateway"},
    "records": {"postgres_dir": "/run/postgres-services", "port": 5432},
    "caches": {"suffix": "cache.internal.example.invalid", "port": 6380, "loopback": false}
  }
}
```

| ID | Site destination | Local application setting |
|---|---|---|
| `billing` | `/run/db-gateway/billing.sock` | `$SOCKETS/billing.sock` |
| `ledger` | `/run/postgres-services/ledger/.s.PGSQL.5432` | Host `$SOCKETS/ledger` and port `5432` |
| `cache` | mTLS to `cache.cache.internal.example.invalid:6380` | `$SOCKETS/cache.sock` |

The directory cannot supply a destination URL or port. Keep socket folders free of symlinks and group or world writes. For remote backends present a dedicated client certificate and require an exact service DNS SAN. A channel with `loopback: true` also verifies the server name. Each client certificate must have one SAN matching a single label beneath the configured DNS suffix or one workload ID below a SPIFFE URI prefix.

For Redis or SQL traffic, review the optional [inspection plan](stream-commands.md) before generating any profiles.

## 2. Prepare and inspect an inactive directory

```bash
immunity onboard stream-config office branch bundle \
  --roster roster.json --node office --zone ingress \
  --role orders=sales --role reports=records --role cache-tier=caches \
  --plan plan.json --service-suffix apps.example.invalid \
  --reader east.pem=sales,records,caches --reader west.pem=sales --reader worker.pem=caches
cp items.csv bundle/
immunity onboard stream-check bundle/inventory.json
```

`office` is the tenant in this example. Each `--reader` pins one public certificate and its channels. Every channel needs an approved certificate when using this option. The SAN rule also applies. The east account sees three services, west sees only billing and the worker sees only cache. Review and regenerate the inventory, site file and agent profile when rotating pins.

- Enabling readers includes service aliases in the site's private signed roster and sends scoped names to authenticated clients. Keep the exchange confidential. Omitting all readers disables name publication and synchronization. In that mode clients matching the channel's SAN scope can connect directly using mTLS. `stream-profile` and `stream-socket` support static clients.
- For [NetBox, ServiceNow and Ansible](managed-assets.md), supply a single approved roster object. For Kubernetes replace `--roster` with `--namespace managed --api https://kube.example.invalid:6443 --ca cluster-ca.pem --key-env DI_PRODUCT_KUBE`. Grant service list access in the approved namespace. Put referenced source files and the CA inside the generated directory.
- Central sharing separately requires `--share-attempts`. It exports at most one pseudonymous access sample per identity and service generation per 30-second bucket. Rechecks maintain local evidence without adding admissions or central samples.

## 3. Start the observer and policy site

Prepare distinct signing keys for the environment variable names in the output. Follow the [site enrollment guide](managed-gates.md) with a signed, independently validated policy covering `service.access`. Keep `probe_path` current and update `health_path` when configured. Enroll independent sensors with a different source, zone and certificate. Report the actor using the same SAN as the client.

```bash
immunity --home OBSERVER onboard connect bundle/inventory.json --interval 10 --require-gates
```

In a separate terminal, prepare `stream-branch/` beside the approved `site.json`. Keep private keys owner-only.

| Files | Purpose |
|---|---|
| `gateway.pem`, `gateway.key`, `clients-ca.pem` | Wildcard certificate for `*.apps.example.invalid`, key and dedicated client CA |
| `upstream.pem`, `upstream.key`, `upstream-ca.pem` | Separate outbound identity and server CA for TLS backends. Omit for socket-only deployments |

Use separate HTTPS control and session ports. The following commands write a new site file and start its listeners.

```bash
immunity onboard fleet-gate-config bundle/inventory.json site.json office.json \
  --exchange OBSERVER/connections --cert server.pem --key server.key \
  --client-ca workload-ca.pem --dns-suffix admission.example.invalid \
  --port 9443 --sensors sensors.json
immunity --home OFFICE control --config office.json fleet-serve
```

## 4. Install an account agent

Verify the digest from `stream-config` and set `REVIEWED_CONFIG`. Omit `--loopback` for remote clients, bind the listener to the reviewed internal interface, and point `di-directory.apps.example.invalid` and the service names at that listener through private DNS.

```bash
immunity onboard stream-agent-profile bundle/inventory.json east.pem east.json \
  --sha256 "$REVIEWED_CONFIG" --loopback
```

Give the account its profile and independently reviewed `REVIEWED_PROFILE` digest. Its private `tls/` folder contains `client.pem`, `client.key` and `gateway-ca.pem`. Keep directory credentials and policy signing keys off client devices.

```bash
umask 077
mkdir -m 700 app-sockets
export SOCKETS="$PWD/app-sockets"
immunity onboard stream-agent east.json "$SOCKETS" \
  --tls-dir tls --sha256 "$REVIEWED_PROFILE" --interval 5
```

Point existing programs at the sockets shown in the table. Use a dedicated private folder and process per account. The client polls every 1–10 seconds, binds each new connection to the issued generation and withdraws its sockets on a failed refresh. Stop with Ctrl+C. After an abrupt exit, verify ownership and usage of leftover socket files before cleanup. The agent refuses to overwrite existing files.

## 5. Verify and recover

```bash
immunity --home OBSERVER onboard connections --history
```

`stream_listed` counts assigned services. `stream_checked` counts services with recent admission checks including denials. `stream_opened` and `stream_backend_errors` show recent backend connections or renewals and latest backend failures. Verify application logins and queries separately. `guards[].streams` contains signed point-in-time session counts and process totals, which reset on restart. `stream_emitted`, `stream_pending` and `stream_delivery_errors` describe optional central delivery.

When an authenticated independent signal causes the approved policy to deny an actor on a service, the site marks matching sessions for closure before acknowledging it. Periodic checks run about once a second. Each grant lasts at most three seconds. Directory updates also incur polling and publishing delay. A signed roster lasts at most 30 seconds. Policy revision changes, invalid signatures, stale health or replacement can end a connection. Already transmitted data and committed operations cannot be recalled. Review retry semantics.

Pilot allowed work, native denials, selective revocation and recovery. Preserve previous application settings. To roll back, stop new sessions, restore the reviewed route and verify both permitted and denied operations. Clients can use Unix sockets or [Windows named pipes](windows-stream.md). Each listener process allows at most 256 concurrent connections including pending handshakes, subject to OS descriptor and path limits. Half-close semantics and UDP are unsupported. Enable [command inspection](stream-commands.md) on selected Redis, Valkey, Memcached, PostgreSQL or MySQL channels to check individual operations.

## Reproduce the trials

Run on a disposable Unix host as a non-root user with an isolated environment, a short private `TMPDIR`, OpenSSL, the `databases` extra, PostgreSQL, MySQL and [TLS-enabled Redis](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/).

```bash
python scripts/stream_lab.py --postgres-bin "$(pg_config --bindir)" --mysql-base /usr
python scripts/stream_agent_lab.py --postgres-bin "$(pg_config --bindir)" --mysql-base /usr
python scripts/stream_tls_lab.py --redis /usr/bin/redis-server --sessions 32
```

The [database trial](../benchmarks/results/stream-databases.json) checks the database servers' own process views. The [agent trial](../benchmarks/results/stream-agents.json) uses two separate CLI processes, a one-second list interval and a policy site restart. The [Redis trial](../benchmarks/results/stream-redis.json) records serial PINGs over 96 simultaneously open sessions on macOS ARM64. CI runs 32. `selected_pings_accepted_after_ack` counts fresh PINGs started after acknowledgement. Directory changes, risk events, approvals and pilot timing are simulated. Timings depend on the host.
