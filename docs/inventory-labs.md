# What the inventory tests cover

[한국어 운영 가이드](inventory.ko.md) · [Inventory configuration](inventory.md)

Run from the repository root with `PYTHONPATH=src`. Use disposable hosts and verified software. Each lab creates fresh temporary state. Never point a fixture at an existing server, live controller home or production key.

| Evidence | Exercised | Boundary |
|---|---|---|
| [Windows pipe agent](../benchmarks/results/windows-stream.json) | Two native MySQL sessions, write refusal, targeted withdrawal, same-name replacement and an empty directory followed by recovery. | Disposable Windows MySQL and local clients, test identities, synthetic risk and pilot decisions. |
| [Native host collection](../scripts/host_lab.py) | [Windows Application](../benchmarks/results/host-windows.json), [Linux journal](../benchmarks/results/host-linux.json) and [macOS unified log](../benchmarks/results/host-macos.json). Actual event, lost acknowledgement, sender restart, quiet channel and removal | Disposable OS test record and temporary credentials. No fleet installation, identity directory deployment or kernel policy change |
| [Endpoint directory scale](../benchmarks/results/host-audit.json) | 4,096 hosts and 8,192 observations, replay, revoked generation, removal and stale status | Synthetic identities and event packets, on-disk SQLite, simulated clock. No transport or product API latency |
| [OpenTelemetry](../benchmarks/results/telemetry-lab.json) | Generated Collector, nginx and Redis plus host metrics. A new service joined without a restart. Existing file exporter kept both signals, new destination got only logs. Real Git update and refused deletion | Local processes, synthetic app data, approval and simulated rollout clock. Coverage disappeared when the monitor stopped |
| [SDK transports](../benchmarks/results/telemetry-sdk.json) | A Python service with SQLite, sent through gRPC and direct Protobuf over mutual TLS. One failed insert per instance produced both a log and a failed span | A duplicated observation is counted on each signal. No incident labels or automatic enforcement |
| [OTLP scale](../benchmarks/results/telemetry.json) | 4,096 services over loopback mTLS, gzip, durable queue, restart and replay. Loss and recovery of a required signal | Synthetic resources and a simulated expiry step. Timed HTTP ingest and separate processing passes exclude source application work and CLI sleeping |
| [Encrypted restore](../benchmarks/results/recovery-lab.json) | Restic 0.20.0 and rest-server 0.15.0. Autodiscovery, repeated sample check, denial, modified signature, approved restore and read-only SQLite HTTP readback after removal of the original | Synthetic ledger and decisions, local HTTPS server. No production overwrite or traffic switch |
| [Velero inventory](../benchmarks/results/velero-lab.json) | Velero 1.19.0 CRDs in an isolated Kubernetes API server. Namespace list privileges, missing jobs, partial failure, recovery on the next run, failed restore | Controller status fields are synthetic. No live Velero controller or volume restore |
| [Backup metadata processing](../benchmarks/results/backup.json) | Three generations for 4,096 assets. Detect two changes, retain identities during failure and reconnect | Synthetic in-memory listing and on-disk observer. Excludes storage, networking and decryption |
| [Directory checks](../benchmarks/results/managed-gate.json) and [separate site process](../benchmarks/results/managed-site.json) | Git server pre-receive and live SQLite checks over mutual TLS. Added an asset without restarting. A separate CLI process enforced the site observation window | Synthetic roles and accounts. Pilot time and approvals simulated. Workload checks cover only attached operations |
| [Workload product hooks](../benchmarks/results/managed-vendor.json) | Jenkins with two native approvals and one site refusal. Gerrit accepted an update and retained the branch after a refused deletion | Real disposable servers and hooks. Synthetic events, role membership, policy approvals and time |
| [Operation timing](../benchmarks/results/managed-gate-bench.json) | 46 eligible operations across 15 domains. Verified separate checks and seven reserved refusals | Real mutual TLS. Synthetic operation calls, in-memory site store. No per-vendor latency claim |
| [Listener preparation](../benchmarks/results/prepare-lab.json) | Two new Python proxies, identical operator contracts and a real upstream. All 16 normal requests arrived in both arms. Restricted requests reaching the backend changed from 12 to 0 | Synthetic examples. The first comparison opens during observation, the second waits for checks with a 75-second observation setting |
| [Managed assets](../benchmarks/results/fleet-netbox.json) | Real NetBox 4.7.7 devices and VMs, PostgreSQL 17.12, Redis 8.2.13 and ansible-core 2.22.1 static export. Added two assets, changed a role, removed one, recovered after a reader outage | Disposable local fixture with synthetic audit data. ServiceNow uses a local HTTP fixture only |
| [From new members to SQL](../benchmarks/results/fleet-gate.json) | Ten labelled cases, independent validation, signed pilot and fleet release, existing SQLite connections and expiry | One application-owned SQL guard. Inventories, approvals, signals, labels and clock are synthetic |
| [Managed inventory performance](../benchmarks/results/managed-assets.json) | 4,096 assets and 16 domains joined to one OTLP snapshot. Distinct signed files reached both verification stores without replay | Local files. Measured times cover the observer and file writes. Receiver verification was checked separately |
| [Live sessions](../benchmarks/results/session-lab.json) | Keycloak 26.8.2 introspection and a SQLite-backed app's HTTP checks. Both preserved a parallel login by the same person and a second user | Disposable local services with synthetic risk signals, approvals and soak periods. Azure and commercial PAM products were not used |
| [Product results](../benchmarks/results/vendor-lab.json) | Jenkins 2.580.3 and Gerrit 3.14.6. Two checks per product. One accepted, one refused. Server API readback and a distinct authenticated gate monitor | Actual local servers. Synthetic training, role approvals and accelerated soak. Trusted freestyle jobs and Gerrit SSH pushes only |
| [Infrastructure results](../benchmarks/results/infrastructure-lab.json) | Two reconciliation passes over ten local sources, with a byte comparison after a real backup and restore | Read-only observation. Linux, SQLite and restore use lab-produced JSON records. The QEMU VNC socket accepts a connection without requesting a screen. No commercial VDI broker or enterprise failover was tested |
| [Generated callbacks](../benchmarks/results/operation-coverage.json) | 46 eligible targets across 15 domains. Verify zero initial checks, then each additional target in the signed monitor and independent scope. 138 allowed, 46 vetoed, 184 native denials preserved. Seven reserved targets refused by the ordinary adapter contract | Synthetic applications, real generated SDKs, local signed decisions, simulated approvals. Independent recovery is tested in [control tests](../tests/test_control.py) |
| [Inventory benchmark](../benchmarks/results/inventory.json) | 1,024 synthetic exports. Three broken or stale assets left 1,021 observing, then 1,024 after repair. All 16 mapped domains signed and linked, zero frames replayed. Two author calls for two designs | Local files and SQLite on one host. Five repeat timings exclude network and training. Source IDs differ between training and replay, but the scenarios come from the same generator. No production accuracy estimate |

## Reproduce without external inference

Run `python benchmarks/host_audit.py` for directory scale. [Native endpoint collection](host-audit.md) uses `python scripts/host_lab.py` on disposable OS runners with OpenSSL. The lab emits one synthetic entry tagged with a unique test source. Windows source creation is limited to GitHub-hosted runners. The [Windows](https://github.com/dkssudgo112/dynamic-immunity/actions/runs/49099300108/job/151033499656) and [Linux](https://github.com/dkssudgo112/dynamic-immunity/actions/runs/49099300108/job/151033499620) jobs produced the recorded reports. The local macOS run used a native unified log and loopback mutual TLS.

Run `PYTHONPATH=src:scripts python benchmarks/telemetry.py` for OTLP scale. The [Collector lab](../scripts/telemetry_lab.py) takes `--otel PATH --nginx PATH --redis PATH` with OpenSSL, OpenSSH and Git. The recorded run used Collector Contrib 0.167.0, nginx 1.30.9 with stub status, and Redis 8.12.2. The [SDK lab](../scripts/telemetry_sdk_lab.py) takes the Collector path as its only argument. Install opentelemetry-sdk and the gRPC and HTTP OTLP exporters at 1.46.1 in a private environment. CI pins the [Linux x86-64 Python 3.14 wheels](../.github/telemetry-ci.txt). [Operational setup](telemetry.md).

Use `python benchmarks/backup.py` for metadata processing. For [backup and recovery](recovery.md) run `python scripts/recovery_lab.py --restic "$RESTIC" --rest-server "$REST_SERVER"` with OpenSSL, OpenSSH and htpasswd on POSIX. Run `python scripts/velero_lab.py "$ENVTEST_DIRECTORY" "$VELERO"` against the unpacked envtest 1.37.0 tools. Both scripts use temporary local state and disposable credentials. The [workflow](../.github/workflows/ci.yml) pins Linux downloads.

Run `python scripts/managed_gate_lab.py`, `python scripts/managed_site_lab.py` and `PYTHONPATH=src:scripts python benchmarks/managed_gate.py` with Git, OpenSSH and OpenSSL. For product checks use `scripts/managed_vendor_lab.py` with the same verified WAR arguments as `scripts/vendor_lab.py`. Run `python scripts/prepare_lab.py` for the initial traffic comparison. CI selects a shorter observation window for that check. [Operational requirements](managed-gates.md).

Run `python scripts/fleet_gate_lab.py` with OpenSSH and `python benchmarks/managed_assets.py` for the signed SQL and inventory trials. The [directory lab](../scripts/fleet_lab.py) requires a fresh NetBox 4.7.7 checkout and dependencies, PostgreSQL with ICU, Redis and ansible-core. Use its dedicated environment without production secrets. Pass `--netbox CHECKOUT --pg PG_BIN_DIR --redis REDIS_SERVER --ansible ANSIBLE_INVENTORY`. The [CI image](../.github/managed-assets.Dockerfile) uses Debian's PostgreSQL 15 and Redis packages. The [workflow](../.github/workflows/ci.yml) pins the source archive, starts a disposable database and runs with external networking disabled. See [role-based setup](managed-assets.md).

Run `python scripts/session_lab.py` for the HTTP application and add the path to an unpacked Keycloak 26.8.2 release for both tests. Use OpenSSH and Java 21. The [integration job](../.github/workflows/ci.yml) checks the release digest before starting an isolated realm. [Configuration and trust boundaries](sessions.md).

The [inbound lab](../scripts/receiver_lab.py) runs an isolated sender and receiver, restarts the receiver after an acknowledgement, resends the record and verifies the resulting inventory. The [recorded run](../benchmarks/results/receiver-lab.json) used OpenTelemetry Collector 0.167.0 and rsyslog 8.2610.0 over mutual TLS. It observed four sources, retained no raw log bodies and refused a CA-signed client without an authorized DNS identity. The sender counters in the report start after the receiver restart.

The [connection lab](../scripts/haproxy_lab.py) uses two loopback Redis 8.12.2 instances and temporary client certificates. Both HAProxy 3.2.28 and 3.5.0 produced the [local result](../benchmarks/results/haproxy-lab.json). The [second run](../benchmarks/results/haproxy-model.json) on 3.2.28 used two OpenAI requests with numeric synthetic input tables for the field projections. The built-in decoder, signed site policy and certificate allowlist retained decision authority. Both runs used synthetic review and a simulated soak. They did not test other database protocols or production clients.

```bash
PYTHONPATH=src python scripts/receiver_lab.py --otel "$OTELCOL_CONTRIB" --rsyslog "$RSYSLOGD"
PYTHONPATH=src python scripts/haproxy_lab.py "$HAPROXY" "$REDIS_SERVER"
```

The receiver lab also runs with just Python and OpenSSL when no optional programs are supplied. Use `--modules DIR` for a nonstandard rsyslog module directory. The connection lab needs POSIX Unix sockets, OpenSSL and OpenSSH. CI runs both labs in an [isolated fixture image](../.github/services.Dockerfile) as an unprivileged user with external networking disabled. To opt into paid inference as in the recorded run, configure `IMMUNITY_OPENAI_MODEL=gpt-5.4-mini` and append `--provider openai` to the connection lab. See [setup and limits](ingress.md).

Two additional [management feed labs](catalogs.md) exercise automatic enrollment. The [collector results](../benchmarks/results/catalog-lab.json) cover OpenTelemetry Collector 0.167.0, Prometheus 3.17.0 and the govmomi 0.56.2 vSphere simulator. The [Kubernetes results](../benchmarks/results/kubernetes-lab.json) use an isolated kube-apiserver 1.37.0 and etcd 3.7.0, real TLS and OpenSSH keys, synthetic approval and a simulated soak. The lab creates no worker nodes and starts no containers. The REST interfaces for Azure Virtual Desktop and vCenter have [response contract tests](../tests/test_catalogs.py) only. The [vendor lab](../scripts/vendor_lab.py) also verifies automatic enrollment of two Jenkins jobs and one Gerrit project.

Use verified release binaries in an isolated environment. Place govc and vcsim in the same directory. The Kubernetes lab needs OpenSSL with `-addext` and OpenSSH. The [CI job](../.github/workflows/ci.yml) records the exact Linux amd64 hashes and paths.

```bash
PYTHONPATH=src python scripts/catalog_lab.py --otel "$OTELCOL_CONTRIB" --prometheus "$PROMETHEUS" --vcsim "$VCSIM"
PYTHONPATH=src python scripts/kubernetes_lab.py "$ENVTEST_DIRECTORY"
```

```bash
PYTHONPATH=src python -m unittest discover -s tests -p test_inventory.py
PYTHONPATH=src python benchmarks/inventory.py
PYTHONPATH=src python scripts/coverage_lab.py
```

The last command requires OpenSSH signing. To repeat the recorded author experiment with a configured API key, set `IMMUNITY_OPENAI_MODEL=gpt-5.4-mini` and explicitly pass `--provider openai` to the benchmark. This may incur charges. The default uses a local author. Both generations run in observation mode. The benchmark checks each labelled outcome separately.

## Jenkins and Gerrit

Use Java 21, Git and OpenSSH on a POSIX host. Fetch the [Jenkins WAR](https://get.jenkins.io/war-stable/2.580.3/jenkins.war) and [Gerrit WAR](https://repo.maven.apache.org/maven2/com/google/gerrit/gerrit-war/3.14.6/gerrit-war-3.14.6.war) into a private directory. The [lab](../scripts/vendor_lab.py) pins their SHA-256 digests before execution.

```bash
PYTHONPATH=src python scripts/vendor_lab.py --jenkins "$LAB/jenkins.war" --gerrit "$LAB/gerrit.war"
```

The temporary [Jenkins controller](https://www.jenkins.io/doc/book/installing/war-file/) provisions two fixed jobs using a [startup script](https://www.jenkins.io/doc/book/managing/groovy-hook-scripts/). A successful job creates a marker after the generated hook passes. The other job must fail at the hook and leave no marker. The observer reads the [build API](https://www.jenkins.io/doc/book/using/remote-access-api/). The Gerrit lab prepares a disposable account offline with an ephemeral SSH identity, removes the development token and switches off development authentication before starting the server. An update goes through the [synchronous ref-update hook](https://gerrit.googlesource.com/plugins/hooks/+/refs/heads/master/src/main/resources/Documentation/hooks.md). An attempted deletion must fail at the registered hook. The test checks the remote branch still points to the accepted commit.

## Local infrastructure

The [infrastructure lab](../scripts/infrastructure_lab.py) runs on POSIX and accepts subsets of the following arguments. The recorded run used these inputs. Set the shell variables to the corresponding local files or directories.

```bash
PYTHONPATH=src python scripts/infrastructure_lab.py \
  --nginx "$NGINX" --bao "$BAO" --restic "$RESTIC" --keycloak "$FRESH_KEYCLOAK_DISTRIBUTION" \
  --qemu "$QEMU_SYSTEM_X86_64" --firmware "$QEMU_SHARE" --kernel "$LINUX_IMAGE" \
  --busybox "$GUEST_BUSYBOX" --loader "$GUEST_MUSL_LOADER"
```

- nginx 1.30.9 with `--with-stream` records a loopback HTTP request and its [TCP stream](https://nginx.org/en/docs/stream/ngx_stream_log_module.html).
- OpenBao 2.7.3 uses an in-memory development instance and [declarative file auditing](https://openbao.org/docs/configuration/audit/). The fixture selects a privileged API read. Keycloak 26.8.2 uses a fresh distribution, Java 21 and the local [realm events API](https://www.keycloak.org/docs-api/latest/rest-api/index.html).
- A SQLite transaction writes an audit record. restic 0.20.0 creates a local encrypted repository and restores a snapshot to a different directory. The lab reads the [JSON snapshot records](https://restic.readthedocs.io/en/stable/075_scripting.html) and records recovery only after comparing the files.
- QEMU 11.1.4 uses TCG with no guest NIC. Supply Alpine Linux 3.25.0 x86-64 `vmlinuz-virt`, BusyBox and `ld-musl-x86_64.so.1` from the matching minirootfs. The script builds an initramfs with `cpio`. The guest reports its kernel version through a serial device. [QMP](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html) records a VM stop and a local display connection over private Unix sockets. On platforms with short Unix socket path limits use a short, private `TMPDIR`.
