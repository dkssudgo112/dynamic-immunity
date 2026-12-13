# Automatic enrollment from management feeds

A [managed directory](managed-assets.md) uses `kind` of `fleet` for mixed asset types in NetBox, ServiceNow, Ansible or a private roster. Each reviewed role can share a shadow candidate and signed delivery routes for newly enrolled members.

For data pushed by devices or collectors and for HAProxy service coverage see [push sources and TCP admission](ingress.md).

For local `qemu:///system` catalogs and per-user native authorization see [libvirt on Linux](virtualization.md).

For Guacamole JDBC directories see [desktop enrollment and tunnel admission](guacamole.md).

For managed HTTP and TCP services, [connect Envoy to a Kubernetes namespace or another approved directory](mesh.md).

[한국어와 상세 설정](catalogs.ko.md) · [Inventory basics](inventory.md) · [Local evidence](inventory-labs.md)

Use the `catalogs` array in the private inventory to enroll multiple assets from one managed source. Static `systems` and catalogs can coexist. The operator chooses each management scope, fixed endpoint and reader credential. Returned names, links and labels cannot create commands or authorize new destinations. Keep the inventory, signing configuration, reviewed cases and audit delivery under separate access controls.

```json
{
  "tenant": "office",
  "catalogs": [
    {"id":"apps","kind":"otlp","source":{"file":"otel.jsonl"}},
    {"id":"work","kind":"records","group_by":"/system","source":{"file":"events.jsonl"},
     "roster":{"file":"assets.csv","group_by":"/id"}},
    {"id":"metrics","kind":"prometheus","job":"apps","source":{"origin":"https://metrics.example.invalid","key_env":"DI_PRODUCT_MON"}},
    {"id":"jobs","kind":"jenkins","source":{"origin":"https://ci.example.invalid","auth":"basic","key_env":"DI_PRODUCT_CI"}},
    {"id":"projects","kind":"gerrit","prefix":"team/","source":{"origin":"https://review.example.invalid"}},
    {"id":"cluster","kind":"kubernetes","namespace":"office","source":{"origin":"https://cluster.example.invalid:6443","key_env":"DI_PRODUCT_KUBE","ca":"ca.pem"}}
  ]
}
```

```bash
immunity --home .immunity/observer onboard connect .immunity/systems.json --interval 10
# In another terminal
immunity --home .immunity/observer onboard connections --history
printf '%s\n' '["payments","billing"]' | immunity onboard member-id office apps
```

Use up to 64 catalogs, 4,096 total assets, 512 events per member per poll. Group IDs use a lowercase leading letter plus lowercase letters, digits, underscores or hyphens, up to 31 characters. The last command derives the local pseudonym of a service using a JSON array on stdin. Keep account and asset identifiers out of shell history. Use this ID for `--reviewed` panels, explicit collector maps and per-member `bindings` objects with `design`, `monitor`, `domain` or `max_age`. Changes in approved panels feed the usual design and review process.

| Kind | Member ID inputs, in order | Collection scope |
|---|---|---|
| `records` | One value at `group_by` | Shared audit feed. Optional complete JSON or CSV roster. Missing members wait for events and unlisted records are rejected. Match ID types exactly |
| `otlp` | Service namespace (default `default`), service name, optionally instance ID with `instances: true` | [OTLP JSON](https://opentelemetry.io/docs/specs/otlp/) or newline-delimited envelopes. Drop log bodies and keep only the time, operation and optional actor |
| `prometheus` | Job, instance | One named job, `up` and sample timestamp at the same evaluation time |
| `restic` | Repository ID, hash of hostname and sorted source paths | [Encrypted local or HTTPS repository](recovery.md), one tag. Track snapshots and optionally verify selected files |
| `velero`, `velero-restores` | Namespace, `schedule` or `restore`, object name | [Kubernetes list access](recovery.md) to schedules and their latest backups, or individual restore outcomes |
| `jenkins` | Job name | Root jobs and last completed build. Unbuilt jobs and folders wait for events |
| `gerrit` | Project name | Readable projects with the configured prefix. Metadata only |
| `kubernetes` | Namespace, plural resource, name | One namespace. `resource` defaults to `pods`. Other options include `deployments`, `services`, `statefulsets` and `daemonsets`. Request metadata only |
| `govc` | VM managed object ID | A fixed `folder` such as `/DC0/vm/team`. The operator pins the absolute govc executable and its extracted SHA-256 outside the catalog with `DI_GOVC_BIN` and `DI_GOVC_SHA256`. Provide `origin`, `ca`, `username_env` and `key_env` in `source`. Only the power state property is requested |
| `vcenter` | VM managed object ID | HTTPS and `key_env` with a read-only API session. Set `legacy: true` for the older REST envelope |
| `azure-vdi` | Lowercase pool name, lowercase session host name | `subscription`, `resource_group` and `pool`. Use `https://management.azure.com` and a dedicated bearer token. Last heartbeat and service state only |
| `keycloak` | Realm and client ID | Active logins per selected client and a distinct session count for the catalog |
| `azure-sessions` | Pool, session host, slot and creation time | Individual desktop session states. API fixtures only |
| `app-iam`, `app-pam`, `app-vdi` | Provider kind and application | Active count from a product-owned session API |

See [the session guide](sessions.md) for read-only site preparation from these catalogs and the separate, approval-bound response worker.

Manage fixed keys externally. Direct GET uses the [inventory credential rules](inventory.md). CA files are relative to the private manifest. Change `max_age` for sources with low reporting frequency. A failed or inconsistent listing retains previous IDs in `catalog_error`. Append-only logs retain membership across polls. Use a roster when accurate removals matter.

Compare `listed` for metadata only, `catalog_metrics` for current health observations, `catalog_events` for current events and `recent_gate_checks` for actual recent gate activity. `observing` includes metrics and events as well as static sources. `--require-gates` requires a healthy live gate with recent checks for every entry. Source availability alone cannot establish this.

## Kubernetes admission

Generate a scoped contract with `immunity onboard pod-spec office cluster office --gate`. Prepare reviewed [paired examples](onboarding.md) for `cloud.write` and the `admitPod` operation. Each event and request body includes three booleans, `pinned`, `readOnly` and `nonRoot`. They represent declared container image digests, read-only root filesystems and non-root settings. Use the [fixture](../scripts/kubernetes_lab.py) only in an isolated lab. Complete independent validation, approval, pilot and general release first.

Configure the API server's [dedicated client certificate](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#authenticate-apiservers). The webhook checks both the client CA and the exact certificate. Choose a reachable address matching the server certificate. The example assumes a co-located API server.

```bash
immunity onboard pod-admission spec.json office --listen 127.0.0.1 --port 9443 \
  --site-port 9461 --site-key-env DI_SITE_CLIENT --cert hook.pem --key hook.key \
  --client-ca api-client-ca.pem --client-cert api-client.pem

# Render an inactive manifest for operator review
immunity onboard pod-config spec.json office --origin https://127.0.0.1:9443 \
  --server-ca hook-ca.pem > validating-webhook.json
```

**An unavailable webhook can interrupt Pod creation or updates.** The manifest uses a three-second timeout, `failurePolicy: Fail`, and a single namespace selector. Verify credentials, availability, denials and rollback in an isolated namespace before administrator installation. The scope covers core v1 Pod CREATE and UPDATE only. It excludes deletions, subresources, stopping existing workloads and other namespaces.

For individual coverage, supply a trusted JSONL file with final Kubernetes [metadata audit events](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) for Pod creates, updates and patches. Add `"audit":"audit/pods.jsonl"` and `"admission":{"system":"cluster","node":"office","contract":"<64 hex digits>","port":9461,"key_env":"DI_MONITOR_CLUSTER"}` to the catalog. The local signed monitor must match the deployed contract. The watcher joins final successful API results by webhook annotation, object UID hash and authenticated policy revision. Dry runs do not count. Rejected admissions appear in `catalogs[].admission_refusals` for the current poll. Replacing an object with another of the same name cannot transfer its receipt.
