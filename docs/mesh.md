# Enroll managed HTTP and TCP services behind Envoy

[한국어](mesh.ko.md) · [Directories](managed-assets.md) · [Managed sites](managed-gates.md) · [Live trial](../benchmarks/results/mesh-lab.json) · [Directory benchmark](../benchmarks/results/mesh-directory.json)

Option **12** in `immunity onboard` links an approved service directory to Envoy. Set up directory access, trust roots, role mappings, a reviewed site policy and the traffic path once. With automatic discovery, eligible services matching those rules can join or leave a running proxy without application code changes.

For example, the next poll can publish `portal.apps.example.invalid` for a Kubernetes Service named `portal` with `dynamic-immunity.io/role=web`. Envoy checks each request and connects to `portal.managed.svc.cluster.local:9443` over mutual TLS. When a `store` service named `cache` appears, the same gateway can route TCP connections to `/run/di-services/cache.sock`.

## 1. Review backend scope

Use a private plan such as `plan.json`. This example listens on loopback. Review interfaces, certificates and destinations before deploying.

```json
{
  "listen": "127.0.0.1",
  "port": 8443,
  "channels": {
    "front": {"suffix": "managed.svc.cluster.local", "port": 9443, "loopback": false},
    "data": {"socket_dir": "/run/di-services"}
  }
}
```

- `front` joins a single service label to a fixed, trusted DNS suffix. The gateway checks the exact upstream DNS SAN and presents a dedicated client certificate. `loopback: true` uses 127.0.0.1 with the same certificate checks.
- `data` uses `<service-id>.sock` inside a dedicated directory. Restrict creation, replacement and links to trusted operators. Exclude privileged administrative sockets.
- Directory addresses, URLs and Ansible variables cannot choose endpoints. Protect identifiers, role assignment and DNS. Direct access to the upstream needs separate controls.

## 2. Prepare the private inventory

Install the `mesh` extra at the site. The following command creates inactive inventory and signing settings. Supply one public client certificate in `proxy.pem` for the proxy's gRPC identity.

```bash
python -m pip install '.[mesh]'
immunity onboard mesh-config office branch .immunity/mesh \
  --namespace managed --api https://api.example.invalid:6443 \
  --ca cluster-ca.pem --key-env DI_PRODUCT_KUBE \
  --role web=front:http --role store=data:tcp \
  --node office --zone ingress --origin https://site.example.invalid:9444 \
  --proxy-cert proxy.pem --tls-dir /etc/di/tls \
  --service-suffix apps.example.invalid --clients staff.example.invalid \
  --discovery plan.json
```

Grant only `list` on `services` in the approved namespace. The [Kubernetes metadata API](https://kubernetes.io/docs/reference/using-api/api-concepts/#metadata-only-fetches) provides the name, UID, labels and deletion state. The default role label is `dynamic-immunity.io/role`. Set `--role-label` to change it. Map roles with `ROLE=CHANNEL:http` or `ROLE=CHANNEL:tcp`.

For another source, replace `--namespace`, `--api`, `--ca` and `--key-env` with `--roster roster.json`. The file contains one [NetBox, ServiceNow, Ansible or JSON/CSV roster](managed-assets.md) object. For example, use `{"kind":"records","file":"assets.csv","key":"/id","role":"/role","incarnation":"/created"}`. Place referenced files relative to the generated inventory. Service identifiers must fit one lowercase DNS label. Include an incarnation field if identifiers can be reused.

## 3. Connect the observer and site

Place the directory inputs and CA in the new folder. Provision separate secrets for each printed environment variable and distribute them by role as described in [managed site setup](managed-gates.md). The first command reads only the scoped directory. The second publishes membership and discovery files every ten seconds.

```bash
cd .immunity/mesh
immunity onboard mesh-check inventory.json
immunity --home OBSERVER onboard connect inventory.json --interval 10 --require-gates
```

Run the following separately from the same folder. The reviewed `site.json` and signed policy must include `service.access`. Both the original HTTPS port and the gRPC port use the same server credentials and `--listen` interface, defaulting to loopback. For remote use select an approved interface and restrict access.

```bash
immunity onboard fleet-gate-config inventory.json site.json office.json \
  --exchange OBSERVER/connections --cert server.pem --key server.key \
  --client-ca workload-ca.pem --dns-suffix admission.example.invalid --port 9443
immunity --home OFFICE control --config office.json fleet-serve
```

Place the following material in the dedicated TLS directory on Envoy. Restrict private keys to their service accounts.

| Files | Use |
|---|---|
| `proxy.pem`, `proxy.key`, `site-ca.pem` | Mutual TLS to the site. Admission requires a pinned proxy certificate with one DNS SAN under the approved suffix |
| `gateway.pem`, `gateway.key`, `clients-ca.pem` | Dynamic listener with one wildcard SAN such as `*.apps.example.invalid` and a dedicated downstream client CA |
| `upstream.pem`, `upstream.key`, `upstream-ca.pem` | Mutual TLS to service backends. Socket-only plans can omit these files |

Review `OBSERVER/connections/envoy-branch/envoy.json`, `cds.json` and `lds.json` before starting Envoy with that bootstrap. These private files contain service names. The trial uses a colocated proxy. A separate host must preserve absolute paths and atomic replacement. [Envoy filesystem discovery](https://www.envoyproxy.io/docs/envoy/latest/api-docs/xds_protocol) can retain a previous valid configuration. Verify actual checks and backend behavior before shifting traffic. Review and restart for TLS or control endpoint changes.

**For an existing proxy** omit `--discovery` and review `envoy-cluster.json` and the generated filters. Require mutual TLS, a service-specific server DNS SAN matching SNI, and checks before the HTTP router or TCP proxy. Alternatively, supply a private fixed route file such as `{"portal":{"listen":"127.0.0.1","port":8443,"local_port":8080,"mode":"http"}}`. Generate a complete local configuration with `immunity onboard mesh-proxy inventory.json routes.json envoy.json --tls-dir /etc/di/tls --sha256 "$REVIEWED_DIGEST"`. This uses `portal.pem` and `portal.key` and a plaintext loopback backend.

## 4. Check actual coverage

```bash
immunity --home OBSERVER onboard connections --history
```

| Field | Evidence |
|---|---|
| `mesh_listed` | Members matched to a reviewed role |
| `mesh_published`, `mesh_publication_errors` | Automatic route definitions written and directories that failed publication |
| `mesh_http_checked`, `mesh_tcp_checked` | Services with recent signed HTTP or TCP check receipts, including denials |
| `systems[].gate.checks`, `denied` | Totals for that member and policy revision |
| `mesh_emitted`, `mesh_pending`, `mesh_delivery_errors` | Signals synced to the central spool this poll, pending entries and delivery errors |

The site relies on [Envoy's authenticated attributes](https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/v3/attribute_context.proto). Protect proxy configuration and keys. Callers use one DNS label under `--clients` or one workload identifier under an approved SPIFFE prefix such as `spiffe://example.invalid/ns/managed/sa/`. Independent sensors require separate certificates and sources configured via `--sensors`. Use the same member ID and exact caller certificate identity. There is no automatic mapping to an application user.

Every operation is checked. The site records at most one `service.access` signal per member and caller in each 30-second bucket. It discards raw paths and forwarded headers. Add `--share-attempts` only with approval to send pseudonymous access signals to central. An access attempt establishes neither a successful application action nor an incident label.

Signed membership lasts at most 30 seconds. Dynamic checks reject previous generations and a publication failure withdraws the affected directory. Each dynamic group supports up to 1,024 routes. Fixed configurations allow 512 local services. The generated proxy sets a 1,024 active downstream connection limit. Partition larger deployments.

The checks cover [HTTP requests](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter) and [client-first TCP connections](https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/network_filters/ext_authz_filter). For server greetings and withdrawal of established connections, use [option 13](stream-access.md) on a dedicated endpoint. Keep product permissions in place. Retain the previous configuration for recovery. To roll back, drain new traffic, restore that configuration and check allowed and rejected work.

## 5. Repeat the trial

```bash
PYTHONPATH=src python scripts/mesh_lab.py --envoy /path/to/envoy \
  --envtest /path/to/envtest --redis /path/to/redis-server --dynamic --rounds 30
PYTHONPATH=src python benchmarks/mesh.py --size 1024 --rounds 5
PYTHONPATH=src python scripts/mesh_directory_lab.py --envoy /path/to/envoy --ansible /path/to/ansible-inventory
```

The [live Ansible trial](../benchmarks/results/mesh-ansible.json) generates three directories with `ansible-inventory --list`. One Envoy process handles 2, 64 and then 32 entries. Distinct replies from 32 HTTP and 32 TCP services verify routing. The withdrawn 32 received no further data and a remaining service still worked.

The [NetBox HTTPS trial](../benchmarks/results/mesh-netbox.json) checks the approved site and HTTP/TCP roles after creation, enrollment, role change and removal using a read-only token. It makes no requests to the listed devices. The fixture verifies its first authenticated directory response before the collector uses its normal five-second timeout.

The [lab](../scripts/mesh_lab.py) runs an isolated Kubernetes API and etcd, Envoy 1.40.2, an HTTP app and password-protected Redis. Dynamic routing exercises backend mutual TLS and a dedicated Redis Unix socket. Workloads, risk signals, approvals and pilot timing are synthetic. No Kubernetes worker or production network is involved. The [1,024-member benchmark](../benchmarks/results/mesh-directory.json) measures signing and publication for a synthetic Ansible inventory.
