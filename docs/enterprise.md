# Enterprise policy learning and local enforcement

[Object checks and credential revocation](object-access.md) covers in-process and gateway checks, independent validation and administrator approval.

See [long-term intrusion signals and site protection](persistence.md) for 30–365 day windows and inventory checks.

For backup services see [Restic file verification, signed quarantine restores and Velero job monitoring](recovery.md). Storage immutability and routing traffic to a recovered service remain independent operator controls.

For active logins, see [session directories and approved responses](sessions.md). Central evidence collection and local response use separate audiences. Presence facts alone cannot trigger a restriction.

[한국어 운영 가이드와 전체 실험](enterprise.ko.md) · [Code](../src/dynamic_immunity/control/) · [Tests](../tests/test_control.py) · [Measurements](../benchmarks/results/enterprise.json)

The opt-in control plane correlates pseudonymous evidence from independently configured products. An existing AI-authored learner proposes new combinations of signals. A local authorization point can veto an operation without waiting for a model or central service. A pass always leaves the product's own permissions in force.

## Try it locally

For an unfamiliar product, start with [system registration and adapter generation](onboarding.md). Its local check can also emit authenticated evidence for cross-domain correlation.

From the repository root with Python 3.10 or later, run these commands. The second and third require OpenSSH with Ed25519 and `ssh-keygen -Y`. No cloud provider, live account or API key is needed.

On Windows the signer prefers the OpenSSH installation bundled with Git for Windows under Program Files. The SQLite adapter re-registers authorization before each execution, including repeated statements on [CPython 3.10](https://github.com/python/cpython/blob/3.10/Modules/_sqlite/cache.c#L83-L85).

For PostgreSQL and MySQL, [enroll a server and protect reviewed SQLAlchemy operations](databases.md) or use [database views for direct clients](database-views.md). Additional grants and other paths need separate controls.

For local QEMU hosts, [enroll guests and veto selected libvirt permissions](virtualization.md). A host certificate covers the reviewed catalog. Individual guests need no certificate.

For applications behind a common ingress, [publish routes and check HTTP and TCP admission through Envoy](mesh.md).

For services requiring authorization throughout a connection, [use the dedicated session listener and per-account agents](stream-access.md). Enable [command checks](stream-commands.md) per Redis, Valkey, Memcached, PostgreSQL or MySQL channel.

For a dedicated remote desktop broker, [enroll Guacamole JDBC connections and verify tunnel handoff](guacamole.md).

```bash
PYTHONPATH=src python -m dynamic_immunity arena --surface enterprise
PYTHONPATH=src python scripts/enterprise_lab.py
PYTHONPATH=src python benchmarks/enterprise.py --seeds 20 --calls 10000
PYTHONPATH=src python -m dynamic_immunity control --help
```

The [disposable CLI lab](../scripts/enterprise_lab.py) builds isolated homes, generates five temporary keys and plays the roles of the collectors, reviewer and release operators. It uses real signatures and observes the pilot for 31 seconds, checks the intended employee and an unrelated user, then verifies a rollback. Synthetic approvals are confined to this lab.

## Trust and integration contract

- [Inventory collectors](inventory.md) select permitted signal IDs from [28 field maps](../src/dynamic_immunity/control/adapters.py). They discard unrelated payload fields, pseudonymize identities and authenticate each message for one destination. Provision a different HMAC secret per source and destination. Never give the central worker a site's credentials. Protect the identity key and keep it away from the central worker. Transport and log rotation are site responsibilities. See the [product and callback tests](inventory-labs.md) for measured coverage.
- Put the central settings under `control` in the central home's config, set `enabled` to `true`, configure the signed JSONL `spool` and run `immunity defender run`. Use separate `--home` and `control --config` values for each site. Configure only administrator-controlled paths. Use `cases` and `label` to adjudicate correlated evidence. Unlabelled activity never supplies training truth.
- The worker combines a five-minute window, two domains and independent trust zones with explicit subject binding. It can propose positive conjunctions over the [signal vocabulary](../src/dynamic_immunity/control/model.py). Clause support, normal contrasts, fresh evaluation principals, no regression and strict gain are required. Synthetic exercises use the current learner every six hours by default. They cannot grant deployment rights.
- Pin five different Ed25519 public keys. Independent validation, a digest-bound approval and separate countersignature, publication and successful witnessed pilot checks precede fleet installation. The recovery key is separate. Protect each role with its own account and keystore. The outbox alone cannot install anything. Files must be transferred through trusted operator-managed channels.
- An installed site verifies its release at startup and on change. Use `serve` with a local `probe_path`, `health_path` and `release_path` to monitor regressions and service health and restore the previous healthy policy on failure. Manual installations need explicit probes. Without a health file only regression labels are checked. The highest deployed version cannot be replayed. A site can continue without the central worker if its own evidence path remains live.
- Connect a trusted application to [`client.permits`](../src/dynamic_immunity/control/client.py), a protected SQLite connection, the synchronous [Gerrit hooks plugin](https://gerrit.googlesource.com/plugins/hooks/+/refs/heads/master/src/main/resources/Documentation/hooks.md), or loopback HTTP authorization. In a trusted proxy strip all incoming `X-DI-*` headers, inject authenticated identity and the dedicated scoped client credential, and require a successful local decision. The agent's `control_client` additionally checks MCP calls. Never let a caller choose their identity or operation scope.
- Local [OPA v1 bundles](https://www.openpolicyagent.org/docs/management-bundles) contain the site's current pseudonymous restrictions. Only an explicit `false` for `data.dynamic_immunity.deny` permits native authorization to proceed. Secure the local file and reload it on every update. Remote OPA distribution needs its own integrity controls. Product-specific actions use a separate [bridge](../src/dynamic_immunity/control/bridge.py), local inventory and an idempotent replacement callback with native expiry. The bridge must leave other local permissions intact.
- Identity, PAM, VDI, virtualization, EDR, firewalls, cloud, Jenkins, database proxies and disaster recovery require instrumentation at their respective enforcement points. Audit logs only provide evidence. The `service` domain supports additional products. Immutable deletion and retention vetoes hold only where the guard is called. Enforce immutable storage independently and keep recovery authorization separate. No production vendor installation was changed or certified.

## Evidence and limits

Across 20 seeds with 2,880 labelled incident workflows, the synthetic Arena detected 2,160 and vetoed at least one subsequent operation in 2,007. It interrupted 0 of 2,880 ordinary workflows. There were 720 cases with incomplete or mismatched evidence and 153 detections too late to intervene. Training and final trials share six families. The comparator has no cross-domain policy. The timing model, affected-system counts and fixed backup guard are simulations. These figures cannot estimate a customer's incident, containment or false-positive rates.

A separate, serial on-disk test measured 10,000 warm local checks with a median of 27.71 µs and p95 of 31.04 µs. It excludes polling, HTTP, vendor latency and deployment time. Local integration tests additionally cover nginx, Git receive hooks, SQLite, OPA, agent hooks and MCP. The [Korean guide](enterprise.ko.md) includes the capability matrix, configuration, CLI sequence, safety assumptions and measurement details.
