# Enroll local QEMU guests and check libvirt permissions

[한국어](virtualization.ko.md) · [Site setup](managed-gates.md) · [Native trial](../benchmarks/results/virtualization-lab.json) · [Inventory benchmark](../benchmarks/results/virtualization.json)

Choose **10** in `immunity onboard`. Once a Linux host is connected, the next successful poll picks up new guests. One approved host certificate covers the catalog. Guest applications and other management paths require their own integration.

## Start with a read-only inventory

The observer needs read access to the system libvirt socket and a Python environment where `python -I -c "import libvirt"` succeeds. For example, use the distribution interpreter with `python3-libvirt`. The wizard writes inactive files to a new private directory. Only the last command below starts recurring collection.

```bash
immunity onboard libvirt-config office guests .immunity/vm-observe --prefix team-
immunity onboard libvirt-check .immunity/vm-observe/inventory.json
immunity --home .immunity/vm-observer onboard connect .immunity/vm-observe/inventory.json --interval 10
```

The observer uses local `qemu:///system` only. `libvirt-check` reports pseudonymous IDs, state and persistence. Names are hashed for change detection. The reader skips XML, disks, displays and guest contents. It has a 12 second deadline and a limit of 4,096 visible domains before filtering. Renames, persistence changes and observed removal followed by reassignment invalidate old checks. Replacement between polls with the same name, UUID and persistence can go undetected.

Compare results with the administrator's roster. [libvirt access control](https://libvirt.org/acl.html) can filter what a reader sees. Loss of visibility can look like removal. An explicit read failure or duplicate UUID preserves the previous inventory and makes this source ineligible for the next signed roster.

## Check one Linux operator group

Get approval for the whole host and operator group before enabling native checks. The guard binds a UUID to a catalog. Mutable name prefixes are for observation only. Replace the example endpoint and supply a single public client certificate in `host.pem` from a dedicated CA with one DNS SAN under the approved suffix.

```bash
immunity onboard libvirt-config office guests .immunity/vm-guard \
  --all-domains --channel machines --zone compute --node office \
  --endpoint https://gate.example.invalid:9443 --client-cert host.pem \
  --unix-group operators --permission suspend --permission start \
  --permission screenshot --permission snapshot --permission delete \
  --signal suspend --signal delete
cd .immunity/vm-guard
immunity onboard libvirt-check inventory.json
immunity onboard fleet-config inventory.json collector.json --site office=machines --guard office
```

Select [libvirt domain permissions](https://libvirt.org/aclpolkit.html) with `--permission`. Use `--signal` for one or more of those permissions whose attempts may serve as local evidence. One [operation](https://libvirt.org/html/libvirt-libvirt-domain.html) or [snapshot call](https://libvirt.org/html/libvirt-libvirt-domain-snapshot.html) can require several checks.

| Site target | Selectable domain permissions | Fact if selected as a signal |
|---|---|---|
| `virtualization.configure` | `start`, `stop`, `reset`, `suspend`, `migrate`, `write` | `virtualization.configuration` |
| `virtualization.console` | `screenshot`, `open-graphics`, `open-device`, `send-input` | `virtualization.console` |
| `virtualization.snapshot` | `snapshot`, `checkpoint` | `virtualization.snapshot` |
| `virtualization.delete` | `delete` | `virtualization.configuration` |

1. Follow the [managed site guide](managed-gates.md) for separate keys and a reviewed `site.json`. Add `"forward":"collector.json"` at the inventory root. Include the selected targets in the site and signed policy. Keep all private material and runtime files outside source control.
2. Run these processes separately. The site listens on loopback by default. For a remote site use `--listen` on an approved private interface and secure the exchange directory. Configure an independent source and certificate with `--sensors` for corroborating evidence.

```bash
immunity --home OBSERVER onboard connect inventory.json --interval 10 --require-gates
```

```bash
immunity onboard fleet-gate-config inventory.json site.json office.json \
  --exchange OBSERVER/connections --cert server.pem --key server.key \
  --client-ca workload-ca.pem --dns-suffix admission.example.invalid --port 9443
immunity --home OFFICE control --config office.json fleet-serve
```

3. Provide `worker.json`, `client.pem`, owner-only `client.key` and `site-ca.pem` in `/etc/dynamic-immunity/libvirt/guests/` for the `di-relay` service account. Review the certificate fingerprint, configuration digest, binary path, groups and runtime directory in `di-libvirt-guests.service` before administrator installation. The socket checks the peer UID against `polkitd`. Rotate the pinned certificate and site registration together and restart.
4. Retain a separate recovery session. Verify `access_drivers = ["polkit"]` for the applicable libvirt daemon. Have the administrator place the reviewed `di-libvirt-guests.py` in `/usr/local/libexec/` and `00-di-libvirt-guests.rules` in `/etc/polkit-1/rules.d/` with administrator-controlled files and parents. The helper must be readable by `polkitd`. Check [polkit ordering and caching](https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html). An earlier allow or cached authorization can skip a check. Keep `90-fixture.rules` confined to the disposable test VM.
5. The site receives the login and VM UUID over mutual TLS. It verifies the host fingerprint, channel, permission, signed roster and policy. A pass defers to existing permissions. Missing members, stale 30-second rosters, relay outages and timeouts block covered requests. Pilot the synchronous check under load and measure other authorization latency. To roll back, withdraw the additional rule, verify existing permissions and then stop the relay.

## Measure coverage and protect feedback

Compare `guests`, `guests_running`, `guests_paused`, `guests_crashed` and `guests_checked` in `immunity --home OBSERVER onboard connections --history`. The last counter requires a recent site receipt. `systems[].gate.targets` lists permissions grouped by policy target. Use independent evidence to confirm operation outcomes.

Central sharing is off by default. With explicit approval, add `--share-attempts` during preparation. The site queues up to 4,096 pseudonymous attempts. The observer verifies the original MAC and asset generation in pages of 128 and syncs `connections/central.jsonl` before acknowledging delivery. Connect the central reader separately. Inspect per-pass `guest_attempts`, `guest_pending`, `guest_delivery_errors` and `guards[].guest_feedback.lost`. A full queue or five-minute expiry can drop attempts. Intent alone supplies no training label or rollout approval.

## Reproduce the isolated test

Use an unprivileged x86-64 Linux account with Docker and QEMU. The build retrieves packages. The test runs in memory with no NIC or shared host paths.

```bash
docker build -f .github/virtualization/Dockerfile --output type=local,dest=.immunity/vm-lab .
python3 scripts/virtualization_lab.py --kernel .immunity/vm-lab/kernel --initramfs .immunity/vm-lab/initramfs
PYTHONPATH=src python3 benchmarks/virtualization.py --size 4096 --rounds 5
```

The [native trial](../scripts/guest_libvirt.py) checked actual suspend, snapshot, synthetic display capture and definition removal across three domains. Native policy also vetoed a start after site approval. The network signal, approval material and time progression were simulated. Median elapsed suspend times for three trials per path were 176.62 ms before integration and 515.45 ms through the relay, including nested emulation and command startup. A [separate synthetic test](../benchmarks/results/virtualization.json) measured a median 151.401 ms across five warm updates for 4,096 entries including disk storage and signing. It excludes libvirt calls and authorization latency.
