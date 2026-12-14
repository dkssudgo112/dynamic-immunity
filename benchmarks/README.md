# Benchmarks

- [Service adaptation and account history](external/ADAPTATION.md) measures cold transfer, site calibration, historical learning and supervised replacement. Run `PYTHONPATH=src python benchmarks/external/check_adaptation.py` to verify the recorded comparisons and simulate 120 days without credentials.

- [Web grammar and site profiles](external/WEB.md) compares six model-authored encodings, request history, structural fragments and normal route contracts on four public sources. Run `PYTHONPATH=src python benchmarks/external/check_web.py` without credentials.

- [Model-authored feature discovery](external/DISCOVERY.md) covers the new MCP signal, rejected HTTP programs and comparisons across nine model runs. Run `PYTHONPATH=src python benchmarks/external/check_discovery.py` to check the records without credentials.
- [External research and independent evaluation](external/TRANSFER.md) covers the earlier selection of reviewed signals. Run `PYTHONPATH=src python benchmarks/external/check.py` to review the captured evidence without credentials.

- [AgentDojo and OWASP Core Rule Set](external/README.md) compares task completion, attack success and paired request decisions on pinned external data.
- [Longitudinal research](../docs/hypotheses.md) replays four model proposals and a follow-up against the previous bundled learner. Run `PYTHONPATH=src python benchmarks/research_calendar.py --retention` without model credentials.

Offline measurements of the learning loop, and of what the guard costs a request. The learning
benchmarks run against a private engine with a simulated clock, and no real system is touched.
`latency.py`, `edge_engine.py` and `edge_proxy.py` open sockets, on 127.0.0.1 only.

| Script | What it does | Needs |
|---|---|---|
| [Memory dreaming](../scripts/dreaming_lab.py) | [Six simulated years](results/dreaming.json), restarts, duplicate sweeps, retention and independent re-evaluation | `PYTHONPATH=src python scripts/dreaming_lab.py` |
| [Endpoint directory](host_audit.py) | [4,096 members, repeated ingestion, replacement and expiry](results/host-audit.json), [native macOS event](results/host-macos.json) | `PYTHONPATH=src python benchmarks/host_audit.py`. See [OS fixture](../docs/host-audit.md) |
| [OTLP](telemetry.py) | [4,096 services, three signals, restart and replay](results/telemetry.json), [Collector and Git](results/telemetry-lab.json), [Python SDK](results/telemetry-sdk.json) | `PYTHONPATH=src:scripts python benchmarks/telemetry.py` with OpenSSL. [Integration labs](../docs/inventory-labs.md) |
| [Backup metadata](backup.py) | [12,288 synthetic snapshots](results/backup.json) across 4,096 assets. Includes removal, rollback and reconnect checks. Separate [Restic restore](results/recovery-lab.json) and [Velero](results/velero-lab.json) tests | `PYTHONPATH=src python benchmarks/backup.py`. See [integration dependencies](../docs/inventory-labs.md) for actual services |
| [Workload checks](managed_gate.py) | [Signed directory and mTLS operation latency](results/managed-gate-bench.json), [site startup](results/managed-site.json), [Git and SQL](results/managed-gate.json), [JVM servers](results/managed-vendor.json) | `PYTHONPATH=src:scripts python benchmarks/managed_gate.py`. [Lab dependencies](../docs/inventory-labs.md) |
| [Startup preparation](../scripts/prepare_lab.py) | [Normal and restricted backend deliveries](results/prepare-lab.json) before and after contract preparation | `PYTHONPATH=src python scripts/prepare_lab.py` |
| [Managed assets](managed_assets.py) | [4,096 assets with two signed destinations](results/managed-assets.json), [new members reaching a SQL guard](results/fleet-gate.json), [NetBox and Ansible recovery](results/fleet-netbox.json) | `PYTHONPATH=src python benchmarks/managed_assets.py`. See [integration dependencies](../docs/inventory-labs.md) for the other labs |
| [Session lab](../scripts/session_lab.py) | [One permitted sign-out, unaffected parallel logins, app access before and after](results/session-lab.json) | OpenSSH, plus Java 21 and a verified Keycloak 26.8.2 distribution for the second product |
| [Push and connection labs](../docs/inventory-labs.md) | [Authenticated Syslog and OTLP](results/receiver-lab.json), [HAProxy with Redis](results/haproxy-lab.json), [model-authored field selection](results/haproxy-model.json) | See the lab guide for local dependencies and optional model calls |
| [Management integrations](../docs/inventory-labs.md) | [Shared feeds, new services, metric outages and simulated VM state](results/catalog-lab.json) and [real Kubernetes admission and object receipts](results/kubernetes-lab.json) | Pinned local tools, OpenSSL, OpenSSH |
| [Inventory](inventory.py) | [1,024 synthetic assets, isolated faults, 16-domain delivery and two shadow generations](results/inventory.json) | `PYTHONPATH=src python benchmarks/inventory.py`, local by default |
| [Product and operation labs](../docs/inventory-labs.md) | [Jenkins and Gerrit](results/vendor-lab.json), [ten infrastructure sources](results/infrastructure-lab.json), [46 generated callback targets](results/operation-coverage.json) | See the lab guide for pinned inputs and test scope |
| [Extension lab](../scripts/extension_lab.py) | [Five local integrations](results/extension-lab.json) using independent signing roles, a simulated observation clock, Git and binary loopback. [Model field projection](results/framed-author.json) is a separate recorded trial. | `PYTHONPATH=src python scripts/extension_lab.py`, POSIX, Git, OpenSSH |
| [CLI authors and API integration](../scripts/onboard_lab.py) | [Codex and Claude Code results](results/onboarding-cli.json) from two signed generations and an authenticated loopback product. The CI run uses local generation and replays the archived code separately. | `PYTHONPATH=src python scripts/onboard_lab.py --integration --schema-change`, OpenSSH |
| [Learner replay](../tests/test_hyper.py) | [CLI generation and prior learner](results/agent-cli-lineage.json). Compare all 30 additional task sets, then check the same policy families in the enterprise Arena. | `PYTHONPATH=src python -m unittest discover -s tests -p "test_hyper.py"` for the learner comparisons |
| [`onboard_lab.py`](../scripts/onboard_lab.py) | Sign and replay two adapter generations on loopback. Compare [a new restriction](results/onboarding.json) and [a new operation code](results/onboarding-upgrade.json). The archived runs used a model. [Method and limits](../docs/onboarding.md) | `PYTHONPATH=src python scripts/onboard_lab.py --schema-change`, OpenSSH, about two minutes, local by default |
| [`enterprise.py`](enterprise.py) | [Enterprise results](results/enterprise.json) across 20 synthetic runs plus on-disk checks after a signed rollout. Includes missed and late interventions. See [how to interpret the measurements](../docs/enterprise.md). | `PYTHONPATH=src python benchmarks/enterprise.py`, OpenSSH with Ed25519 signing |
| `learning_robustness.py` | Scripted rule writers, careful and careless, against poisoning, veto and planted-sample cases on a server and an agent | nothing |
| `live_writer.py` | The same server incident, with a connected model writing the rule | a connected model; each run is a handful of model calls |
| `command_forms.py` | 139 command lines and 16 pairs of calls: does the agent gate tell "fetched content is executed" from a mention of it, or from a download that is read as data? | nothing; a second |
| `signals.py` | A decoy credential in other spellings, text hidden in invisible characters, `/proc` reads, scanner default headers | nothing; a second |
| `arena.py` | The arena over several seeds: a simulated attacker and the defence, generation by generation | nothing; about two minutes for 10 seeds |
| `latency.py` | The Python engine: microseconds per request, requests a second for one process, the cost of learned rules, what happens under attack and beyond the limit | nothing; about four minutes |
| `edge_engine.py` | `immunity-edge check` beside `immunity authz` under the same load: clients the engine knows, addresses nobody has seen, attacks, and more connections than are judged at a time | the edge and `loadgen` built; a minute or two |
| `edge_proxy.py` | `immunity-edge proxy` beside `immunity proxy` in front of the same application: requests with and without a body, from known and from new clients | the edge and `loadgen` built; some minutes |
| `loadgen/` | The load for the two above, in Rust: check requests as nginx sends them or requests through a proxy, over connections that stay open, with the latencies | `cargo build --release --manifest-path benchmarks/loadgen/Cargo.toml` |

```bash
PYTHONPATH=src python benchmarks/learning_robustness.py --reps 20 --json out.json --markdown out.md
PYTHONPATH=src python benchmarks/live_writer.py --runs 5 --coverage none --provider claude
PYTHONPATH=src python benchmarks/command_forms.py --misses
PYTHONPATH=src python benchmarks/signals.py --misses
PYTHONPATH=src python benchmarks/arena.py --seeds 10
PYTHONPATH=src python benchmarks/latency.py --json out.json --markdown out.md
PYTHONPATH=src python benchmarks/edge_engine.py --json out.json --markdown out.md
PYTHONPATH=src python benchmarks/edge_proxy.py --json out.json --markdown out.md
```

The load generator runs on the machine it loads and takes its share of the processors, so what the
last two report is a floor for the program under test, on one machine, with made-up traffic.

`results/` holds the runs that [docs/evaluation.md](../docs/evaluation.md) and
[docs/performance.md](../docs/performance.md) report. Those pages explain the cases, the metrics and what
the numbers do not show.
