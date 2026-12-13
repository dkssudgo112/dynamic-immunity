# Enroll services through OpenTelemetry

[한국어 운영 절차](telemetry.ko.md) · [Inventory](inventory.md) · [Product gates](onboarding.md) · [Reproducible tests](inventory-labs.md)

When applications already share an OpenTelemetry Collector, add one destination to approved pipelines. A new service appears on its first accepted export. No training examples are needed for observation. Product actions still require an integrated authorization point, a reviewed contract and a signed release.

## Reuse a Collector

Run `immunity onboard` in a terminal and choose option 3, or use the commands below. Static JSON works with the standard library. For YAML or direct OTLP/HTTP Protobuf, install the optional packages with `python -m pip install '.[telemetry]'` from a private virtual environment at the repository root.

```bash
umask 077
immunity onboard telemetry-config office apps private/routes \
  --endpoint https://observer.example.invalid:9443 --listen 10.0.0.8 \
  --peer gateway.collectors.example.invalid \
  --attach /etc/otelcol/config.yaml --pipeline logs/apps --pipeline traces
immunity onboard telemetry-check private/routes --base /etc/otelcol/config.yaml
```

This creates an inactive overlay. Each selected pipeline keeps the order of its existing exporters, then adds `otlp_http/dynamic_immunity`. Use `--all-pipelines` only when all current logs, metrics and traces may be sent. **The new destination receives the selected data after the existing processors.** Review upstream filtering and data minimization before enabling export. The observer projects summaries after reception.

The offline reader never follows includes, expands environment settings or copies receiver definitions, tokens or credentials. Use one static base file with explicit exporter arrays. Duplicate keys, YAML aliases, merge keys and dynamic exporter names are unsupported. Protect `plan.json` and re-run `telemetry-check` before deployment. A changed base requires a new overlay. File digests do not validate TLS, permissions or live connectivity.

## Start with a new Collector

Interactive option 2 or the following command generates a loopback OTLP receiver on gRPC 4317 and HTTP 4318. Override with `--grpc-port` or `--http-port`. Local processes can submit records to these ports. Use separately authenticated collection paths across trust boundaries.

```bash
immunity onboard telemetry-config office apps private/new \
  --endpoint https://127.0.0.1:9443 --peer node.collectors.example.invalid \
  --host workstation --nginx frontend=8080 --redis cache=6379 \
  --max-age 300 --member-limit 1024 --error-limit 10
immunity onboard telemetry-check private/new
```

Include only the sources you operate. The optional inputs collect CPU and memory on this host, nginx `/stub_status` and Redis metrics at the named loopback ports every ten seconds. These resources appear as missing until the first measurement. Use existing Collector integrations for remote systems and product-specific authentication. The observer binds to `127.0.0.1` unless `--listen` is explicitly set.

## Supply certificates and launch

Keep private keys on their respective hosts with owner-only permissions. Use the organization's own certificates. Server identity must match the endpoint. The client certificate must carry one DNS SAN equal to `--peer`, with a parent domain of at least two labels. An operator can add approved senders under the same dedicated suffix to `source.peers`.

| Process | Generated file | Files required in the same directory |
|---|---|---|
| Observer | `observer/inventory.json` | `server.pem`, `server.key`, `client-ca.pem` |
| Collector | `collector/collector.yaml` | `client.pem`, `client.key`, `server-ca.pem` |

Use a dedicated observer home. Substitute `private/new` for `private/routes` for a standalone configuration.

```bash
immunity --home private/observer-home onboard receive private/routes/observer/inventory.json --interval 10
# In another terminal
immunity --home private/observer-home onboard connections --history
```

For an existing Collector, keep its original working directory. Validate before deployment.

```bash
export DI_TELEMETRY_DIR=/absolute/path/to/private/routes/collector
otelcol-contrib validate --config /etc/otelcol/config.yaml --config "$DI_TELEMETRY_DIR/collector.yaml"
```

Once approved, configure the service with that environment variable and both files in that order. The overlay assumes default array replacement during [Collector configuration merging](https://opentelemetry.io/docs/collector/configuration/). Check that previous destinations continue to receive records. Test backpressure and resource use before rollout. Remove the second config to revert.

For the standalone configuration, run from the new Collector directory.

```bash
cd private/new/collector
otelcol-contrib validate --config collector.yaml
otelcol-contrib --config collector.yaml
```

The observer accepts [OTLP/HTTP](https://opentelemetry.io/docs/specs/otlp/) JSON at `/v1/logs`, `/v1/metrics` and `/v1/traces` with optional gzip. The telemetry extra adds `application/x-protobuf`. gRPC clients use the Collector. The original [`otlp-http` log receiver](ingress.md) is available separately for event codes and actor mapping.

## Verify coverage

IDs use tenant, group, peer certificate DNS name, environment, namespace and [service identity](https://opentelemetry.io/docs/specs/semconv/resource/service/). With `--instances` every resource must have `service.instance.id`. For missing or unknown service names, fallback order is Kubernetes deployment, StatefulSet, pod UID, host ID, host name and instance ID. A resource label is a claim from the authenticated sender. It cannot grant permissions, choose destinations or become a signed security fact.

Run `immunity onboard telemetry-id office apps < resource.json` with only identity fields, for example `{"peer":"gateway.collectors.example.invalid","attributes":{"service.namespace":"finance","service.name":"orders"}}`. Add `--instances` if enabled at the observer. The database retains pseudonyms, counts, timestamps, error counts and keyed duplicate markers. Log bodies, SQL, names, trace IDs and metric values are discarded by this path.

- `telemetry_logs`, `telemetry_metrics` and `telemetry_traces` count resources fresh on each signal. The same service can contribute to all three. `observing` counts resources.
- Default age is 300 seconds. Require individual signals with repeated `--required`, for example `--required logs --required traces`. `telemetry_gap` indicates missing expected input and `stale` indicates no recent input after enrollment. Per-ID `bindings` can override `required` and `max_age`.
- `--error-limit N` flags `telemetry_errors` for N or more [severity 17+ logs](https://opentelemetry.io/docs/specs/otel/logs/data-model/) and ERROR spans combined over 60 seconds. Default 0 disables the alert. One failure seen in both signals counts twice. These are error observations. Status transitions use the configured outbox and have no enforcement authority.
- `--retire-after 86400` removes automatically discovered resources after one day without fresh observations. Bound resources remain visible. The default retains membership. The value must exceed 300 seconds and `max_age`.
- One request can contain 512 resources and 8,192 observations. JSON is limited to 2 MiB, Protobuf to 512 KiB after decompression. Timestamps must be within the last 300 seconds and at most five seconds ahead. A mixed batch can receive a partial success with rejected counts by resource. A malformed envelope or wholly invalid batch is refused.
- Per group, the receiver keeps up to 32,768 recent request markers with 4,096 per sender. Duplicate detection covers identical decompressed requests on the same signal within the acceptance window. Rebatching or re-encoding can count again. The default member limit is 512 with 4,096 total assets per inventory. At capacity HTTP returns 429. `draining` indicates pending summaries. Stop producers and drain before changing the listener trust boundary or instance identity.
- `--history` shows 256 recent passes and 90 days of daily sums. Stopped and expired reports are historical.

## Match a real enforcement point

After deploying a [reviewed and signed adapter](onboarding.md), use the same `spec.system` as the observed ID. The live site contract must be in gate mode with a separate `monitor_env`. Add only trusted local site configurations.

```bash
immunity onboard telemetry-bind private/routes/observer/inventory.json private/routes/observer/checked.json \
  --site 9461=private/orders/site.json
```

Repeat `--site` for additional products. Use the new inventory for the receiver. The binding pins the tenant, resource, domain, contract digest and monitor location. It grants no operating permissions. `--require-gates` requires recent checks on every resource.

The observer verifies a fresh authenticated challenge over loopback. A live non-pilot revision must have a current health check within 30 seconds and a real operation check within five minutes to count toward `recent_gate_checks`. Expect `awaiting_checks` before the first operation and `gate_unverified` if verification fails. The [local Git experiment](../benchmarks/results/telemetry-lab.json) verified an update, a refused deletion and loss of monitor coverage. Other products and paths require their own verification.
