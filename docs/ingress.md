# Push sources and admission for TCP services

[한국어 설정 예시](ingress.ko.md) · [Managed catalogs](catalogs.md) · [Lab evidence](inventory-labs.md)

## Collect from outbound-only sites

Run `immunity --home .immunity/hub onboard receive inventory.json --interval 10` in a dedicated home. The receiver owns the listening sockets, performs inventory reconciliation and feeds the existing design, alert and signed evidence paths. Use `onboard connections --history` in the same home for local status. The `connect` command never starts listeners.

```json
{
  "tenant":"office",
  "catalogs":[
    {"id":"network","kind":"syslog-tls","domain":"network",
     "source":{"port":6514,"cert":"server.pem","key":"server.key","client_ca":"ca.pem","dns_suffix":"devices.example.invalid"}},
    {"id":"apps","kind":"otlp-http",
     "source":{"port":9443,"cert":"server.pem","key":"server.key","client_ca":"ca.pem","dns_suffix":"collectors.example.invalid"}},
    {"id":"billing","kind":"events-http","domain":"database","codes":["read","export"],"flags":["managed"],
     "source":{"port":9444,"cert":"server.pem","key":"server.key","client_ca":"ca.pem","dns_suffix":"agents.example.invalid","peers":["one.agents.example.invalid"]}}
  ]
}
```

Each port accepts only mutual TLS with a trusted client certificate and a single DNS SAN beneath the configured suffix. Restrict issuance to the intended peers. Use `source.peers` for an additional exact allowlist. The default listener is IPv4 loopback. Explicitly set `source.listen` for an authorized private interface. Set Unix key permissions to owner-only and resolve filenames relative to the private manifest. Certificates and settings are loaded at startup.

- [Syslog over TLS](https://www.rfc-editor.org/rfc/rfc5425) uses octet counts and version 1 [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) headers with timezone timestamps. The receiver discards message text, structured data and the asserted hostname. The event code is an allowlisted MSGID or `syslog.FACILITY.SEVERITY`. A relay is one authenticated source. Give devices distinct identities for separate attribution.
- `otlp-http` accepts [OTLP/HTTP](https://opentelemetry.io/docs/specs/otlp/) `POST /v1/logs` with JSON and optional gzip. Select `encoding: json` in the collector. The receiver groups by sender, namespace, service and optionally instance. For multi-signal observation, direct Protobuf or gRPC through the Collector, use the separate [`telemetry` group](telemetry.md) with its own IDs and limits.
- `POST /v1/events` accepts a JSON array with `event`, `time` and optional `actor`. Each configured `flags` entry is a required boolean. Only allowlisted codes retain their names. Other codes and actor identities are keyed fingerprints. No message body or raw actor is queued.

To derive an asset ID for `--reviewed` panels, submit a JSON array with the client DNS name to `immunity onboard member-id office billing` on stdin. For OTLP append the namespace (default `default`), service and optional instance. Enrolling a device supplies evidence only. Reviewed labels and independent release authorization remain separate.

## Forward local records

Use `immunity --home .immunity/sender onboard ship ship.json --interval 10`. This example projects a local stream into minimal events. SQLite tables and JSON or CSV snapshots use the same [local input rules](inventory.md).

```json
{
  "id":"billing","origin":"https://observer.example.invalid:9444",
  "cert":"client.pem","key":"client.key","ca":"server-ca.pem",
  "source":{"file":"events.jsonl"},
  "fields":{"time":"/at","event":"/action","actor":"/user","codes":["read","export"],"flags":{"managed":"/managed"}}
}
```

Both sides must explicitly permit codes that should retain their names. Specify `fields.milliseconds` for milliseconds. Actor identities are local by default. Only for trusted feeds sharing an authoritative identity namespace, use a shared `fields.actor_env` across senders and a separate shared `trusted_actor_env` across receiving groups. The receiver requires pinned `peers` in that mode. Use dedicated `DI_SUBJECT_` variables, each at least 32 bytes. Misattribution by a trusted producer can affect linked cases.

HTTPS acknowledges after committing the projected records. The sender retains its JSONL cursor on delivery failure. It counts and skips invalid or expired rows with `delivery_gap`. The window is 300 seconds with five seconds of positive skew. The receiver suppresses exact repeats while fingerprints remain valid. Syslog lacks an application acknowledgement. Monitor the sender queue independently.

Limits per listener are 32 concurrent connections, 512 members by default (configurable `member_limit` up to 4,096), 32,768 outstanding rows plus retained fingerprints combined, and 4,096 per authenticated peer. Maximum eight listeners and 4,096 total assets per inventory. Use up to 512 records per batch, 2 MiB before and after decompression, and 64 KiB per ordinary record or Syslog frame. When full, HTTP returns 429 and Syslog closes the connection. Inspect `catalogs[].receiver` for process counters, per-pass `committed` and remaining `pending`. Drain before changing a listener configuration. Pending records stay bound to the previous trust settings. `receiver_stopped` indicates historical results.

## Pre-connection checks with HAProxy

A local [SPOE](https://github.com/haproxy/haproxy/blob/master/doc/SPOE.txt) agent sees only the frontend name and client certificate SHA-256. HAProxy terminates mutual TLS. The agent checks the explicit certificate grant and consults a signed `network.connect` policy. Keep application-native authentication enabled.

```json
{
  "tenant":"office","system":"gateway","client_ca":"clients-ca.pem","server_pem":"server-bundle.pem",
  "services":{"archive":{"listen":"127.0.0.1","port":9445,"local_port":16379,"sensitive":true}},
  "clients":[{"cert":"worker.pem","managed":true,"services":["archive"]}]
}
```

The server PEM contains the certificate and private key and must be owner-only. Client entries use public leaf certificates. The configuration supports 1–16 services and up to 1,024 clients. Use a private, short POSIX directory under the same account for HAProxy and the agent.

```bash
immunity onboard haproxy-spec routes.json --gate > spec.json
immunity onboard haproxy-config routes.json ./private-edge
haproxy -c -f ./private-edge/haproxy.cfg
immunity onboard haproxy-agent routes.json ./private-edge --site-port 9461 --site-key-env DI_SITE_CLIENT
```

Before activation, supply reviewed examples with `request.operation` set to `open_ARCHIVE_ID` (for example `open_archive`), `target` set to `network.connect` and the `managed` and `sensitive` booleans in both the request body and audit event. Follow [independent validation and rollout](onboarding.md). Regenerate and approve the contract for changes to routes, grants or client CA. Activate HAProxy separately under change control. For signed per-service coverage, configure the site's `monitor_env` and add a catalog with `kind` set to `haproxy` and `source` containing the public `spec` path, `node`, `port` and monitoring `key_env`. An unused service appears only as `listed`.

An unavailable policy service prevents new connections. Existing sessions continue. The frontend assumes immediate client TLS, and forwards to a fixed local TCP port. Restrict direct backend access separately. Per-query checks, termination of active sessions, native protocol TLS negotiation and disaster recovery need their own controls.
