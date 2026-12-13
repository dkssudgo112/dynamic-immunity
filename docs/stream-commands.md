# Inspect Redis commands and PostgreSQL and MySQL executions

[한국어](stream-commands.ko.md) · [Session enrollment](stream-access.md) · [Example plan](stream-command-plan.json) · [Measured checks](../benchmarks/results/stream-commands.json)

Option 13 can inspect requests inside **new connections routed through the session gateway**. Installing the project on a Redis host, collecting telemetry or enabling HAProxy or Envoy TCP admission alone leaves commands outside this check. Existing sessions and direct routes stay outside the gateway.

```text
Application → private socket → stream-agent → mutual TLS → fleet-serve → private socket or mutual TLS → service
                                                              ├─ certificate and live directory
                                                              ├─ command contract, limits and site policy
                                                              └─ optional signed product decision
```

Treat the gateway as a trusted protocol endpoint. Credentials and application data pass through its memory. Restrict access and keep native authentication and authorization in force. Avoid socket authentication that grants the gateway account's privileges to every client.

## Start with one channel

1. Copy the [observation plan](stream-command-plan.json) into a private pilot directory as `plan.json`. It uses the channels, roles and directory in the [session guide](stream-access.md). For a Redis-only trial keep the `caches` channel and `cache-tier` role. For an existing plan add only the desired entries to its top-level `inspection` object.
2. Run `stream-config` and `stream-check` as in the guide. Review the resulting digest, protocol, mode and targets. Start the observer, signed site and account agent. Point the application at `$SOCKETS/cache.sock` with native credentials and drain existing connection pools. Verify the route before restricting direct access.
3. `observe` forwards supported requests and records `would_deny`. Unsupported transports and framing failures close the session even in observation. Channels omitted from `inspection` keep session-only checks.
4. After review change the chosen channel to `gate`. Include `service.access` and every declared operation in both the site configuration and the approved release. The Redis example needs `service.read` and `service.write` too. Regenerate the configuration in a new directory, verify the changed digest, update the site and agent profiles and restart the affected workers.

```json
{
  "inspection": {
    "caches": {
      "protocol": "redis", "mode": "observe",
      "max_batch": 2, "reads_per_second": 100,
      "namespaces": {
        "orders": {"prefix": "ord:", "commands": ["GET", "SET", "MGET", "DEL"]},
        "finance": {"prefix": "fin:", "commands": ["GET", "MGET"]}
      }
    }
  }
}
```

A refusal closes that connection before the rejected request is sent. Earlier commands can already have executed. Review retries, especially for non-idempotent writes. For rollback stop new admissions, restore the previous approved plan and client routes, then verify both allowed and refused work.

## Define the operations

- **Redis** accepts [RESP request arrays](https://redis.io/docs/latest/develop/reference/protocol-spec/) and simple unquoted inline commands, including fragmented and pipelined input. Use non-overlapping UTF-8 byte prefixes and explicit [command lists](../src/dynamic_immunity/control/commands.py). Every key in `MGET`, `MSET`, `DEL` and similar requests must match one namespace. `HMGET` counts fields. Whole-collection reads such as `HGETALL` are exports. Authentication, handshake and liveness messages such as `AUTH`, `HELLO` and `PING` pass to the native service without generating operation credit. Gate mode refuses unregistered commands, including `SCAN`, `KEYS`, scripts, modules and `MULTI/EXEC`. It also refuses `SET GET` because a write grant cannot authorize disclosing the old value. Use nontransactional pipelines only where that preserves application semantics.
- **PostgreSQL** handles [v3.0 and v3.2 startup and query messages](https://www.postgresql.org/docs/current/protocol-message-formats.html), including [Parse, Bind and Execute](https://www.postgresql.org/docs/current/protocol-flow.html). A failed cycle invalidates cached handles. Re-prepare statements if needed. COPY streams, separate cancels and inner TLS or GSS negotiation are unsupported.
- **MySQL** relays the server greeting and authentication. It checks [text queries](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_query.html) and tracks [server-assigned statement IDs](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_stmt_prepare.html). Use Classic 4.1 with single results and EOF delimiters. Extra query attributes, compression, inner TLS upgrades, omitted EOF, cursors and long-data chunks are unsupported.

Use session-only checks or [application integration](databases.md) for clients requiring inner encryption. The inspector does not downgrade encryption. Frames are limited to 1 MiB, Redis arrays to 1,024 arguments and SQL sessions to 256 handles per kind. PostgreSQL backend messages and MySQL response packets also have a 1 MiB limit. A response failure cannot undo a dispatched operation.

For SQL, key `statements` by SHA-256 of the **exact statement bytes sent by the driver**. Generate the IDs for the example prepared statements without a trailing newline.

```bash
printf '%s' 'SELECT amount FROM amounts WHERE id=$1' | immunity onboard statement-id
printf '%s' 'SELECT amount FROM amounts WHERE id=?' | immunity onboard statement-id
```

Whitespace and comments matter. Review driver initialization statements too. The MySQL example includes `SET NAMES 'utf8mb4' COLLATE 'utf8mb4_0900_ai_ci'` and `SET @@session.autocommit = ON`. Assign each reviewed statement a local `resource` alias, a `target` and a conservative `units` cost. Use single-purpose statements and least-privilege accounts. Each prepared execution is checked again. Bound parameter values, returned rows, procedure internals and result contents are outside the decision. Keep row-level permissions in the database.

## Review traffic and apply learned conditions

`max_batch` limits request units. `reads_per_second` aggregates attempted read and export units across all connections of one certificate principal to one service generation. It includes the boundary 100 ms bucket of a sliding second. These example thresholds are for a lab.

The site compares recent reads with up to 60 occupied seconds in the previous five minutes, excluding the current and preceding seconds. After eight occupied seconds it flags a surge above both eight units and four times the median. It also identifies new combinations of operation and resource and changes of six-hour UTC period after eight baseline observations. These changes alone do not grant or deny access.

Gate mode can combine `service.bulk` and `service.anomaly` with independent facts under the existing signed site policy. Central sharing of these findings needs both `--share-attempts` and `"share_findings":true` on that channel. Each fact is sampled at most once per principal and service generation per 30-second bucket.

```bash
umask 077
immunity --home OFFICE control --config office.json command-samples caches --limit 100 > review.json
immunity --home OBSERVER onboard connections --history
```

The site keeps at most 8,192 samples across channels for up to seven days. They contain a pseudonym, operation, alias and usage categories. Keep personal data and infrastructure names out of aliases. Keys, values, authentication arguments, SQL text and bound parameters are excluded. Independently adjudicate the exported cases before adding a `label` of `normal` or `incident`. A forwarded request may still fail native authorization.

Follow [product registration, independent validation, approval and pilot rollout](onboarding.md). The [lab](../scripts/command_lab.py) uses a separate synthetic panel with `/resource` and `/batch` to learn a specific restriction on `service.read`. Run the approved product site in its own home with `onboard watch roles/site.json --port 9192`. Verify `registration.contract` from `onboard status roles/site.json`, substitute the approved digest and add this optional field to the gate channel.

```json
{"adapter":{"system":"cache","contract":"<approved SHA-256>","port":9192,
            "key_env":"DI_COMMAND_CACHE","targets":["service.read"]}}
```

Provision a dedicated shared key as `DI_SITE_CLIENT` on the product site and `DI_COMMAND_CACHE` on the gateway. Requests refused locally do not need a product call. The remaining selected operations require a signed loopback decision. Unavailability, wrong contract, schema drift, stale health or rollback prevent dispatch. No model call occurs on the request path.

## Check coverage

`stream_opened` counts services with backend connections. `stream_command_observers` counts services with actual observations. `stream_command_gates` requires a recent scoped operation decision. Inspect per-service `command_checks` for `seen`, `verified`, `denied`, `unknown`, `invalid_frames`, `adapter_denied` and `adapter_errors`. With `--require-gates` look for `awaiting_commands` when targets are missing and `command_policy_unavailable` when the product decision cannot be verified. A [reference path](connecting-products.md) can combine `"backend":true` with `"targets":["service.access","service.read","service.write"]` to require all three checks and the actual connection. No counter attests a successful business transaction.

## Reproduce the checks

Use the [Unix lab prerequisites](stream-access.md#reproduce-the-trials). Each command can run independently.

```bash
python scripts/command_lab.py --redis /usr/bin/redis-server
python scripts/command_lab.py --postgres-bin "$(pg_config --bindir)" --mysql-base /usr
```

The [recorded run](../benchmarks/results/stream-commands.json) used Redis 7.4.12, PostgreSQL 18.7 and MySQL 8.4.13 on loopback. The directories, data, labels, approvals and soak clock are synthetic. The test compares Redis command statistics and values, grants native SQL update rights and checks unchanged rows from separate administrator connections. Both database clients repeat a prepared read until the configured budget refuses it. Measure throughput and latency under your own workload before rollout.
