# Inspect cache operations, SQL executions and results

[한국어](stream-commands.ko.md) · [Session enrollment](stream-access.md) · [Example plan](stream-command-plan.json) · [Measured checks](../benchmarks/results/stream-commands.json)

Option 13 inspects requests and results inside new connections routed through the session gateway. For existing native routes see [without a session gateway](#without-a-session-gateway). HAProxy and Envoy TCP admission alone leave individual commands outside this check.

```text
Application → private socket → stream-agent → mutual TLS → fleet-serve → private socket or mutual TLS → service
                                                              ├─ certificate and live directory
                                                              ├─ command contract, limits and site policy
                                                              └─ optional signed product decision
```

Treat the gateway as a trusted protocol endpoint. Credentials and application data pass through its memory. Restrict access and keep native authentication and authorization in force. Avoid socket authentication that grants the gateway account's privileges to every client.

For a server-side cache account, script analysis and provisional database writes, follow [write protection](write-protection.md).

## Start with one channel

1. Copy the [observation plan](stream-command-plan.json) into a private pilot directory as `plan.json`. It uses the channels, roles and directory in the [session guide](stream-access.md). For a Redis-only trial keep the `caches` channel and `cache-tier` role. For an existing plan add only the desired entries to its top-level `inspection` object.
2. Run `stream-config` and `stream-check` as in the guide. Review the resulting digest, protocol, mode and targets. Start the observer, signed site and account agent. Point the application at `$SOCKETS/cache.sock` with native credentials and drain existing connection pools. Verify the route before restricting direct access.
3. `observe` forwards supported requests and records `would_deny`. Unsupported transports and framing failures close the session even in observation. Channels omitted from `inspection` keep session-only checks.
4. After review change the chosen channel to `gate`. Include `service.access` and every declared operation in both the site configuration and the approved release. The excerpt below adds `service.read` and `service.write`. The full plan also needs `service.admin` for scripts. Regenerate the configuration in a new directory, verify the changed digest, update the site and agent profiles and restart the affected workers.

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

- **Memcached** uses `protocol` set to `memcached`. Select `GET`, `GETS`, `SET`, `ADD`, `REPLACE`, `CAS`, `DELETE`, `TOUCH`, `INCR` or `DECR` in the [basic text protocol](https://docs.memcached.org/protocols/basic/). Use a protected backend such as a private socket. Binary commands, meta operations and `noreply` are unsupported.
- **Redis and Valkey** accept [RESP request arrays](https://redis.io/docs/latest/develop/reference/protocol-spec/) and simple unquoted inline commands, including fragmented and pipelined input. Use non-overlapping UTF-8 byte prefixes and explicit [command lists](../src/dynamic_immunity/control/commands.py). Every key in `MGET`, `MSET`, `DEL` and similar requests must match one namespace. `HMGET` counts fields. Whole-collection reads such as `HGETALL` are exports. Authentication, handshake and liveness messages such as `AUTH`, `HELLO` and `PING` pass to the native service without generating operation credit. Gate mode refuses unregistered commands, including `SCAN`, `KEYS`, modules and unapproved scripts. It also refuses `SET GET` because a write grant cannot authorize disclosing the old value.
- **PostgreSQL** handles [v3.0 and v3.2 startup and query messages](https://www.postgresql.org/docs/current/protocol-message-formats.html), including [Parse, Bind and Execute](https://www.postgresql.org/docs/current/protocol-flow.html). A failed cycle invalidates cached handles. Re-prepare statements if needed. COPY streams, separate cancels and inner TLS or GSS negotiation are unsupported.
- **MySQL** relays the server greeting and authentication. It checks [text queries](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_query.html) and tracks [server-assigned statement IDs](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_stmt_prepare.html). Use Classic 4.1 with single results and EOF delimiters. Extra query attributes, compression, inner TLS upgrades, omitted EOF, cursors and long-data chunks are unsupported.

Use session-only checks or [application integration](databases.md) for clients requiring inner encryption. The inspector does not downgrade encryption. Frames are limited to 1 MiB, Redis arrays to 1,024 arguments and SQL sessions to 256 handles per kind. PostgreSQL backend messages and MySQL response packets also have a 1 MiB limit. A response failure cannot undo a dispatched operation.

For SQL, key `statements` by SHA-256 of the **exact statement bytes sent by the driver**. Generate the IDs for the example prepared statements without a trailing newline.

```bash
printf '%s' 'SELECT amount FROM amounts WHERE id=$1' | immunity onboard statement-id
printf '%s' 'SELECT amount FROM amounts WHERE id=?' | immunity onboard statement-id
```

Whitespace and comments matter. Review driver initialization statements too. The MySQL example includes `SET NAMES 'utf8mb4' COLLATE 'utf8mb4_0900_ai_ci'` and `SET @@session.autocommit = ON`. Assign each reviewed statement a local `resource` alias, a `target` and a conservative `units` cost. Use single-purpose statements and least-privilege accounts. Each prepared execution is checked again. Keep row-level permissions in the database.

### Lua and transactions

For `redis` and `valkey`, review the [Lua body](https://redis.io/docs/latest/commands/eval/) and index `scripts` by its exact SHA-256. Specify a namespace, key count, target and ordered `ARGV` rules. The [example plan](stream-command-plan.json) admits the following read-only body.

```bash
printf '%s' "return redis.call('GET',KEYS[1])" | immunity onboard script-id
```

Use `EVAL_RO` for reads and exports and `EVAL` for writes. Enabling scripts adds `service.admin` for `SCRIPT LOAD`. The SHA-1 for [EVALSHA](https://redis.io/docs/latest/commands/evalsha/) and its read-only variant is a native handle. First load or execute the reviewed body on that connection. Reestablish the binding on reconnect. Review that the script uses only declared keys and retain native ACLs. Run `immunity onboard script-review` on the original source. Gate mode now rejects unresolved behavior even for previously registered bodies. Validate your existing scripts before upgrading.

Set `max_transaction` between 1 and 128 to allow [MULTI, EXEC and DISCARD](https://redis.io/docs/latest/develop/using-commands/transactions/). Add `WATCH` to the command list if needed. The queue must fit one namespace, the configured command count, aggregate `max_batch` and 1 MiB. The gateway verifies native queue acknowledgments and checks every operation just before `EXEC`. If a decision fails it closes without sending `EXEC`. Completed transactions cannot be undone.

### Parameter and response checks

Add `parameters` to a statement digest to enforce its exact arity and ordered predicates. PostgreSQL Bind supports text and explicitly typed binary integers. MySQL [COM_STMT_EXECUTE](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_stmt_execute.html) supports integers, strings, bytes, NULL and same-handle type reuse. Unsupported encodings and truncated frames close the connection. Existing entries without predicates retain statement-only checks.

```json
{"target":"service.read","resource":"amounts","units":1,
 "parameters":[{"kind":"integer","min":1,"max":10000}]}
```

Use `max_bytes` with `text` or `bytes` and optionally specify a `prefix`. `nullable` defaults to `false`. Lua arguments use the same rules. SQL literals, stored procedure internals and database type conversions are outside this check.

Enable bounded withholding on a channel with this option.

```json
{"responses":{"max_bytes":65536,"max_items":100,"deny_contains":["restricted-sample"]}}
```

The gateway counts SQL rows, RESP scalar values or Memcached values. It scans buffered data frames for case-sensitive UTF-8 byte sequences. Framing bytes can contribute to the budget. No row is released until the result passes, even when a later row matches. SQL column metadata may arrive first. This does not decode encrypted, compressed or transformed values. PostgreSQL partial portal execution is unsupported with response inspection. The hard limits of 1 MiB and 16,384 items apply in observation too.

### Without a session gateway

Use an existing authenticated administrative CLI to obtain [server command statistics](https://redis.io/docs/latest/commands/info/) and preview a new [Redis ACL](https://redis.io/docs/latest/commands/acl-setuser/) or [Valkey ACL](https://valkey.io/commands/acl-setuser/). Keep credentials off the command line. Use the reviewed `stream-config` digest.

```bash
redis-cli --raw INFO commandstats | immunity onboard cache-stats bundle/inventory.json caches --sha256 "$REVIEWED_CONFIG"
immunity onboard cache-acl bundle/inventory.json caches reports --sha256 "$REVIEWED_CONFIG"
```

`cache-stats` compares cumulative server totals to the plan. It cannot attribute calls to users or keys and claims zero verified operations. `cache-acl` prints an inactive user draft for a `gate` channel. It never changes a server. Use a fresh account and provision authentication separately. Applying `reset` to an existing account clears its permissions. Only literal prefix and command grants are projected. Scripts, transactions, rate limits, batch limits and reply policies are excluded.

If you own the application, wrap its dedicated native client with [Direct](../src/dynamic_immunity/control/direct.py). Supply one reviewed `gate` channel including `responses`.

```python
from dynamic_immunity.control.direct import Direct

cache = Direct(native_client, policy, tenant="office", actor="reports")
value = cache.command("GET", "ord:101")
```

- Use a byte-preserving redis-py compatible client or pymemcache. The latter supports `GET`, `SET` and `DELETE` here. Use the session path for transactions or cached script handles.
- With psycopg or MySQL Connector/Python use an idle, dedicated connection with autocommit disabled. For `Direct.query("SELECT amount FROM amounts WHERE id=%s", (1,))` register the digest of the **application template with its literal `%s`** and ordered parameter rules. A call owns one transaction, commits after checking results and rolls back on failure. Use only transactional, single-purpose statements.
- Keep one instance per principal and service. The rate budget is per instance and result items count individual scalar values. Selected `adapter` targets also require a signed decision. `status()` is local application evidence. Other clients and calls made directly on the original driver remain outside the wrapper.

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

`parameter_checks` and `parameter_rejected` count value checks and violations. `transaction_rejected` counts command-count, namespace and aggregate budget violations. `response_checks`, `response_matches` and `response_denied` distinguish a checked result, a policy match and withheld data. Withholding a result cannot cancel a completed native write.

Enable [write protection](write-protection.md) explicitly to reject uncertain cache changes and require a verified transaction for database writes.

## Reproduce the checks

Use the [Unix lab prerequisites](stream-access.md#reproduce-the-trials). Each command can run independently. For the cache driver checks install the lab-only dependencies from [cache-ci.txt](../.github/cache-ci.txt) on Python 3.14. Use a TLS-enabled Valkey build.

```bash
python scripts/command_lab.py --redis /usr/bin/redis-server --valkey "$VALKEY_SERVER" --redis-driver
python scripts/command_lab.py --memcached /usr/bin/memcached --memcached-driver
python scripts/command_lab.py --postgres-bin "$(pg_config --bindir)" --mysql-base /usr
```

The [recorded run](../benchmarks/results/stream-commands.json) used Redis 7.4.12, Valkey 9.2.2, Memcached 1.6.47, PostgreSQL 18.7 and MySQL 8.4.13 using loopback and private sockets. The directories, data, labels, approvals and soak clock are synthetic. The test compares Redis command statistics and values, grants native SQL update rights and checks unchanged rows from separate administrator connections. Both database clients repeat a prepared read until the configured budget refuses it. Measure throughput and latency under your own workload before rollout.
