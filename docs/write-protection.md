# Inspect cache operations on the server and guard writes before commit

[한국어](write-protection.ko.md) · [Session and direct client setup](stream-commands.md) · [Module results](../benchmarks/results/cache-modules.json) · [Five-service trials](../benchmarks/results/stream-commands.json)

| Path | Check | Last opportunity to refuse |
|---|---|---|
| Dedicated Redis or Valkey account | Server module and restricted ACL | Before mutation or releasing the read result |
| Managed or direct cache client | `requests` and `protect_writes` | Before dispatch or sending Redis `EXEC` |
| Managed SQL channel | Explicit transaction and `protect_writes` | While the native transaction is open, before forwarding `COMMIT` |
| Dedicated `Direct` database client | One transaction per call | Before committing the checked result and affected row count |

## Inspect an account on the server

Use the [directory setup](stream-access.md) and the [example plan](stream-command-plan.json). Select `gate` on the pilot cache channel, set the correct protocol and review both `requests` and `responses`. Use the independently verified `stream-config` digest as `REVIEWED_CONFIG`. Only the plan and directory are needed to generate build inputs. No session listener runs on this path.

```bash
umask 077
immunity onboard cache-module bundle/inventory.json caches reports private-build \
  --sha256 "$REVIEWED_CONFIG"
cd private-build
cc -std=c11 -O2 -fPIC -shared -I "$SERVER_INCLUDE" di_guard.c -o di_guard.so
```

Set `SERVER_INCLUDE` to the matching vendor source tree's `src` directory. Replace `-shared` with `-bundle -undefined dynamic_lookup` on macOS. Keep `di_guard.c`, `policy.h`, `account.acl` and the compiled library private. The module runs inside the server process. Review the source, policy, provenance and binary before deployment. The CLI creates no account and contacts no server.

1. In a disposable standalone [Redis](https://redis.io/docs/latest/develop/reference/modules/modules-api-ref/) or [Valkey](https://valkey.io/topics/modules-api-ref/) instance configure `loadmodule /absolute/path/di_guard.so`. Load the module before applying its account ACL.
2. Review the single disabled user in `account.acl`. Use a new principal because `reset` clears existing privileges. Provision credentials separately and enable just that account. Never add raw command grants or broad command categories to it.
3. Read `DI.STATS` as an administrator. Its four integers report automatic routing availability, module successes, rejected inputs or operations and withheld results. ACL refusals can precede the module. Counters reset on restart.
4. When the first value is 1, ordinary `GET`, `MGET`, plain `SET` and single-key `DEL` from this account route through the module. Otherwise use `DI.GET`, `DI.MGET`, `DI.SET` and `DI.DEL`. Raw operations remain denied by the generated ACL. Check unsupported verbs, mixed prefixes, forbidden inputs, multi-value results and an independent account.
5. For rollback stop new logins and close existing sessions for this account. Restore the previous module and ACL together. Keep direct command grants closed.

The unit of deployment is one standalone server and one dedicated account. Read budgets apply across its connections. The module runs local rules only. Generation refuses an external `adapter`. Scripts, transactions and other verbs receive no grants. Use managed sessions for those operations. Cluster failover, replication and managed-service module deployment are outside the standalone trial.

## Review Redis Lua without executing it

```bash
immunity onboard script-review < reviewed.lua
```

The analyzer tracks literal `redis.call` verbs, constant `KEYS` and `ARGV` indices, local aliases and both sides of supported conditionals. The report omits source and argument values. A successful analysis supplies no authority. An approved digest still requires compatible namespace grants, key indices, argument slots and effect type. Write values must come from approved arguments. Dynamic command names, computed keys, loops, arbitrary functions and unsupported syntax produce `unresolved` and exit code 2. Check older scripts against the [grammar](../src/dynamic_immunity/control/lua_review.py) before rollout. Only a body verified on the same connection establishes a cached script handle.

## Preflight cache mutations

Add these fields to an approved `gate` channel. Matching uses case-sensitive UTF-8 bytes.

```json
{
  "requests":{"max_bytes":65536,"deny_contains":["restricted-input"]},
  "responses":{"max_bytes":65536,"max_items":100,"deny_contains":["restricted-output"]},
  "protect_writes":true
}
```

Keys and data arguments are checked at input. Authentication arguments stay out of evidence. The guard refuses changes with uncertain or restricted successful replies. Supported examples include plain Redis `SET`, `MSET` and a reviewed Lua script returning the result of one simple `SET`. A mutable queue may contain plain `SET` and `GET` of previously staged values. A queue depending on existing data is refused before `EXEC`. Memcached checks predictable success replies such as `STORED` or `DELETED`.

[Redis transactions](https://redis.io/docs/latest/develop/using-commands/transactions/) have no general rollback after execution. Preflight checks expected successful replies. Reconcile with the authoritative server after native errors or lost replies, before retrying. Apply the same markers to `requests` if values must also be excluded from storage.

## Keep SQL writes provisional

Set `responses`, `"protect_writes":true` and `"max_affected_rows":1` on a reviewed gate. The last field caps the sum of native affected-row counts per transaction and defaults to `max_batch`. See `policy_for` in the [native trial](../scripts/command_lab.py).

- On the session path register exact hashes for `BEGIN` or `START TRANSACTION`, `COMMIT`, `ROLLBACK` and each approved DML statement as `service.write`. Use simple queries for transaction control. Use `immunity onboard statement-id` to verify the actual bytes. Standalone autocommit mutations, multiple statements, arbitrary DDL and unexpected transaction state are refused.
- PostgreSQL checks [transaction state](https://www.postgresql.org/docs/current/protocol-message-formats.html), the completion count and `RETURNING` rows. Use one extended execution per `Sync` and register the driver's `DEALLOCATE ALL` separately when needed. For MySQL use transactional tables such as InnoDB. The guard checks the OK packet's transaction status and affected rows.
- Withholding results closes the backend before commit, causing the open transaction to roll back. `Direct.query` owns an idle connection for one transaction and rolls it back explicitly on failure. Transaction controls alone cannot earn write coverage.

Audit storage engines and privileges first. Procedures, external trigger side effects, sequences, nontransactional tables and [implicit commits](https://dev.mysql.com/doc/refman/8.4/en/implicit-commit.html) are outside rollback guarantees. A previously committed change or a lost commit acknowledgment requires separate reconciliation.

`command_checks` reports `input_rejected`, `script_rejected`, `preflight_rejected` and `commit_prevented`. The latter counts refusals with provisional changes. Independently check the database to prove rollback.

## Reproduction

Use the [Unix lab prerequisites](stream-commands.md#reproduce-the-checks), a C11 compiler and the matching module headers. Run as a non-root user. All accounts, keys, data and approvals are disposable.

```bash
python scripts/cache_module_lab.py redis --server "$REDIS_SERVER" --include "$REDIS_INCLUDE"
python scripts/cache_module_lab.py valkey --server "$VALKEY_SERVER" --include "$VALKEY_INCLUDE"
python scripts/command_lab.py --postgres-bin "$(pg_config --bindir)" --mysql-base /usr
```

The [module trial](../scripts/cache_module_lab.py) checks request and result denial from an ACL account over a private Unix socket. Redis 7.4.12 and Valkey 9.2.2 supported automatic routing. Redis 7.0.15 required explicit module commands. The SQL trial takes a row lock on an independent connection after denied transactions, compares stored values and verifies a successful commit separately.
