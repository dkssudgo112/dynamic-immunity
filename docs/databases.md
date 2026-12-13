# PostgreSQL and MySQL enrollment

[한국어 운영 절차와 코드](databases.ko.md) · [Trial](../scripts/database_lab.py) · [Measurements](../benchmarks/results/database-lab.json) · [Managed sites](managed-gates.md) · [Direct SQL clients](database-views.md)

Choose **8** in `immunity onboard` or prepare a private file using the CLI. Place the approved database CA beside it. Set the named environment variables under the observer identity. Keep all generated files private.

```bash
python -m pip install '.[databases]'
mkdir -p .immunity/sql
immunity onboard database-config office orders .immunity/sql/observe.json \
  --driver postgresql --host pg.example.invalid --catalog control --prefix orders_ \
  --ca database-ca.pem --username-env DI_PRODUCT_DB_READER --key-env DI_PRODUCT_DB_PASSWORD \
  --activity --notify-above 1000
immunity onboard database-check .immunity/sql/observe.json
immunity --home .immunity/observer onboard connect .immunity/sql/observe.json --interval 10
# In another terminal
immunity --home .immunity/observer onboard connections --history
```

Use `--driver mysql` for MySQL. Default ports are 5432 and 3306. Use `--port` to override. Only the configured server and catalog receive connections. Both drivers require TLS and server identity verification. Use a dedicated read-only user. Supply no ambient PostgreSQL service, host address, certificate or passfile overrides.

| Evidence | Source and meaning |
|---|---|
| `database_listed` | A [PostgreSQL database](https://www.postgresql.org/docs/current/catalog-pg-database.html) with CONNECT or a [visible MySQL schema](https://dev.mysql.com/doc/refman/8.4/en/information-schema-schemata-table.html) matches the literal prefix. System databases and the catalog are excluded. Without further evidence `connect` returns `attention` and exit code 2. |
| `database_metrics` | With `--activity` read [PostgreSQL pg_stat_database](https://www.postgresql.org/docs/current/monitoring-stats.html) or [MySQL table I/O](https://dev.mysql.com/doc/refman/8.4/en/performance-schema-table-wait-summary-tables.html) counters. PostgreSQL needs `track_counts`. MySQL needs SELECT on `performance_schema.table_io_waits_summary_by_table` and `performance_schema.setup_instruments`. |
| `database_feeds` | The separate audit configuration below has a current grant and a fresh feed heartbeat. |
| `database_checked` | A recent site receipt confirms actual checks. Inspect `systems[].gate.targets` for operations covered. Verify outcomes in the product. |

Count PostgreSQL tuples returned plus inserts, updates and deletes, or MySQL fetches plus writes. After eight intervals, `--notify-above` enables [notifications](channels.md) when the combined rate reaches that floor and exceeds four times the previous median over at most 31 intervals. The default 0 disables notices. Counter decreases and long gaps reset the baseline. Use a fresh group for MySQL name reuse. Unsigned statistics cannot label actors or restrict work. History contains 256 recent summaries and 90 UTC days of counts summed over polls.

## Connect trusted audit data

Keep application users out of the two protected relations below. Use the PostgreSQL `public` schema or the configured MySQL catalog. The DBA can provide tables or equivalent views. Dynamic Immunity only reads them.

- `di_directory(db_name, generation, refreshed_at, object_id)` contains one row per approved database. Issue a unique 32-character lowercase hexadecimal generation for each creation. Use the PostgreSQL database OID or 0 for MySQL. Remove the grant and verify site refusal **before** retirement. MySQL requires the provisioner to rotate the generation for same-name replacements.
- `di_events(db_name, generation, event_id, event_code, occurred_at, actor_id)` uses unique event IDs, reviewed codes and the authenticated application ID. Omit SQL and parameter values. Publish UTC Unix seconds. Advance `refreshed_at` only after successful audit collection up to that instant. Keep both projections consistent.
- Use up to 4,096 databases per catalog, 8,192 selected events per 300 seconds and 512 events per database. Default maximum heartbeat age is 120 seconds. Untrusted, expired and failed sources cannot join the next signed membership list. Partition larger scopes. Use unique catalog IDs for separate metrics and signed evidence.

```bash
immunity onboard database-config office orders .immunity/sql/managed.json \
  --driver postgresql --host pg.example.invalid --catalog control --prefix orders_ \
  --ca database-ca.pem --username-env DI_PRODUCT_DB_READER --key-env DI_PRODUCT_DB_PASSWORD \
  --zone storage --channel databases --map export_review=database.bulk
immunity onboard database-check .immunity/sql/managed.json
immunity onboard fleet-config .immunity/sql/managed.json .immunity/sql/collector.json \
  --site office=databases --guard office
```

Replace the sample mapping with reviewed event meanings. Add `"forward":"collector.json"` at the top level of `managed.json`. Follow the [site procedure](managed-gates.md) for independent signals, key provisioning, test cases, approval and signed rollout. Configure appropriate `database.read`, `database.write` and `database.export` targets. The roster expires within 30 seconds.

```bash
immunity onboard database-apps .immunity/sql/managed.json orders .immunity/sql/apps \
  --node office --endpoint https://gate.example.invalid:9443 --dns-suffix apps.example.invalid \
  --username-env DI_PRODUCT_APP_LOGIN --key-env DI_PRODUCT_APP_PASSWORD
immunity --home .immunity/guard-observer onboard connect .immunity/sql/managed.json \
  --interval 10 --require-gates
```

The export creates one private directory per currently approved database generation. Repeat into a new directory for new members. Issue a workload certificate with the single DNS SAN in `identity.json`. Deliver each application's own directory with `client.pem`, owner-only `client.key`, `site-ca.pem` and `database-ca.pem`. Keep reader credentials, site secrets and signing keys separate.

## Protect application transactions

Use the [Python example](databases.ko.md#3-현장-검사와-앱-연결) and [SQLAlchemy execution events](https://docs.sqlalchemy.org/en/20/core/events.html). Pass `Client.sqlalchemy` a private folder, its database settings, a server-owned mapping of exact driver SQL strings to operations and a callable returning the current authenticated actor. Retain all product permissions. Bind values separately. Never let request input select a statement, identity or role.

Each execution call including a batch gets a new decision. Write transactions also require a fresh decision at commit. A denial, identity change or unknown statement discards the connection. Use transactional tables and regular transactions. Exclude DDL, implicit commits, procedures, autocommit and two-phase transactions. Independent clients, raw DBAPI calls, prior results and other engines require separate controls. Loss of the site can block legitimate business operations. Test and stage deployment accordingly.

Run `python scripts/database_lab.py --postgres-bin /path/to/postgresql/bin --mysql-base /path/to/mysql --rounds 201` as an unprivileged user with a short temporary directory, OpenSSH and OpenSSL. The trial starts both servers in private directories, uses real TLS and signed decisions, simulates risk facts and approvals, and checks durable data with a separate connection. [Recorded timings](../benchmarks/results/database-lab.json) include the pooled one-row read, site check and commit under serial loopback load.
