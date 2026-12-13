# Direct PostgreSQL and MySQL clients

[한국어 가이드](database-views.ko.md) · [Implementation](../src/dynamic_immunity/onboarding/sql_views.py) · [Native client trial](../scripts/database_views_lab.py) · [Measurements](../benchmarks/results/database-views.json)

Expose an approved set of columns to a dedicated database login through native views. The client can be `psql` or `mysql`. A separate worker asks the site for short-lived read and update decisions. The database checks the current time and the worker's session lock when processing the view.

**A restricted SELECT returns zero rows.** Treat an empty result with care. UPDATE may affect zero rows. Already returned data, in-flight statements and commits of earlier writes remain outside this control. Use the [integrated SQLAlchemy path](databases.md) when the application needs a new write decision at commit or a separate export decision.

## Prepare a plan

Complete the [database enrollment](databases.md) through `database-apps`. Recreate older managed site drafts with `fleet-gate-config` to include `sql_views` for SQL channels. Use approved policies for `database.read` and, for editing, `database.write`. Maintain the [signed roster and independent health checks](managed-gates.md).

Run `immunity onboard` and choose option 9 or prepare a local `rules.json`. The example is for PostgreSQL. For MySQL, include an exact `host` field, such as `"host":"127.0.0.1"`, in the worker and every client entry.

```json
{
  "table": "ledger",
  "columns": ["id", "amount"],
  "update": ["amount"],
  "worker": {
    "login": "di_windows",
    "username_env": "DI_PRODUCT_SQL_SYNC_USER",
    "key_env": "DI_PRODUCT_SQL_SYNC_KEY"
  },
  "accounts": [
    {"login":"di_east","view":"east","actor":"operator"},
    {"login":"di_west","view":"west","actor":"other"}
  ]
}
```

Use one base table in PostgreSQL `public` or in the selected MySQL database. Choose at most 64 columns and 32 unique login-to-audit-identity pairs. Use an empty update list for read only. Do not use shared logins. The plan supports simple lowercase identifiers.

```bash
immunity onboard database-views .immunity/sql/apps/DB_MEMBER .immunity/sql/rules.json .immunity/sql/views
# Alternatively prepare all exported profiles in a new directory
immunity onboard database-views .immunity/sql/apps .immunity/sql/rules.json .immunity/sql/batch --all
```

This writes private files offline. Repeat for newly approved members. Retain each reviewed canonical worker digest independently. Batch output lists them in `digests.json`.

## Review and activate

1. Have the DBA review `install.sql` in an isolated environment, including view ownership, default privileges, base-table policies and triggers. Ensure the definer has only the required access and that no view broadens existing authorization. Use dedicated TLS logins without alternate access to base tables or permission to create objects. Install only after approval and verify every statement, especially with MySQL implicit DDL commits.
2. Run each `check-*.sql` as the corresponding client. Investigate `review` or an error before proceeding. A `matched` result covers the metadata checks in that script. Independently verify base-table refusal, alternate paths, other views, routines and group permissions. Repeat whenever privileges change.
3. Supply the correct generation's `client.pem`, private `client.key`, `site-ca.pem`, `database-ca.pem` and the worker-only environment variables beside the reviewed worker configuration. Keep these outside the client environment.
4. Start the worker as shown below. On retirement, stop it, verify the relevant accounts and objects, and have the DBA apply `withdraw.sql` to remove the dedicated grants. This leaves tables and views in place.

```bash
immunity control --config .immunity/sql/views/worker.json database-serve \
  --sha256 REVIEWED_DIGEST --interval 1
```

The runtime worker only reads and updates permission rows. Each window lasts at most five seconds and is capped by certificate, membership and site-health expiry. Detection, evidence transfer and evaluation take additional time. Loss of renewal can interrupt normal work. The worker closes its connection on failure and retries. Review and restart after changing files.

- [PostgreSQL security-barrier views](https://www.postgresql.org/docs/current/sql-createview.html) use the [wall clock](https://www.postgresql.org/docs/current/functions-datetime.html) and the publisher's [advisory lock](https://www.postgresql.org/docs/current/view-pg-locks.html). [MySQL views](https://dev.mysql.com/doc/refman/8.4/en/create-view.html) use [SYSDATE](https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html) and [session lock ownership](https://dev.mysql.com/doc/refman/8.4/en/locking-functions.html). Use UTC sessions and row-based replication on MySQL. The worker rejects `--sysdate-is-now`. Synchronize clocks. A measured DB-to-worker skew of 500 ms or more prevents publication.
- Keep clients and worker on one server with dedicated, pinned sessions. Avoid read replicas and transaction pooling. Prefer short transactions. Long-lived snapshots can see zero rows when their previous permission expires. Each approved reader uses `di_east` or their own assigned view. Updates use `di_east_edit` or the corresponding account-specific view.
- `published` means the worker checked its written permission rows. The next request acknowledges publication. The signed site receipt carries the latest acknowledged plan per database. `onboard connections --history` shows `database_window_reports` with recent reports and `sql_window` with account counts. `database_checked` and `--require-gates` still require application operation receipts. Consult database audit logs for actual queries.

## Reproduce the integration

```bash
python scripts/database_views_lab.py --postgres-bin /path/to/postgresql/bin \
  --mysql-base /path/to/mysql --rounds 301
```

Use the standard [database trial prerequisites](databases.md) and native client executables. The lab provisions only disposable loopback servers, verifies the official clients and open transactions, and checks stored values independently. Approval, pilot timing and risk signals are simulated. [Timings](../benchmarks/results/database-views.json) alternate two warm driver sessions for a single row. They exclude login, policy refresh, network distance and concurrency.

For an additional test, add `--jdbc JAR_DIRECTORY` with JDK 21, [PostgreSQL JDBC](https://jdbc.postgresql.org/documentation/ssl/) 42.7.15 and [MySQL Connector/J](https://dev.mysql.com/doc/connector-j/en/connector-j-connp-props-security.html) 26.10.0. See the [CI workflow](../.github/workflows/ci.yml) for the artifact paths. The fixture verifies the driver digests before launching an independent [Java client](../scripts/DatabaseViewClient.java). Two TLS connections reuse prepared statements while permissions change and expire. The timing table uses separate driver sessions.
