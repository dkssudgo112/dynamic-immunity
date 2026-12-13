"""Offline, explicit grants for direct SQL clients. Runtime credentials can update only the window table."""
from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from ..control import service
from ..control.model import canonical, digest, exact, name, require
from . import databases, fleet, oauth, sources

IDENT = re.compile("[a-z][a-z0-9_]{0,47}")
RESERVED = {"public", "postgres", "root", "mysql", "current_user", "session_user", "current_role", "user"}
PROFILE = "di.database.views.v1"
STATE_COLUMNS = "worker_id, lock_token, from_ms, until_ms, policy_version, level_code"


def _identifier(value):
    require(type(value) is str and IDENT.fullmatch(value), "use lower-case, simple SQL identifiers")
    return value


def _columns(values):
    require(isinstance(values, list) and len(values) <= 64 and len(set(values)) == len(values))
    for value in values:
        _identifier(value)


def _account(account, pg):
    login = _identifier(account["login"])
    require(len(login) <= 32 and login not in RESERVED and not login.startswith("pg_"))
    if not pg:
        host = account["host"]
        require(isinstance(host, str) and 0 < len(host) <= 253 and
                all(databases.HOST.fullmatch(part) for part in host.split(".")), "use an exact MySQL account host")
    return login


def validate(cfg):
    exact(cfg, ("format", "tenant", "client", "database", "member", "rules"))
    client, db, rules = cfg["client"], cfg["database"], cfg["rules"]
    exact(client, ("tenant", "node", "channel", "origin", "cert", "key", "ca"))
    require(cfg["format"] == PROFILE and name(client["tenant"]) == cfg["tenant"])
    name(client["node"])
    name(client["channel"])
    require(oauth.origin(client["origin"]).scheme == "https")
    require([client["cert"], client["key"], client["ca"]] == ["client.pem", "client.key", "site-ca.pem"])
    exact(db, ("driver", "host", "port", "database", "generation", "ca"))
    require(cfg["member"] == databases.member_id(db, db["database"], db["generation"]) and db["ca"] == "database-ca.pem")
    pg = db["driver"] == "postgresql"
    if not pg:
        _identifier(db["database"])
    exact(rules, ("table", "columns", "update", "worker", "accounts"))
    table = _identifier(rules["table"])
    require(not table.startswith("di_") and rules["columns"])
    _columns(rules["columns"])
    _columns(rules["update"])
    require(set(rules["update"]) <= set(rules["columns"]), "only projected columns can be writable")
    worker = rules["worker"]
    fields = ("login",) if pg else ("login", "host")
    exact(worker, (*fields, "username_env", "key_env"))
    require(oauth.KEY.fullmatch(worker["username_env"]) and oauth.KEY.fullmatch(worker["key_env"])
            and worker["key_env"] != worker["username_env"])
    accounts = rules["accounts"]
    require(isinstance(accounts, list) and 1 <= len(accounts) <= 32)
    logins, actors, views = {_account(worker, pg)}, set(), set()
    for account in accounts:
        exact(account, (*fields, "view", "actor"))
        login, actor, view = _account(account, pg), account["actor"], _identifier(account["view"])
        require(type(actor) is str and actor.strip() == actor and actor.isprintable() and 1 <= len(actor) <= 128)
        require(login not in logins and actor not in actors and not view.startswith("window_"))
        require(not views.intersection((view, view + "_edit")), "use distinct account views")
        actors.add(actor)
        logins.add(login)
        views.update((view, view + "_edit"))
    require(len(canonical([a["actor"] for a in accounts])) <= 6500, "split this set of accounts")
    return pg


def window_table(cfg):
    return "di_window_" + digest(cfg)[:24]


def qualified(cfg, identifier):
    if cfg["database"]["driver"] == "postgresql":
        return 'public."' + identifier + '"'
    return '`' + cfg["database"]["database"] + '`.`' + identifier + '`'


def _predicate(pg, login):
    if pg:
        return (f"SESSION_USER = '{login}'",
                "EXTRACT(EPOCH FROM pg_catalog.clock_timestamp()) * 1000",
                ("EXISTS (SELECT 1 FROM pg_catalog.pg_locks AS p WHERE p.pid = g.worker_id "
                 "AND p.locktype = 'advisory' AND p.granted AND p.mode = 'ExclusiveLock' AND p.objsubid = 1 "
                 "AND ((p.classid::bigint << 32) | p.objid::bigint) = g.lock_token)"))
    return (f"CAST(SUBSTRING_INDEX(USER(), '@', 1) AS BINARY) = CAST('{login}' AS BINARY)",
            "UNIX_TIMESTAMP(SYSDATE(6)) * 1000",
            "IS_USED_LOCK(CONCAT('di-window-', g.lock_token)) = g.worker_id")


def statements(cfg):
    """No identifiers come from traffic. Only the fixed templates below can be emitted."""
    pg = validate(cfg)
    rules = cfg["rules"]
    state = qualified(cfg, window_table(cfg))
    table = qualified(cfg, rules["table"])
    create, grants, withdraw = [], [], []
    quote = '"' if pg else '`'

    def columns(names):
        return ", ".join(quote + field + quote for field in names)

    def grant(privileges, relation, user):
        login = user["login"]
        target = f'"{login}"' if pg else f"'{login}'@'{user['host']}'"
        grants.append(f"GRANT {privileges} ON {relation} TO {target}")
        withdraw.append(f"REVOKE {privileges} ON {relation} FROM {target}")

    create.append(f"CREATE TABLE {state} (slot_id INTEGER PRIMARY KEY, worker_id BIGINT NOT NULL DEFAULT 0, "
                  "lock_token BIGINT NOT NULL DEFAULT 0, from_ms BIGINT NOT NULL DEFAULT 0, "
                  "until_ms BIGINT NOT NULL DEFAULT 0, policy_version BIGINT NOT NULL DEFAULT 0, "
                  "level_code SMALLINT NOT NULL DEFAULT 0)" + ("" if pg else " ENGINE=InnoDB"))
    slots = ", ".join(f"({idx})" for idx in range(1, len(rules["accounts"]) + 1))
    create.append(f"INSERT INTO {state} (slot_id) VALUES {slots}")
    grant(f"SELECT, UPDATE ({STATE_COLUMNS})", state, rules["worker"])
    for idx, account in enumerate(rules["accounts"], start=1):
        user, now, alive = _predicate(pg, account["login"])
        for edit in ([False, True] if rules["update"] else [False]):
            view = qualified(cfg, "di_" + account["view"] + ("_edit" if edit else ""))
            definition = (f"CREATE VIEW {view} WITH (security_barrier=true)" if pg else
                          f"CREATE ALGORITHM=MERGE SQL SECURITY DEFINER VIEW {view}")
            create.append(f"{definition} AS SELECT {columns(rules['columns'])} FROM {table} "
                          f"WHERE {user} AND EXISTS (SELECT 1 FROM {state} AS g WHERE g.slot_id = {idx} "
                          f"AND g.level_code >= {2 if edit else 1} AND g.policy_version > 0 "
                          f"AND g.from_ms <= {now} AND {now} < g.until_ms AND g.until_ms - g.from_ms <= 5000 "
                          f"AND {alive})" + (" WITH CASCADED CHECK OPTION" if edit else ""))
            grant("SELECT" + (", UPDATE (" + columns(rules["update"]) + ")" if edit else ""), view, account)
    return create + grants, list(reversed(withdraw))


def probe(cfg, account):
    """Run as the client account itself. A restricted observer cannot see other accounts' MySQL grants."""
    pg = validate(cfg)
    rules = cfg["rules"]
    login = account["login"]
    base, state = rules["table"], window_table(cfg)
    view = "di_" + account["view"]
    allowed = [view, view + "_edit"] if rules["update"] else [view]
    denied = [base, state]
    for other in rules["accounts"]:
        if other != account:
            denied.append("di_" + other["view"])
            if rules["update"]:
                denied.append("di_" + other["view"] + "_edit")
    checks = []
    if pg:
        checks.extend([f"SESSION_USER = '{login}' AND CURRENT_USER = SESSION_USER",
                       ("NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER "
                        "AND (rolsuper OR rolcreaterole OR rolbypassrls))"),
                       ("NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname <> CURRENT_USER "
                        "AND pg_catalog.pg_has_role(oid, 'MEMBER'))"),
                       "NOT pg_catalog.has_schema_privilege('public', 'CREATE')"])
        for rel in denied:
            target = qualified(cfg, rel)
            checks.append(f"NOT pg_catalog.has_any_column_privilege('{target}', 'SELECT, UPDATE, INSERT, REFERENCES')")
            checks.append(f"NOT pg_catalog.has_table_privilege('{target}', 'DELETE, TRUNCATE, TRIGGER')")
        for rel in allowed:
            target = qualified(cfg, rel)
            checks.append(f"pg_catalog.has_table_privilege('{target}', 'SELECT')")
            checks.append(f"NOT pg_catalog.has_table_privilege('{target}', 'DELETE, TRIGGER, SELECT WITH GRANT OPTION')")
            checks.append(f"NOT pg_catalog.has_any_column_privilege('{target}', 'INSERT, REFERENCES, UPDATE WITH GRANT OPTION')")
            for column in rules["columns"]:
                expected = rel != view and column in rules["update"]
                checks.append(f"pg_catalog.has_column_privilege('{target}', '{column}', 'UPDATE') = {expected}")
    else:
        host = account["host"]
        who = f"GRANTEE = CONCAT(CHAR(39), '{login}', CHAR(39), '@', CHAR(39), '{host}', CHAR(39))"
        schema = "TABLE_SCHEMA = DATABASE()"
        checks.extend([f"CURRENT_USER() = '{login}@{host}' AND DATABASE() = '{cfg['database']['database']}'",
                       "CURRENT_ROLE() = 'NONE' AND NOT EXISTS (SELECT 1 FROM information_schema.APPLICABLE_ROLES)",
                       "NOT EXISTS (SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE " + who +
                       " AND (PRIVILEGE_TYPE <> 'USAGE' OR IS_GRANTABLE <> 'NO'))",
                       "NOT EXISTS (SELECT 1 FROM information_schema.SCHEMA_PRIVILEGES WHERE " + who + ")"])
        # Check both positive grants and unexpected extras. A partially visible snapshot cannot pass by being empty.
        names = ", ".join(f"'{rel}'" for rel in allowed)
        table_acl = f"FROM information_schema.TABLE_PRIVILEGES WHERE {who} AND {schema}"
        column_acl = f"FROM information_schema.COLUMN_PRIVILEGES WHERE {who} AND {schema}"
        checks.append(f"(SELECT COUNT(*) {table_acl}) = {len(allowed)}")
        checks.append(f"(SELECT COUNT(*) {table_acl} AND TABLE_NAME IN ({names}) "
                      f"AND PRIVILEGE_TYPE='SELECT' AND IS_GRANTABLE='NO') = {len(allowed)}")
        checks.append(f"(SELECT COUNT(*) {column_acl}) = {len(rules['update'])}")
        if rules["update"]:
            names = ", ".join(f"'{col}'" for col in rules["update"])
            checks.append(f"(SELECT COUNT(*) {column_acl} AND TABLE_NAME='{view}_edit' AND COLUMN_NAME IN ({names}) "
                          f"AND PRIVILEGE_TYPE='UPDATE' AND IS_GRANTABLE='NO') = {len(rules['update'])}")
    return ("SELECT CASE WHEN\n    " + "\n    AND ".join(checks) +
            "\n  THEN 'matched' ELSE 'review' END AS direct_grants;\n").encode("ascii")


def _write(path, data):
    with open(path, "xb", opener=lambda f, flags: os.open(f, flags, 0o600)) as stream:
        stream.write(data)


def _script(queries, pg):
    if pg:
        queries = ["BEGIN", "SET LOCAL search_path = pg_catalog", *queries, "COMMIT"]
    return (";\n".join(queries) + ";\n").encode("utf-8")


def export(profile, rules):
    db = service.read(sources.local(profile, "database.json"))
    client = service.read(sources.local(profile, "client.json"))
    identity = service.read(sources.local(profile, "identity.json"))
    worker = rules["worker"]
    require(len({db.pop("username_env"), db.pop("key_env"), worker["username_env"], worker["key_env"]}) == 4,
            "separate the application and window writer accounts")
    cfg = {"format": PROFILE, "tenant": client["tenant"], "member": identity["member"],
           "client": client, "database": db, "rules": rules}
    ddl, retire = statements(cfg)
    pg = db["driver"] == "postgresql"
    return cfg, _script(ddl, pg), _script(retire, pg)


def prepare(args):
    root = Path(args.profile).resolve(strict=True)
    rules = args.rules if isinstance(args.rules, dict) else service.read(args.rules)
    profiles = [root]
    if args.all:
        profiles = sorted(folder for folder in root.iterdir() if re.fullmatch("db-[0-9a-f]{40}", folder.name))
        require(0 < len(profiles) <= fleet.MAX_ASSETS)
    directory = Path(args.directory)
    directory.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.exists() or directory.is_symlink():
        raise FileExistsError("supply a new private output directory")
    with tempfile.TemporaryDirectory(dir=directory.parent) as temporary:
        output = Path(temporary) / "views"
        output.mkdir(mode=0o700)
        report = _batch(profiles, output, rules, args.all)
        output.rename(directory)
        return report


def _batch(profiles, directory, rules, batch):
    summary = {}
    for profile in profiles:
        require(profile.is_dir() and not profile.is_symlink())
        cfg, install, revoke = export(profile, rules)
        output = directory
        if batch:
            require(profile.name == cfg["member"])
            output = directory / profile.name
            output.mkdir(mode=0o700)
        _write(output / "install.sql", install)
        _write(output / "withdraw.sql", revoke)
        fleet._write(output / "worker.json", cfg)
        for account in rules["accounts"]:
            _write(output / ("check-" + account["view"] + ".sql"), probe(cfg, account))
        summary[cfg["member"]] = digest(cfg)
    if batch:
        fleet._write(directory / "digests.json", summary)
    return {"stage": "prepared", "profiles": len(profiles), "accounts_per_profile": len(rules["accounts"]),
            "digest": digest(summary) if batch else digest(cfg), "active": False}


def prompt(args, ask):
    args.profile = ask("Private database-apps profile directory")
    args.directory = ask("New private SQL output directory")
    args.rules = ask("Existing review plan JSON file (leave blank for guided setup)")
    if args.rules:
        args.all = ask("Use the plan for every exported profile in this directory?", "no").lower() in ("y", "yes")
        return
    args.all = False
    root = Path(args.profile).resolve(strict=True)
    mysql = service.read(sources.local(root, "database.json"))["driver"] == "mysql"
    table = ask("Approved base table")
    columns = ask("Readable columns, separated by spaces").split()
    update = ask("Editable columns, leave blank for read only").split()
    worker = {"login": ask("Dedicated worker database login")}
    if mysql:
        worker["host"] = ask("Worker MySQL account host (exact)")
    worker["username_env"] = ask("Worker username environment variable name", "DI_PRODUCT_SQL_SYNC_USER")
    worker["key_env"] = ask("Worker password environment variable name", "DI_PRODUCT_SQL_SYNC_KEY")
    accounts = []
    while len(accounts) < 32:
        user = {"login": ask("Dedicated client login")}
        if mysql:
            user["host"] = ask("Client MySQL account host (exact)")
        user["actor"] = ask("Verified identity in the trusted audit feed")
        user["view"] = ask("View suffix for this login")
        accounts.append(user)
        if len(accounts) == 32 or ask("Add another client?", "no").lower() not in ("y", "yes"):
            break
    args.rules = {"table": table, "columns": columns, "update": update, "worker": worker, "accounts": accounts}


def register(add):
    views = add("database-views", "draft private SQL views and a policy worker for authorized direct clients",
                "profile", "rules", "directory")
    views.add_argument("--all", action="store_true", help="prepare every exported database profile under this directory")
