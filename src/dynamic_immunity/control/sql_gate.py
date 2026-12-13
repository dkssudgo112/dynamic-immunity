"""Pre-execution decisions for reviewed SQLAlchemy application paths. No SQL text leaves the process."""
from __future__ import annotations

from pathlib import Path

from ..onboarding import databases, oauth
from .model import Refused, exact, require

DIALECTS = {"postgresql": "postgresql+psycopg", "mysql": "mysql+mysqlconnector"}
TARGETS = ("database.read", "database.write", "database.export")
STATE = "dynamic_immunity_transaction"


class _Checks:
    def __init__(self, client, member, statements, actor):
        require(callable(actor) and isinstance(statements, dict) and 1 <= len(statements) <= 4096)
        require(all(isinstance(sql, str) and sql.strip() and len(sql) <= 65536 and target in TARGETS
                    for sql, target in statements.items()))
        self.client, self.member, self.actor = client, member, actor
        self.statements = dict(statements)

    def _authorize(self, conn, target):
        try:
            require(conn.connection.driver_connection.autocommit is False,
                    "transactional connections are required")
            actor = self.actor()
            require(type(actor) in (str, int) and 0 < len(str(actor)) <= 256 and str(actor).isprintable()
                    and str(actor) == str(actor).strip() and target in TARGETS)
            state = conn.info.setdefault(STATE, {"actor": actor, "write": False})
            require(state["actor"] == actor)
            require(self.client.permits(target, actor=actor, expected_member=self.member) is True)
            state["write"] |= target == "database.write"
            return
        except Exception:  # noqa: BLE001 - an identity provider failure must also abort the transaction
            # Discard the whole transaction, including previously accepted writes, even if the application
            # catches a denial or SQLAlchemy treats a failed commit as an inactive transaction.
            conn.invalidate()
        raise PermissionError("database operation refused by the managed site") from None

    def execute(self, conn, cursor, statement, parameters, context, executemany):
        self._authorize(conn, self.statements.get(statement))

    def commit(self, conn):
        if conn.info.get(STATE, {}).get("write"):
            self._authorize(conn, "database.write")
        self.reset(conn)

    def reset(self, conn):
        if not conn.invalidated:
            conn.info.pop(STATE, None)

    def refuse_two_phase(self, conn, xid):
        conn.invalidate()
        raise PermissionError("two-phase transactions are outside this gate")


def guarded_engine(client, root, connection, statements, actor):
    """Build an application-owned engine before the pool opens. Use only trusted server-side configuration."""
    from sqlalchemy import create_engine, event
    cfg = dict(connection)
    exact(cfg, ("driver", "host", "port", "database", "generation", "ca", "username_env", "key_env"))
    member = databases.member_id(cfg, cfg["database"], cfg.pop("generation"))
    require(oauth.KEY.fullmatch(cfg["username_env"]) and oauth.KEY.fullmatch(cfg["key_env"])
            and cfg["username_env"] != cfg["key_env"])
    cfg["catalog"] = cfg.pop("database")
    root = Path(root).resolve(strict=True)
    checks = _Checks(client, member, statements, actor)

    def connect():
        try:
            return databases._connect(root, cfg, application=True)
        except Exception:  # noqa: BLE001 - never expose a driver error containing credentials
            raise Refused("application database unavailable") from None

    engine = create_engine(DIALECTS[cfg["driver"]] + "://", creator=connect, hide_parameters=True,
                           pool_reset_on_return="rollback")
    event.listen(engine, "before_cursor_execute", checks.execute)
    event.listen(engine, "commit", checks.commit)
    event.listen(engine, "rollback", checks.reset)
    event.listen(engine, "begin_twophase", checks.refuse_two_phase)
    return engine
