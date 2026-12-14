"""Build a private server module and exercise it on an isolated, Unix-socket-only cache."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

from infrastructure_lab import environment
from vendor_lab import running, wait_for

from dynamic_immunity.control.model import require
from dynamic_immunity.onboarding import cache_module


def exercise(root, kind, server, include):
    from redis import Redis, ResponseError

    policy = {"protocol": kind, "mode": "gate", "max_batch": 4, "reads_per_second": 200,
              "namespaces": {"orders": {"prefix": "ord:", "commands": ["GET", "MGET", "SET", "DEL"]},
                             "finance": {"prefix": "fin:", "commands": ["GET", "MGET"]}},
              "requests": {"max_bytes": 4096, "deny_contains": ["forbidden-input"]},
              "responses": {"max_bytes": 4096, "max_items": 4, "deny_contains": ["restricted-output"]}}
    target = root/"native"
    preview = cache_module.prepare(policy, "reports", target)
    require(preview["active"] is False)
    library = root/"guard.so"
    link = ["-bundle", "-undefined", "dynamic_lookup"] if sys.platform == "darwin" else ["-shared"]
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-fPIC", *link, "-I", target,
                    "-isystem", include, target/"di_guard.c", "-o", library], check=True, timeout=45)
    sock = root/"cache.sock"
    key, password = secrets.token_hex(32), secrets.token_hex(32)
    settings = root/"server.conf"
    settings.write_text(f'port 0\nunixsocket "{sock}"\nunixsocketperm 700\nrequirepass {key}\n'
                        f'loadmodule "{library}"\nsave ""\nappendonly no\n')
    with ExitStack() as stack:
        proc = stack.enter_context(running(root, [server, settings], environment(root)))
        wait_for(proc, sock.is_socket)

        def connection(username, credential, protocol=2):
            return stack.enter_context(Redis(unix_socket_path=str(sock), username=username, password=credential,
                                             socket_timeout=3, protocol=protocol))
        admin = connection("default", key)
        acl = (target/"account.acl").read_text().split()
        require(acl[:2] == ["user", "reports"] and "off" in acl)
        admin.execute_command("ACL", "SETUSER", *acl[1:], "on", ">"+password)
        require(admin.set("ord:hidden", "restricted-output") and admin.set("fin:1", "visible"))
        routed, *_ = admin.execute_command("DI.STATS")
        client = connection("reports", password)
        peer = connection("reports", password, protocol=3)
        prefix = "" if routed else "DI."

        def denied(*args):
            try:
                client.execute_command(*args)
            except ResponseError:
                return
            raise AssertionError("protected operation unexpectedly allowed")

        require(client.execute_command(prefix+"SET", "ord:a", "one"))
        require(peer.execute_command(prefix+"GET", "ord:a") == b"one")
        require(client.execute_command(prefix+"MGET", "ord:a", "ord:b") == [b"one", None])
        denied(prefix+"SET", "ord:a", b"forbidden-input\0")
        denied(prefix+"SET", "fin:1", "changed")
        denied(prefix+"GET", "ord:hidden")
        denied(prefix+"MGET", "ord:a", "ord:hidden")
        denied(prefix+"MGET", "ord:a", "fin:1")
        denied("DI.GET", "unassigned")
        denied("INCR", "ord:a")
        if not routed:
            denied("GET", "ord:a")
        require(admin.get("ord:a") == b"one" and admin.get("fin:1") == b"visible")
        require(admin.get("ord:hidden") == b"restricted-output")
        require(client.execute_command(prefix+"DEL", "ord:a") == 1 and admin.get("ord:a") is None)
        _, allowed, blocked, withheld = admin.execute_command("DI.STATS")
        require(allowed == 4 and blocked >= 1 and withheld == 2 and proc.poll() is None)
        return {"server": kind, "transparent_commands": bool(routed), "inspected_successes": allowed,
                "blocked_input_unchanged": True, "responses_withheld": withheld, "other_account_preserved": True,
                "unregistered_command_denied": True, "gateway": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("redis", "valkey"))
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--include", type=Path, required=True)
    opts = parser.parse_args()
    require(os.name == "posix" and os.geteuid() != 0)
    os.umask(0o077)
    # Ubuntu's redis-server links to redis-check-rdb. The executable selects its mode by argv[0].
    server = opts.server.absolute()
    require(server.is_file() and os.access(server, os.X_OK))
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(Path(tmp).resolve(), opts.kind, server,
                                  opts.include.resolve(strict=True)), indent=2, sort_keys=True))
