"""Minimal polkit helper. Runs as polkitd under isolated Python without any app keys or network access."""
import re
import socket
import sys


def check(group, binding, user, uid, permission):
    if not (re.fullmatch(r"[a-z][a-z0-9-]{0,30}", group) and re.fullmatch(r"[0-9a-f]{64}", binding)
            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,62}[$]?", user)
            and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", uid)
            and re.fullmatch(r"[a-z-]{1,32}", permission)):
        return False
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(.7)
        client.connect("/run/di-libvirt-" + group + "/policy.sock")
        client.sendall(f"{binding}\t{user}\t{uid}\t{permission}".encode("ascii"))
        client.shutdown(socket.SHUT_WR)
        return client.recv(1) == b"1"


if __name__ == "__main__":
    try:
        ok = len(sys.argv) == 6 and check(*sys.argv[1:])
    except (ValueError, OSError):
        ok = False
    print("continue" if ok else "deny")
