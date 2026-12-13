"""Isolated process for the local libvirt binding. No endpoints or credentials come from VM metadata."""
from __future__ import annotations

import hashlib
import json
import sys


def snapshot(binding, prefix):
    conn = binding.openReadOnly("qemu:///system")
    try:
        if conn.getType() != "QEMU":
            raise ValueError("unexpected driver")
        result = []
        domains = conn.listAllDomains(0)
        if len(domains) > 4096:
            raise ValueError("scope too large")
        for domain in domains:
            label = domain.name()
            if not label.startswith(prefix):
                continue
            state, _ = domain.state(0)
            result.append([domain.UUIDString(), hashlib.sha256(label.encode("utf-8")).hexdigest(),
                           state, domain.isPersistent()])
        return result
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        import libvirt

        print(json.dumps(snapshot(libvirt, sys.argv[1]), separators=(",", ":")))
    except ImportError:
        raise SystemExit(3) from None
    except Exception:  # noqa: BLE001 - do not forward any driver error details
        # A driver error could include a VM name, URI or user name.
        raise SystemExit(2) from None
