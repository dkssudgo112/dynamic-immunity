"""Synthetic publisher and verifier. No inventory lookup, credential, or network outside the sandbox."""
from __future__ import annotations

from pathlib import Path
import time

from ..control.model import canonical, parse, secret, require
from ..feeds import attestation
from . import response, virtual_patch

WITNESS = "DI_WATCH_WITNESS"


def create(directory, mode, target, *, grouped=False):
    require(secret(WITNESS) != secret(virtual_patch.HEALTH), "set separate health and verification keys")
    home = Path(directory).resolve()
    result = virtual_patch.create(home, mode, target, grouped=grouped)
    path = home / "config.json"
    settings = parse(path.read_bytes())
    spec = settings["updates"][response.PLAN]["response"]
    plan = settings["virtual_patches"][virtual_patch.NAME]
    snapshot = home / "independent.json"
    spec.update(automatic="prepare", witness=dict(file=str(snapshot), key_env=WITNESS))
    plan.update(advisory="auto", author="auto", automatic=True)
    for group in ("training", "validation"):
        plan[group].pop("sha256")
    settings["advisory_watch"] = dict(sources=dict(bulletin=dict(file=str(home / "news.txt"))))
    path.write_bytes(canonical(settings))
    now = int(time.time())
    report = dict(update=response.PLAN, service=response.PLAN, ecosystem="PyPI", package=response.PACKAGE,
                  version="1.0.0", runtime_sha256=spec["baseline"]["sha256"],
                  issued=now, expires=now+3600, serial=1, protections={},
                  advisories=[dict(id=response.CVE, fixed=["1.0.1"])],
                  release=dict(version="1.0.1", sha256=spec["candidate"]["sha256"]))
    panels = [(virtual_patch.NAME, plan["training"]["file"], plan["validation"]["file"])]
    snapshot.write_bytes(canonical(attestation.attest(WITNESS, report, panels)))
    return dict(result, witness_env=WITNESS, state="not_checked")
