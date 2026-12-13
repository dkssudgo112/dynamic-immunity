"""Velero's release CRDs and synthetic controller states in an isolated Kubernetes API server."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from infrastructure_lab import environment
from kubernetes_lab import NS, RBAC, certificates, control_plane
from vendor_lab import available_port

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import inventory, velero

RESOURCES = ["schedules", "backups", "restores"]
PREFIX = f"/apis/{velero.GROUP}/namespaces/{NS}/"


def setup(root, cluster, executable):
    output = subprocess.run([str(executable), "install", "--dry-run", "--crds-only", "-o", "json"],
                            env=environment(root), cwd=root, capture_output=True, check=True, timeout=30)
    for crd in json.loads(output.stdout)["items"]:
        if crd["metadata"]["name"] in {r + ".velero.io" for r in RESOURCES}:
            cluster.create("/apis/apiextensions.k8s.io/v1/customresourcedefinitions", crd)
    cluster.create("/api/v1/namespaces", {"kind": "Namespace", "apiVersion": "v1", "metadata": {"name": NS}})
    route = f"/apis/{RBAC}/v1/namespaces/{NS}/"
    cluster.create(route + "roles", {"kind": "Role", "apiVersion": RBAC + "/v1", "metadata": {"name": "backup"},
                                    "rules": [{"apiGroups": ["velero.io"], "resources": RESOURCES, "verbs": ["list"]}]})
    cluster.create(route + "rolebindings", {"kind": "RoleBinding", "apiVersion": RBAC + "/v1",
                                          "metadata": {"name": "backup"},
                                          "subjects": [{"kind": "User", "apiGroup": RBAC, "name": "reader"}],
                                          "roleRef": {"apiGroup": RBAC, "kind": "Role", "name": "backup"}})
    for _ in range(60):
        if all(cluster.call("GET", PREFIX + name)[0] == 200 for name in RESOURCES):
            return
        time.sleep(.25)
    raise RuntimeError("Velero schemas unavailable")


def exercise(root, tools, executable):
    certificates(root)
    token = secrets.token_hex(32)
    with control_plane(root, tools, available_port(), token) as cluster, patch.dict(os.environ, DI_PRODUCT_DR=token):
        setup(root, cluster, executable)
        source = {"origin": cluster.origin, "key_env": "DI_PRODUCT_DR", "ca": "ca.pem"}
        catalogs = [{"id": label, "kind": kind, "source": source, "namespace": NS, "max_age": 3600}
                    for label, kind in (("jobs", "velero"), ("dr", "velero-restores"))]
        manifest = root / "inventory.json"
        manifest.write_bytes(canonical({"tenant": "lab", "catalogs": catalogs}))
        home = root / "observer"
        watcher = Engine(home, config=config.init_home(home))

        def create(kind, label, spec, phase, source_name=None):
            meta = {"namespace": NS, "name": label}
            if source_name:
                meta["labels"] = {velero.LABEL: source_name}
            status = {"phase": phase}
            if phase == "Completed":
                status["completionTimestamp"] = datetime.fromtimestamp(time.time() + 1, timezone.utc).isoformat()
                if kind == "Backup":
                    status["expiration"] = datetime.fromtimestamp(time.time() + 3600, timezone.utc).isoformat()
            cluster.create(PREFIX + kind.lower() + "s", {"apiVersion": velero.GROUP, "kind": kind, "spec": spec,
                                                        "metadata": meta, "status": status})
        try:
            for label in ("nightly", "archive"):
                create("Schedule", label, {"schedule": "0 3 * * *", "template": {}}, "Enabled")
            first = inventory.reconcile(watcher, manifest)
            require(first["stages"] == {"snapshot_missing": 2}, "a schedule is not a successful backup")
            create("Backup", "archive-1", {}, "PartiallyFailed", "archive")
            create("Backup", "nightly-1", {}, "Completed", "nightly")
            create("Restore", "rehearsal", {"backupName": "nightly-1"}, "Completed")
            create("Restore", "rehearsal-error", {"backupName": "nightly-1"}, "Failed")
            second = inventory.reconcile(watcher, manifest)
            require(second["stages"] == {"observing": 2, "restore_failed": 1, "backup_failed": 1})
            time.sleep(1.1)
            create("Backup", "archive-2", {}, "Completed", "archive")
            final = inventory.reconcile(watcher, manifest)
            require(final["catalog_metrics"] == 3 and final["restore_job_failures"] == 1)
            require("nightly" not in json.dumps(final) and token not in json.dumps(final))
            return {"api": velero.GROUP, "namespace_grant": "list", "controller": "synthetic",
                    "before": first["stages"], "mixed": second["stages"], "next": final["stages"]}
        finally:
            watcher.store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("envtest", type=Path)
    parser.add_argument("velero", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        result = exercise(Path(directory).resolve(), args.envtest.resolve(strict=True), args.velero.resolve(strict=True))
        print(json.dumps(result, sort_keys=True, indent=2))
