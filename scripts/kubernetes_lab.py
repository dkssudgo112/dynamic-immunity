"""Exercise namespace enrollment and admission against a disposable kube-apiserver and etcd.
No kubeconfig, cluster context, external workloads, scheduler or worker nodes are used.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import closing, contextmanager
from http.client import HTTPSConnection
from pathlib import Path
from unittest.mock import patch

from extension_lab import deployment, keys
from infrastructure_lab import environment
from vendor_lab import available_port, running, wait_for

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import admission, discovery, inventory

NS = "managed"
RBAC = "rbac.authorization.k8s.io"
PODS = f"/api/v1/namespaces/{NS}/pods"


def panel(tag):
    rows = []
    for _ in range(4):
        for pinned in (False, True):
            for read_only in (False, True):
                for non_root in (False, True):
                    body = {"pinned": pinned, "readOnly": read_only, "nonRoot": non_root}
                    actor, at = f"{tag}-{len(rows)}", 1700000000 + len(rows)
                    rows.append({"actor": actor, "id": actor, "time": at, "target": "cloud.write",
                                 "label": "normal" if pinned or read_only else "incident",
                                 "event": {"time": at, "actor": actor, "event": "admit", **body},
                                 "request": {"operation": "admitPod", "body": body}})
    return rows


def certificates(root, *, client_dns=None):
    def run(*args):
        subprocess.run(["openssl", *args], cwd=root, capture_output=True, timeout=20, check=True)
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-keyout", "ca.key", "-out", "ca.pem",
        "-subj", "/CN=IsolatedInventoryLab", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
    for name, cn, usage in (("server", "/CN=localhost", "serverAuth"), ("hook", "/CN=localhost", "serverAuth"),
                            ("review", "/CN=review", "clientAuth"),
                            ("fixture", "/CN=fixture/O=system:masters", "clientAuth")):
        opts = "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        # macOS LibreSSL does not add these extensions by default. Keep strict TLS validation enabled.
        opts += "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
        opts += "extendedKeyUsage=" + usage + "\n"
        if usage == "serverAuth":
            opts += "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
        elif name == "review" and client_dns:
            opts += "subjectAltName=DNS:" + client_dns + "\n"
        (root / "options").write_text(opts)
        run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", name + ".key", "-out", name + ".csr",
            "-subj", cn)
        run("x509", "-req", "-in", name + ".csr", "-days", "1", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-extfile", "options", "-out", name + ".pem")
    run("genrsa", "-out", "account.key", "2048")


class Cluster:
    def __init__(self, root, port):
        self.port = port
        self.origin = f"https://127.0.0.1:{port}"
        self.tls = ssl.create_default_context(cafile=str(root / "ca.pem"))
        self.tls.load_cert_chain(root / "fixture.pem", root / "fixture.key")

    def call(self, method, path, body=None):
        with closing(HTTPSConnection("127.0.0.1", self.port, context=self.tls, timeout=6)) as conn:
            conn.request(method, path, canonical(body) if body is not None else None, {"Content-Type": "application/json"})
            with conn.getresponse() as res:
                payload = res.read()
                return res.status, payload

    def create(self, path, body):
        status, _ = self.call("POST", path, body)
        require(status == 201, f"isolated {body['kind']} setup returned {status}")


@contextmanager
def control_plane(root, tools, webhook_port, token):
    store, peer, api = available_port(), available_port(), available_port()
    etcd = root / "database"
    etcd.mkdir()
    client = f"http://127.0.0.1:{store}"
    member = f"http://127.0.0.1:{peer}"
    db = [tools / "etcd", "--name=lab", "--listen-client-urls=" + client, "--advertise-client-urls=" + client,
          "--listen-peer-urls=" + member, "--initial-advertise-peer-urls=" + member,
          "--initial-cluster=lab=" + member, "--data-dir=" + str(etcd / "data")]
    (root / "tokens.csv").write_text(f"{token},reader,reader-id\n")
    (root / "tokens.csv").chmod(0o600)
    (root / "webhook.json").write_bytes(canonical({
        "kind": "Config", "apiVersion": "v1", "users": [{"name": f"127.0.0.1:{webhook_port}",
        "user": {"client-certificate": str(root / "review.pem"), "client-key": str(root / "review.key")}}]}))
    (root / "admission.json").write_bytes(canonical({
        "kind": "AdmissionConfiguration", "apiVersion": "apiserver.config.k8s.io/v1",
        "plugins": [{"name": "ValidatingAdmissionWebhook", "configuration": {
            "kind": "WebhookAdmissionConfiguration", "apiVersion": "apiserver.config.k8s.io/v1",
            "kubeConfigFile": str(root / "webhook.json")}}]}))
    (root / "audit.json").write_bytes(canonical({
        "kind": "Policy", "apiVersion": "audit.k8s.io/v1", "omitStages": ["RequestReceived"],
        "rules": [{"level": "Metadata", "verbs": ["create", "update"], "namespaces": [NS],
                   "resources": [{"group": "", "resources": ["pods"]}]}]}))
    cmd = [tools / "kube-apiserver", "--etcd-servers=" + client, "--bind-address=127.0.0.1",
           "--advertise-address=127.0.0.1", "--endpoint-reconciler-type=none",
           f"--secure-port={api}", "--authorization-mode=RBAC",
           "--token-auth-file=tokens.csv", "--tls-cert-file=server.pem", "--tls-private-key-file=server.key",
           "--client-ca-file=ca.pem", "--service-account-issuer=https://kubernetes.default.svc",
           "--service-account-key-file=account.key", "--service-account-signing-key-file=account.key",
           "--service-cluster-ip-range=10.0.0.0/24", "--admission-control-config-file=admission.json",
           "--audit-policy-file=audit.json", "--audit-log-path=events.jsonl", "--audit-log-mode=blocking"]
    env = environment(root)
    env["GOMAXPROCS"] = "4"
    cluster = Cluster(root, api)
    with running(etcd, db, env), running(root, cmd, env) as server:
        wait_for(server, lambda: cluster.call("GET", "/readyz")[0] == 200)
        yield cluster


def authorize(cluster):
    cluster.create("/api/v1/namespaces", {"kind": "Namespace", "apiVersion": "v1", "metadata": {"name": NS}})
    cluster.create(f"/api/v1/namespaces/{NS}/serviceaccounts",
                   {"kind": "ServiceAccount", "apiVersion": "v1", "metadata": {"name": "default"}})
    route = f"/apis/{RBAC}/v1/namespaces/{NS}/"
    cluster.create(route + "roles", {"kind": "Role", "apiVersion": RBAC + "/v1", "metadata": {"name": "observer"},
                                    "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}]})
    cluster.create(route + "rolebindings", {"kind": "RoleBinding", "apiVersion": RBAC + "/v1",
                                          "metadata": {"name": "observer"},
                                          "subjects": [{"kind": "User", "apiGroup": RBAC, "name": "reader"}],
                                          "roleRef": {"apiGroup": RBAC, "kind": "Role", "name": "observer"}})


def pod(name, pinned):
    image = "registry.invalid/fixture" + ("@sha256:" + "a"*64 if pinned else ":trial")
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"namespace": NS, "name": name},
            "spec": {"automountServiceAccountToken": False, "securityContext": {"runAsNonRoot": True},
                     "containers": [{"name": "fixture", "image": image}]}}


def exercise(root, tools):
    certificates(root)
    spec = admission.specification("lab", "cluster", NS, gate=True)
    with deployment(root, keys(root), "cluster", spec, panel, "DI_MONITOR_KUBE") as (_, gate, worker), admission.server(
            spec, NS, listen="127.0.0.1", port=0, cert=root / "hook.pem", key=root / "hook.key",
            client_ca=root / "ca.pem", client_cert=root / "review.pem", site_port=gate,
            site_key_env="DI_SITE_CLIENT") as hook:
        thread = threading.Thread(target=hook.serve_forever, args=(.02,), daemon=True)
        thread.start()
        try:
            with control_plane(root, tools, hook.server_port, os.environ["DI_PRODUCT_KUBE"]) as cluster:
                authorize(cluster)
                url = f"https://127.0.0.1:{hook.server_port}"
                cfg = admission.configuration(spec, NS, url, root / "ca.pem")
                cluster.create("/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", cfg)
                for _ in range(40):
                    status, reason = cluster.call("POST", PODS + "?dryRun=All", pod("trial", False))
                    if status == 403 and b"registered namespace" in reason:
                        break
                    time.sleep(.25)
                require(status == 403 and b"registered namespace" in reason, f"admission probe returned {status}")
                require(not worker.guard.status()["observations"], "dry-run counted as a check")
                cluster.create(PODS, pod("accepted", True))
                status, reason = cluster.call("POST", PODS, pod("declined", False))
                require(status == 403 and b"registered namespace" in reason)
                require(cluster.call("GET", PODS + "/declined")[0] == 404)
                require(cluster.call("GET", PODS + "/accepted")[0] == 200)
                counters = worker.guard.status()["observations"]
                require(counters["total"] == 2 and counters["denied"] == 1 and counters["drift"] == 0)
                manifest = root / "inventory.json"
                source = {"origin": cluster.origin, "key_env": "DI_PRODUCT_KUBE", "ca": "ca.pem"}
                group = {"id": "apps", "kind": "kubernetes", "namespace": NS, "source": source}
                manifest.write_bytes(canonical({"tenant": "lab", "catalogs": [group]}))
                home = root / "collector"
                observer = Engine(home, config=config.init_home(home))
                try:
                    first = inventory.reconcile(observer, manifest)
                    require(first["listed"] == 1 and first["observing"] == 0, "metadata count")
                    cluster.create(PODS, pod("next", True))
                    second = inventory.reconcile(observer, manifest)
                    require(second["listed"] == 2, "automatic enrollment")
                    group.update(audit="events.jsonl", admission={"node": "office", "system": "cluster",
                                 "contract": discovery.contract(spec)["contract"], "port": gate,
                                 "key_env": "DI_MONITOR_KUBE"})
                    manifest.write_bytes(canonical({"tenant": "lab", "catalogs": [group]}))
                    worker.guard.monitor(panel("site-cases"), {"node": "office", "system": "cluster",
                                         "revision": 1, "at": int(worker.clock()), "ok": True})
                    verified = inventory.reconcile(observer, manifest, require_gates=True)
                    require(verified["recent_gate_checks"] == 2 and verified["stage"] == "connected",
                            "approved audit receipts were not linked")
                    require(verified["catalogs"][0]["admission_refusals"] == 1)
                    later = inventory.reconcile(observer, manifest, require_gates=True)
                    require(later["stages"] == {"idle": 2} and later["recent_gate_checks"] == 2 and
                            not later["catalogs"][0]["admission_refusals"])
                finally:
                    observer.store.close()
                return {"scope": "local kube-apiserver and etcd, no worker nodes, synthetic approval and soak",
                        "registered": [1, 2], "allowed_creates": 2, "rejected_creates": 1, "dry_run_counted": False,
                        "denied_object_absent": True, "mutual_tls": True, "verified_objects": 2, "duplicate_refusals": 0}
        finally:
            hook.shutdown()
            thread.join(timeout=3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory containing kube-apiserver and etcd")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {
            k: secrets.token_hex(32) for k in ("DI_PANEL_KEY", "DI_SITE_CLIENT", "DI_PRODUCT_KUBE", "DI_MONITOR_KUBE")}):
        print(json.dumps(exercise(Path(directory).resolve(), args.directory.resolve(strict=True)),
                         indent=2, sort_keys=True))
