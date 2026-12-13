"""Namespace-bound Kubernetes admission. Only the API server presents reviews to this TLS endpoint."""
from __future__ import annotations

import base64
import hmac
import re
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..control.model import canonical, digest, name, parse, require, secret
from . import catalogs, kit, oauth, plugins

API = "admission.k8s.io/v1"
LIMIT = 2 * 1024 * 1024
FIELDS = ("pinned", "readOnly", "nonRoot")
POD = {"group": "", "version": "v1", "kind": "Pod"}
RESOURCE = {"group": "", "version": "v1", "resource": "pods"}


def specification(tenant, system, namespace, gate=False):
    require(catalogs.NAMESPACE.fullmatch(namespace))
    manifest = {"format": plugins.FORMAT, "kind": "hook", "id": "pod-" + digest(namespace)[:20],
                "version": "1.0.0", "license": "Apache-2.0",
                "operations": {"admitPod": {"target": "cloud.write"}}}
    return {"tenant": name(tenant), "system": name(system), "mode": "gate" if gate else "observe",
            "targets": ["cloud.write"], "fields": ["/" + f for f in FIELDS],
            "plugin": {"manifest": manifest, "sha256": digest(manifest)}}


def _binding(spec, namespace):
    standard = specification(spec["tenant"], spec["system"], namespace, True)
    require({k: v for k, v in spec.items() if k != "reviewer"} == standard, "wrong namespace or gate contract")
    return kit.manifest(spec)


def _der(path):
    data = Path(path).read_text(encoding="ascii")
    require(data.count("-----BEGIN CERTIFICATE-----") == 1 and "PRIVATE KEY" not in data)
    return ssl.PEM_cert_to_DER_cert(data.strip())


def webhook_id(tenant, system, namespace):
    return "immunity-" + digest([tenant, system, namespace])[:20]


def configuration(spec, namespace, origin, server_ca):
    """Return an inert object. A cluster administrator owns admission configuration and rollout."""
    binding = _binding(spec, namespace)
    require(oauth.origin(origin).scheme == "https", "admission requires HTTPS")
    _der(server_ca)
    ca = base64.b64encode(Path(server_ca).read_bytes()).decode("ascii")
    identifier = webhook_id(binding["tenant"], binding["system"], namespace)
    webhook = {"name": identifier + ".dynamic-immunity.local", "admissionReviewVersions": ["v1"],
               "clientConfig": {"url": origin.rstrip("/") + "/validate/" + binding["contract"], "caBundle": ca},
               "sideEffects": "None", "timeoutSeconds": 3, "failurePolicy": "Fail", "matchPolicy": "Exact",
               "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}},
               "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "resources": ["pods"],
                          "operations": ["CREATE", "UPDATE"], "scope": "Namespaced"}]}
    return {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
            "metadata": {"name": identifier}, "webhooks": [webhook]}


def project(request, namespace):
    """Use only API-server identities and a fixed projection. Never pass pod specifications to the learner."""
    require(request["kind"] == POD and request["resource"] == RESOURCE)
    require(request["operation"] in ("CREATE", "UPDATE") and not request.get("subResource")
            and not request.get("requestSubResource") and request.get("requestResource", RESOURCE) == RESOURCE
            and request.get("requestKind", POD) == POD)
    actor = request["userInfo"]["username"]
    require(isinstance(actor, str) and actor and actor.isprintable() and len(actor) <= 128)
    obj = request["object"]
    require(request["namespace"] == namespace == obj["metadata"]["namespace"])
    require(obj["kind"] == "Pod" and obj["apiVersion"] == "v1")
    spec = obj["spec"]
    require(isinstance(spec["containers"], list) and spec["containers"])
    containers = list(spec["containers"])
    for key in ("initContainers", "ephemeralContainers"):
        if key in spec:
            require(isinstance(spec[key], list))
            containers.extend(spec[key])
    require(len(containers) <= 256)
    pinned = read_only = non_root = True
    default = spec.get("securityContext", {}).get("runAsNonRoot")
    for container in containers:
        image = container["image"]
        require(isinstance(image, str) and image)
        pinned &= bool(re.fullmatch(r"[^@\s]+@sha256:[a-f0-9]{64}", image))
        security = container.get("securityContext", {})
        read_only &= security.get("readOnlyRootFilesystem") is True
        non_root &= security.get("runAsNonRoot", default) is True
    return actor, {"pinned": pinned, "readOnly": read_only, "nonRoot": non_root}


def evaluate(packet, namespace, product):
    require(packet["kind"] == "AdmissionReview" and packet["apiVersion"] == API)
    request = packet["request"]
    uid = request["uid"]
    require(isinstance(uid, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", uid))
    response = {"uid": uid, "allowed": False}
    try:
        actor, projection = project(request, namespace)
        # A dry-run exercises the same policy but must not count as evidence of a live check.
        dry = request.get("dryRun", False)
        require(type(dry) is bool)
        version = product.admit_pod(actor, projection, dry_run=dry)
        response["allowed"] = type(version) is int and version > 0
        if not dry:
            meta = request["object"]["metadata"]
            annotation = {"contract": product.binding["contract"],
                          "result": "pass" if response["allowed"] else "refused"}
            if meta.get("uid"):
                annotation["object"] = digest(meta["uid"])
            if response["allowed"]:
                annotation["revision"] = str(version)
            response["auditAnnotations"] = annotation
    except (ValueError, KeyError, TypeError, AttributeError, OSError):
        pass
    if not response["allowed"]:
        response["status"] = {"code": 403, "message": "Refused by the registered namespace admission guard."}
    return {"apiVersion": API, "kind": "AdmissionReview", "response": response}


def server(spec, namespace, *, listen, port, cert, key, client_ca, client_cert, site_port, site_key_env):
    binding = _binding(spec, namespace)
    require(type(port) is int and 0 <= port <= 65535 and type(site_port) is int and 1 <= site_port <= 65535)
    require(site_key_env.startswith("DI_SITE_"))
    secret(site_key_env)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cert, key)
    tls.load_verify_locations(cafile=client_ca)
    tls.verify_mode = ssl.CERT_REQUIRED
    client = _der(client_cert)
    # The API server has already authenticated and authorized the principal before calling admission.
    product_type = type("AdmissionProduct", (kit.Connector,), {"binding": binding})
    product = product_type(None, gate_env=site_key_env, port=site_port, authorize=lambda *_: True)
    expected_path = "/validate/" + binding["contract"]

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(3)
            self.request = tls.wrap_socket(self.request, server_side=True)
            super().setup()

        def finish(self):
            try:
                super().finish()
            finally:
                self.request.close()

        def log_message(self, *_args):
            pass

        def do_POST(self):
            try:
                require(hmac.compare_digest(client, self.connection.getpeercert(binary_form=True)))
                path, sep, query = self.path.partition("?")
                require(path == expected_path and (not sep or re.fullmatch(r"timeout=[1-9][0-9]{0,5}(?:ms|s)", query)))
                require(self.headers.get_content_type() == "application/json")
                lengths = self.headers.get_all("Content-Length", [])
                require(len(lengths) == 1 and "Transfer-Encoding" not in self.headers and lengths[0].isdecimal())
                size = int(lengths[0])
                require(0 < size <= LIMIT)
                data = self.rfile.read(size)
                require(len(data) == size)
                body = canonical(evaluate(parse(data, LIMIT), namespace, product))
            except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError):
                self.send_error(400, "Invalid review")
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    class Listener(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            # Suppress handshake details and request data.
            pass

    return Listener((listen, port), Handler)
