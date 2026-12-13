"""Native Envoy v3 external authorization at a managed site. Never forward headers, paths or bodies."""
from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from urllib.parse import unquote_to_bytes

from ..onboarding import catalogs, oauth, receiver, sources
from . import adapters, guest_feedback, stream
from .model import Refused, exact, mac, require, secret

TARGET = "service.access"
SAMPLE_SECONDS = 30


def setup(store):
    store._run("CREATE TABLE IF NOT EXISTS mesh_samples(mark TEXT PRIMARY KEY, bucket INTEGER NOT NULL)")
    store._run("CREATE INDEX IF NOT EXISTS mesh_sample_date ON mesh_samples(bucket)")


def dependency():
    try:
        import grpc
        from cryptography import x509  # noqa: F401 - check the optional dependency before binding

        from . import envoy_wire
        api = envoy_wire.api()
    except ImportError:
        raise Refused("install dynamic-immunity[mesh] on the policy site") from None
    return grpc, api


def certificate(raw, *, proxy=False):
    """TLS chains are verified at their respective endpoints. Require exactly one unambiguous SAN."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    require(0 < len(raw) <= 16384 and raw.count(b"-----BEGIN CERTIFICATE-----") == 1)
    cert = x509.load_pem_x509_certificate(raw)
    require(cert.not_valid_before_utc.timestamp() <= time.time() < cert.not_valid_after_utc.timestamp())
    identity, = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    require(isinstance(identity, x509.DNSName) or
            (not proxy and isinstance(identity, x509.UniformResourceIdentifier)))
    return identity.value, cert.fingerprint(hashes.SHA256()).hex()


def project(attributes, policy):
    # Envoy supplies the verified TLS principal, unlike a forged XFCC or client identity header.
    peer = attributes.source
    require(0 < len(peer.certificate) <= 24576)
    actor, _ = certificate(unquote_to_bytes(peer.certificate))
    require(actor == peer.principal and len(actor) <= 256)
    verify_actor(actor, policy["clients"])
    service = attributes.tls_session.sni
    suffix = "." + policy["service_suffix"]
    require(receiver.DNS.fullmatch(service) and service.endswith(suffix))
    principal = attributes.destination.principal
    require(principal == ("*"+suffix if policy["dynamic"] else service), "ambiguous service identity")
    member = service.removesuffix(suffix)
    require(catalogs.NAMESPACE.fullmatch(member))
    mode = "tcp"
    if attributes.request.HasField("http"):
        mode = "http"
        http = attributes.request.http
        host, sep, port = http.host.partition(":")
        require(host == service and (not sep or (re.fullmatch("[0-9]{1,5}", port) and 1 <= int(port) <= 65535)))
        require(http.method and http.method != "CONNECT" and not http.body and not http.raw_body)
    return {"member": member, "actor": actor, "mode": mode}


def verify_actor(actor, clients):
    require(len(actor) <= 256)
    if clients.startswith("spiffe://"):
        require(actor.startswith(clients) and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,62}", actor[len(clients):]))
    else:
        require(receiver.DNS.fullmatch(actor) and actor.endswith("."+clients)
                and catalogs.NAMESPACE.fullmatch(actor.removesuffix("."+clients)))


def authorize(gate, request, fingerprint):
    """Caller holds the health-checked transaction. The directory selects the channel, never the peer."""
    exact(request, ("member", "actor", "mode", "ref"))
    route = gate.gateways[fingerprint]
    policy = route["gateway"]
    key = catalogs.identifier(gate.tenant, route["catalog"], [request["member"]])
    channel, ref, since, until = gate.current["members"][key]
    site = gate.site
    now = site.clock()
    require(since <= now < until and TARGET in site.active["targets"])
    require(request["ref"] == (ref if policy["dynamic"] else None), "stale or unbound Envoy route")
    require(policy["modes"][channel] == request["mode"] and gate.opts["routes"][channel]["gateway"] == policy)
    return record_attempt(gate, policy, channel, ref, request["actor"], product="mesh")


def record_attempt(gate, policy, channel, ref, actor, *, product):
    sample(gate, channel, ref, actor, share=policy["share_attempts"], product=product)
    return gate._record(channel, ref, TARGET, {"actor": actor, "session": None})


def sample(gate, channel, ref, actor, *, share, product, marker="access"):
    site, now = gate.site, gate.site.clock()
    # One fact of each kind per actor, service generation and time window. Keep existing access IDs.
    bucket = int(now) // SAMPLE_SECONDS
    scope = ["mesh-sample-v1", ref, actor, bucket]
    mark = mac(secret(site.cfg["identity_env"]), scope if marker == "access" else scope + [marker])
    store = site.store
    store._run("DELETE FROM mesh_samples WHERE bucket<?", (bucket,))
    if store._run("INSERT OR IGNORE INTO mesh_samples VALUES(?,?)", (mark, bucket)).rowcount:
        event = adapters.normalize(site.cfg, channel, {"event": marker, "actor": actor, "id": mark,
                                   "time": int(now)}, member=ref)
        frame = adapters.seal(site.cfg, event)
        result = stream.accept(site.store, site.cfg, [frame], now)
        if result["accepted"] and share:
            guest_feedback.queue(site.store, ref, frame, product=product)
        gate._drain()


def _check(gate, req, context):
    auth = context.auth_context()
    pem, = auth["x509_pem_cert"]
    name, fingerprint = certificate(pem, proxy=True)
    policy = gate.gateways[fingerprint]["gateway"]
    receiver._allowed(name, gate.opts["source"])
    data = project(req.attributes, policy)
    refs = [v for k, v in context.invocation_metadata() if k == "x-di-member"]
    require(len(refs) == int(policy["dynamic"]))
    data["ref"] = refs[0] if refs else None
    require(context.is_active())
    result = gate.handle(data, name, 0, fingerprint, gateway=True)
    return result["decision"] == "pass" and context.is_active()


@contextmanager
def serving(gate, root):
    """Start gRPC only when an explicitly enrolled proxy certificate is present."""
    if not gate.gateways:
        yield
        return
    grpc, api = dependency()
    origins = {route["gateway"]["origin"] for route in gate.gateways.values()}
    require(len(origins) == 1, "use one gRPC origin per site")
    port = oauth.origin(next(iter(origins))).port
    cfg = gate.opts["source"]
    _, (host, primary) = receiver._trust(root, cfg)
    require(port != primary, "dedicate a separate port to Envoy checks")
    cert, key, ca = [sources.local(root, cfg[k]).read_bytes() for k in ("cert", "key", "client_ca")]
    credentials = grpc.ssl_server_credentials(((key, cert),), root_certificates=ca, require_client_auth=True)

    def check(request, context):
        answer = api.CheckResponse()
        try:
            request.DiscardUnknownFields()
            if _check(gate, request, context):
                answer.status.code = 0
                answer.ok_response.SetInParent()
                return answer
        except Exception:  # noqa: BLE001 - never expose certificate or RPC details
            gate.add("rejected")
        answer.status.code = 7
        answer.denied_response.status.code = 403
        return answer

    handler = grpc.unary_unary_rpc_method_handler(
        check, request_deserializer=api.CheckRequest.FromString, response_serializer=api.CheckResponse.SerializeToString)
    with ThreadPoolExecutor(max_workers=8) as pool:
        server = grpc.server(pool, maximum_concurrent_rpcs=32,
                             options=(("grpc.so_reuseport", 0), ("grpc.max_receive_message_length", 65536),
                                      ("grpc.max_connection_age_ms", 300000)))
        server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(
            "envoy.service.auth.v3.Authorization", {"Check": handler}),))
        try:
            require(server.add_secure_port(f"{host}:{port}", credentials) == port)
            server.start()
            yield
        finally:
            server.stop(0).wait(timeout=5)
