"""Minimal private wire projection for Envoy v3 Authorization.Check.

Field numbers follow api/envoy/service/auth/v3/{attribute_context,external_auth}.proto.
Use a separate descriptor pool so the authorization listener never installs or
registers the xDS distribution's copies of unrelated OpenTelemetry schemas.
"""
from __future__ import annotations

from types import SimpleNamespace


def api():
    from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

    spec = descriptor_pb2.FileDescriptorProto(name="di_admission.proto", package="di.admission", syntax="proto3")
    field = descriptor_pb2.FieldDescriptorProto

    def message(name, *fields):
        entry = spec.message_type.add(name=name)
        for number, key, kind in fields:
            decl = entry.field.add(name=key, number=number, label=field.LABEL_OPTIONAL)
            if isinstance(kind, str):
                decl.type = field.TYPE_MESSAGE
                decl.type_name = ".di.admission."+kind
            else:
                decl.type = kind

    text = field.TYPE_STRING
    message("Peer", (4, "principal", text), (5, "certificate", text))
    message("TLS", (1, "sni", text))
    message("HTTP", (2, "method", text), (5, "host", text), (11, "body", text), (12, "raw_body", field.TYPE_BYTES))
    message("Request", (2, "http", "HTTP"))
    message("Context", (1, "source", "Peer"), (2, "destination", "Peer"), (4, "request", "Request"),
            (12, "tls_session", "TLS"))
    message("CheckRequest", (1, "attributes", "Context"))
    # Both google.rpc.Status.code and envoy.type.v3.HttpStatus.code use field 1 with varint encoding.
    message("Status", (1, "code", field.TYPE_INT32))
    message("Denied", (1, "status", "Status"))
    message("OK")
    message("CheckResponse", (1, "status", "Status"), (2, "denied_response", "Denied"), (3, "ok_response", "OK"))
    types = descriptor_pool.DescriptorPool().Add(spec).message_types_by_name
    return SimpleNamespace(**{k: message_factory.GetMessageClass(types[k]) for k in ("CheckRequest", "CheckResponse")})
