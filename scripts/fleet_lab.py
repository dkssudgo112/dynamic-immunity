"""NetBox and Ansible on disposable local data. Never use an existing site or management token here."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, closing, contextmanager, redirect_stdout
from http.client import HTTPSConnection
from pathlib import Path
from threading import Thread
from unittest.mock import patch
from wsgiref.simple_server import WSGIRequestHandler, make_server

from kubernetes_lab import certificates

from dynamic_immunity import config
from dynamic_immunity.control import service
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import fleet, inventory, mesh
from dynamic_immunity.store import Store


class Quiet(WSGIRequestHandler):
    def log_message(self, *args):
        pass


def ready_directory(root, web, site_id, grant, device_id):
    """Wait for Django's first full URL resolution and authenticated list, outside the product read deadline."""
    started = time.monotonic()
    tls = ssl.create_default_context(cafile=str(root/"ca.pem"))
    with closing(HTTPSConnection("127.0.0.1", web.server_port, timeout=45, context=tls)) as client:
        client.request("GET", f"/api/dcim/devices/?site_id={site_id}&fields=id&limit=1",
                       headers={"Accept": "application/json", "Authorization": "Bearer "+grant})
        with client.getresponse() as response:
            require(response.status == 200, "NetBox fixture did not accept its scoped reader")
            body = json.loads(response.read(65536))
            require(body["count"] == 1 and [v["id"] for v in body["results"]] == [device_id],
                    "unexpected NetBox fixture scope")
    return round(1000*(time.monotonic()-started), 3)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def server(cmd, root, env, ready):
    proc = subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        for _ in range(200):
            require(proc.poll() is None, "fixture failed at startup")
            if ready():
                break
            time.sleep(.05)
        else:
            raise TimeoutError("fixture failed to become ready")
        yield
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


@contextmanager
def product(root, pg, redis, netbox):
    """Only the fixture process creates records. The HTTP client receives a restricted reader grant."""
    env = {"HOME": str(root), "TMPDIR": str(root), "LANG": "C", "PATH": os.environ["PATH"]}
    certificates(root, client_dns="gateway.admission.example.invalid")
    pgport, cache = port(), port()
    subprocess.run([pg / "initdb", "-D", root / "db", "-U", "fixture", "--encoding=UTF8", "--locale=C",
                    "--auth-local=trust", "--auth-host=reject"], cwd=root, env=env, check=True,
                   stdout=subprocess.DEVNULL, timeout=90)
    password = secrets.token_hex(32)
    (root / "cache.conf").write_text(f"bind 127.0.0.1\nport {cache}\nrequirepass {password}\nsave \"\"\n")
    settings = {"ALLOWED_HOSTS": ["127.0.0.1"], "SECRET_KEY": secrets.token_hex(40),
                "API_TOKEN_PEPPERS": {1: secrets.token_hex(32)},
                "DATABASES": {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": "postgres",
                                           "USER": "fixture", "HOST": str(root), "PORT": pgport}},
                "REDIS": {k: {"HOST": "127.0.0.1", "PORT": cache, "PASSWORD": password, "DATABASE": i}
                          for i, k in enumerate(("tasks", "caching"))}}
    (root / "lab_config.py").write_text("".join(f"{key}={value!r}\n" for key, value in settings.items()))

    def ready():
        with socket.socket() as client:
            return client.connect_ex(("127.0.0.1", cache)) == 0

    with ExitStack() as stack:
        stack.enter_context(server([pg / "postgres", "-D", root / "db", "-p", str(pgport), "-k", root, "-h", ""],
                                   root, env, lambda: (root / f".s.PGSQL.{pgport}").is_socket()))
        stack.enter_context(server([redis, root / "cache.conf"], root, env, ready))
        stack.enter_context(patch.dict(os.environ, dict(env, NETBOX_CONFIGURATION="lab_config",
                                                        DJANGO_SETTINGS_MODULE="netbox.settings"), clear=True))
        sys.path[:0] = [str(root), str(netbox / "netbox")]
        import django
        from django.core.management import call_command
        from django.core.wsgi import get_wsgi_application

        with redirect_stdout(sys.stderr):
            django.setup()
            call_command("migrate", interactive=False, verbosity=0)
        from dcim.models import Device, DeviceRole, DeviceType, Manufacturer, Site
        from django.contrib.contenttypes.models import ContentType
        from django.db import connections
        from users.models import ObjectPermission, Token, User
        from virtualization.models import VirtualMachine

        stack.callback(connections.close_all)
        site = Site.objects.create(name="primary", slug="primary")
        other = Site.objects.create(name="other", slug="other")
        vendor = Manufacturer.objects.create(name="fixture", slug="fixture")
        model = DeviceType.objects.create(manufacturer=vendor, model="demo", slug="demo")
        database = DeviceRole.objects.create(name="Database", slug="databases")
        host = DeviceRole.objects.create(name="Workstation", slug="workstations")
        def register(label, role=host, location=site):
            return Device.objects.create(name=label, role=role, device_type=model, site=location)
        first = register("private-example", database)
        outside = register("outside", database, other)
        vm = VirtualMachine.objects.create(name="private-guest", role=host, site=site)
        reader = User.objects.create_user("reader")
        permission = ObjectPermission.objects.create(name="Read inventory", actions=["view"])
        permission.object_types.add(*[ContentType.objects.get_for_model(t) for t in (Device, VirtualMachine)])
        reader.object_permissions.add(permission)
        token = Token.objects.create(user=reader, write_enabled=False)
        grant = token.get_auth_header_prefix().removeprefix("Bearer ") + token.token
        stack.enter_context(patch.dict(os.environ, {"DI_PRODUCT_NETBOX": grant}))
        web = stack.enter_context(make_server("127.0.0.1", 0, get_wsgi_application(), handler_class=Quiet))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root/"server.pem", root/"server.key")
        web.socket = tls.wrap_socket(web.socket, server_side=True)
        web.base_environ["HTTPS"] = "on"
        worker = Thread(target=web.serve_forever, daemon=True)
        worker.start()
        stack.callback(worker.join, 2)
        stack.callback(web.shutdown)
        warmup = ready_directory(root, web, site.pk, grant, first.pk)
        source = {"origin": f"https://127.0.0.1:{web.server_port}", "ca": "ca.pem", "key_env": "DI_PRODUCT_NETBOX"}
        yield {"kind": "netbox", "site_id": site.pk, "source": source}, first, outside, vm, register, warmup


def ansible_export(root, command, added=False):
    # Static, local YAML only. No remote execution or inventory supplied by the environment.
    (root / "ansible.cfg").write_text("[inventory]\nenable_plugins = yaml\n")
    hosts = {"api.local": {"private_field": "local-placeholder"}}
    if added:
        hosts["portal.local"] = {}
    inventory_data = {"all": {"children": {"managed": {"children": {"apps": {"hosts": hosts}}},
                                            "unrelated": {"hosts": {"excluded.local": {}}}}}}
    (root / "hosts.yml").write_bytes(canonical(inventory_data))
    # Linux slim images ship C.UTF-8 without a generated en_US locale.
    locale = "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8"
    result = subprocess.run([command, "-i", "hosts.yml", "--list"], env={
        "HOME": str(root), "PATH": os.environ["PATH"], "TMPDIR": str(root),
        "ANSIBLE_CONFIG": str(root / "ansible.cfg"), "LC_ALL": locale, "LANG": locale}, cwd=root,
        stdout=subprocess.PIPE, check=True, timeout=30)
    (root / "hosts.json").write_bytes(result.stdout)


def exercise(root, opts):
    ansible_export(root, opts.ansible)
    with product(root, opts.pg, opts.redis, opts.netbox) as fixture, ExitStack() as stack:
        roster, first, outside, vm, register, warmup = fixture
        def group(key, directory, roles):
            return {"kind": "fleet", "id": key, "roster": directory, "zone": "private", "profiles": roles,
                    "source": {"file": key + ".json"}, "group_by": "/directory_id"}

        def mapped(domain, code, fact):
            return {"domain": domain, "signal": {"channel": code, "map": {"changed": fact}}}

        devices = group("devices", dict(roster, object="devices"),
                        {"databases": mapped("database", "db", "database.admin"),
                         "workstations": mapped("host", "node", "host.file")})
        guests = group("guests", dict(roster, object="vms"),
                       {"workstations": mapped("virtualization", "guest", "virtualization.configuration")})
        apps = group("applications", {"kind": "ansible", "group": "managed", "file": "hosts.json"},
                     {"apps": mapped("web", "app", "web.sensitive")})
        preview = [{k: v for k, v in item.items() if k != "profiles"} for item in (devices, guests, apps)]
        (root / "directories.json").write_bytes(canonical({"tenant": "lab", "catalogs": preview}))
        draft = fleet.draft(root / "directories.json", root / "observe.json")
        require(sum(c["members"] for c in draft["catalogs"]) == 3 and not draft["active"])
        # Reuse the real management scope with a gateway enrollment profile. Do not contact any listed device.
        gateway = root / "gateway"
        (root/"roster.json").write_bytes(canonical(devices["roster"]))
        result = mesh.prepare(argparse.Namespace(
            tenant="lab", group="branch", directory=gateway, namespace=None, api=None, ca=None, key_env=None,
            role_label=mesh.LABEL, roster=root/"roster.json", node="office", zone="network", discovery=None,
            role=["databases=data:tcp", "workstations=desktop:http"], origin="https://site.example.invalid:9444",
            service_suffix="services.example.invalid", clients="staff.example.invalid", proxy_cert=root/"review.pem",
            share_attempts=False, tls_dir="/etc/di/tls"))
        require(not result["active"])
        shutil.copyfile(root/"ca.pem", gateway/"ca.pem")

        def verify_roles(*expected):
            preview = mesh.inspect(gateway/"inventory.json", int(time.time()))
            require(preview["stage"] == "ready" and preview["checks"] == 0 and preview["total"] == len(expected))
            require(sorted(v["mode"] for v in preview["services"]) == sorted(expected))

        verify_roles("tcp")
        require("forward" not in service.read(root / "observe.json"))
        manifest = root / "systems.json"
        manifest.write_bytes(canonical({"tenant": "lab", "catalogs": [devices, guests, apps],
                                        "forward": "collector.json"}))
        prepared = fleet.prepare(manifest, root / "collector.json")
        secrets_needed = [prepared["identity_env"], *prepared["channels"].values()]
        stack.enter_context(patch.dict(os.environ, {k: secrets.token_hex(32) for k in secrets_needed}))
        home = root / "observer"
        engine = Engine(home, config=config.init_home(home))
        stack.callback(engine.store.close)
        central = Store(":memory:")
        stack.callback(central.close)
        pins = service.read(root / "collector.json")
        pins.pop("identity_env")
        spool = home / "connections" / "central.jsonl"
        pins["spool"] = str(spool)
        now = int(time.time())

        def feed(key, *ids):
            (root / (key + ".json")).write_bytes(canonical([
                {"directory_id": str(i), "actor": "private-account", "event": "changed", "time": now}
                for i in ids]))

        def check(expected, signed):
            report = inventory.reconcile(engine, manifest)
            require(report["observing"] == expected, "unexpected observation count")
            result = service.spool(central, pins, time.time())
            require(result == {"accepted": signed, "duplicates": 0, "rejected": 0}, "wrong central receipt")
            require(not report["recent_gate_checks"])
            output = canonical(report) + spool.read_bytes()
            for raw in ("private-example", "private-guest", "private-account", "api.local", "local-placeholder",
                        os.environ["DI_PRODUCT_NETBOX"]):
                require(raw.encode() not in output)
            return report

        feed("devices", first.pk)
        feed("guests", vm.pk)
        feed("applications", "api.local")
        initial = check(3, 3)
        require(initial["total"] == 3 and initial["stage"] == "connected")
        added = register("new-workstation")
        verify_roles("tcp", "http")
        ansible_export(root, opts.ansible, added=True)
        feed("devices", first.pk, added.pk)
        feed("applications", "api.local", "portal.local")
        joined = check(5, 2)
        require(joined["stage"] == "connected")
        feed("devices", first.pk, added.pk, outside.pk)
        invalid = check(5, 0)
        require(invalid["catalogs"][0]["fleet"]["unlisted_events"] == 1)
        with patch.dict(os.environ, {"DI_PRODUCT_NETBOX": secrets.token_hex(32)}):
            failure = check(2, 0)
            require(failure["catalog_errors"] == 2 and not failure["removed"])
        feed("devices", first.pk, added.pk)
        require(check(5, 0)["stage"] == "connected")
        first.role = added.role
        first.save()
        verify_roles("http", "http")
        remapped = check(4, 0)
        require(remapped["catalogs"][0]["fleet"]["changed"] == 1)
        time.sleep(1.1)
        now = int(time.time())
        feed("devices", first.pk, added.pk)
        require(check(5, 2)["stage"] == "connected")
        added.delete()
        verify_roles("http")
        feed("devices", first.pk)
        final = check(4, 0)
        require(len(final["removed"]) == 1 and final["stage"] == "connected")
        return {"scope": "local NetBox HTTPS devices and VMs, static Ansible inventory, synthetic audit feed",
                "first_authenticated_list_ms": warmup, "mesh_role_snapshots_verified": 4,
                "drafted_profiles": 3, "initial": 3, "after_enrollment": 5, "after_retirement": 4,
                "unlisted_events_rejected": 1,
                "still_observing_during_netbox_failure": 2, "retired_during_failure": 0,
                "after_recovery": 5, "prior_role_replay": 0, "central_facts": 7, "gate_checks": 0}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("netbox", "pg", "redis", "ansible"):
        # Keep the installed entry point name for packages using a multi-call executable.
        parser.add_argument("--" + tool, required=True, type=lambda s: Path(s).absolute())
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(Path(tmp).resolve(), args), indent=2, sort_keys=True))
