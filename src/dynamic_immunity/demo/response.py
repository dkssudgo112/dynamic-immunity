"""A self-contained fixture with real local wheels and a simulated file-backed service."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import sys
import time
from zipfile import ZipFile

from .. import config
from ..control import gaps
from ..engine import Engine
from .gaps import create as demo_events

CVE = "CVE-2099-90001"
PACKAGE = "di-example"
PLAN = "orders"
HOOK = """from pathlib import Path
import hashlib, json, sys, time, zipfile

command = sys.argv[1]
ctx = json.load(sys.stdin)
service = Path("active.whl")
health = Path("checks.txt")
state = Path("runtime.json")
record = json.loads(state.read_text())
if command in ("deploy", "rollback"):
    previous = command == "rollback"
    file = Path("di_example-1.0.0-py3-none-any.whl") if previous else Path(ctx["artifact"])
    data = file.read_bytes()
    code = hashlib.sha256(data).hexdigest()
    if not previous and code != ctx["sha256"]:
        sys.exit(1)
    temp = Path("pending.whl")
    temp.write_bytes(data)
    temp.replace(service)
    record.update(version="1.0.0" if previous else ctx["target"], sha256=code, observed=int(time.time()))
    state.write_text(json.dumps(record))
    health.write_text("0")
else:
    count = int(health.read_text()) + 1
    health.write_text(str(count))
    if command == "verify" and count > 1 and Path("simulate-failure").exists():
        sys.exit(7)
    expected = "1.0.0" if command == "recovery" else ctx["target"]
    with zipfile.ZipFile(service) as z:
        if expected.encode() not in z.read("di_example.py"):
            sys.exit(8)
"""


def pin(file):
    return dict(file=str(file), sha256=hashlib.sha256(file.read_bytes()).hexdigest())


def wheel(folder, version, requires=""):
    """Build a tiny pure Python distribution. It contains no setup hooks."""
    name = f"di_example-{version}"
    info = name + ".dist-info/"
    file = folder / f"{name}-py3-none-any.whl"
    files = {
        "di_example.py": f"VERSION = '{version}'\n",
        info + "WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        info + "METADATA": f"Metadata-Version: 2.1\nName: di-example\nVersion: {version}\n{requires}\n",
    }
    lines = []
    with ZipFile(file, "w") as z:
        for key, text in files.items():
            data = text.encode()
            fingerprint = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
            lines.append(f"{key},sha256={fingerprint},{len(data)}")
            z.writestr(key, data)
        z.writestr(info + "RECORD", "\n".join([*lines, info + "RECORD,,"]) + "\n")
    return file


def create(directory, fail_health=False, *, with_source=True):
    home = Path(directory).resolve()
    home.mkdir(mode=0o700)
    app = home / "sample"
    if with_source:
        app.mkdir(mode=0o700)
    current, target = wheel(home, "1.0.0"), wheel(home, "1.0.1")
    (home / "active.whl").write_bytes(current.read_bytes())
    if fail_health:
        (home / "simulate-failure").touch()
    runtime = dict(service=PLAN, version="1.0.0", observed=int(time.time()), sha256=pin(current)["sha256"],
                   ecosystem="PyPI", package=PACKAGE, exposure="external")
    (home / "runtime.json").write_text(json.dumps(runtime))
    (home / "news.txt").write_text("Synthetic bulletin " + CVE)
    (home / "maintain.py").write_text(HOOK)
    if with_source:
        (app / "requirements.txt").write_text("di-example==1.0.0\n")
        (app / "service.py").write_text("import di_example\n")
    test = home / "smoke.py"
    test.write_text("import di_example\nif di_example.VERSION != '1.0.1': raise SystemExit(1)\n")
    record = home / "advisory.json"
    record.write_text(json.dumps(dict(id="PYSEC-2099-9999", aliases=[CVE], affected=[dict(
        package=dict(name=PACKAGE, ecosystem="PyPI"), versions=["1.0.0"],
        ranges=[dict(type="ECOSYSTEM", events=[dict(introduced="1.0.0"), dict(fixed="1.0.1")])])])))
    demo_events(home / "activity")
    batch = home / "activity" / "check"
    events = gaps.load(batch, time.time())
    scope = events.manifest["scope"]
    links = home / "links.json"
    links.write_text(json.dumps([dict(id=e.id, scope=scope, service=PLAN, version="1.0.0", advisory=CVE)
                                for e in events.events if e.fact == "web.sensitive"]))
    spec = dict(service=PLAN, runtime=str(home / "runtime.json"), record=pin(record),
                hooks=[pin(home / "maintain.py")],
                candidate=dict(pin(target), version="1.0.1"), baseline=pin(current), test=pin(test),
                detections=dict(batch=str(batch), scope=scope, links=str(links)),
                checks=2, interval=0, automatic="off")
    if with_source:
        spec["project"] = dict(root=str(app), files=["service.py"])
    command = [sys.executable, "-I", "maintain.py"]
    entry = dict(command=command + ["deploy"], verify=command + ["verify"], rollback=command + ["rollback"],
                 verify_recovery=command + ["recovery"], cwd=str(home), timeout=120, response=spec,
                 watch=dict(source="osv", package=PACKAGE, ecosystem="PyPI"))
    config.init_home(home, dict(mode="observe", feeds=dict(osv_enabled=False, kev=False),
                                defender=dict(providers=[]), updates={PLAN: entry}))
    if with_source:
        engine = Engine.open(home)
        try:
            # An existing local review is only context. No provider or production system is contacted.
            engine.store.put("self_profile", dict(root=str(app), weaknesses=[
                dict(file="service.py", line=1, cwe="CWE-1104", severity="high")]))
        finally:
            engine.store.close()
    return dict(mode="synthetic", plan=PLAN, forced_health_failure=fail_health, external_calls=0,
                state="not_prepared")
