"""Install a verified local Coraza worker from a web wheel or an explicit source build."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory, NamedTemporaryFile
import urllib.request
import zipfile

from .control.model import HEX, parse, require

MODULE = Path(__file__).with_name("waf_worker")
BUNDLE = Path(__file__).with_name("_web")
REVISION = "af4996c059bb1bdfc269f685b5c816d33027f242"
RULES = "aa1eec89b05712d2c329f00004a393cd10bfc1512c7fe1d6cb8e0576a62e3917"
CONFIG = "372f7fde584115d9192d46023e9debd4cd59b62c30e9ca0eddc59bc1d1e63891"
VERSION = "coraza-3.8.1-crs-4.31.0/2"
EXE = ".exe" if os.name == "nt" else ""


def _assets(checkout):
    if checkout is not None:
        rules = checkout / "rules"
        paths = [checkout / "crs-setup.conf.example", *rules.glob("*.data"), *rules.glob("*.conf")]
        require(len(paths) == 46 and all(p.is_file() and p.stat().st_size < 4 << 20 for p in paths))
        return {p.relative_to(checkout).as_posix(): p.read_bytes() for p in paths}
    url = "https://codeload.github.com/coreruleset/coreruleset/zip/" + REVISION
    with urllib.request.urlopen(url, timeout=45) as response:
        require(response.geturl() == url)
        blob = response.read((32 << 20) + 1)
    require(len(blob) <= 32 << 20)
    result = {}
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        for entry in archive.infolist():
            prefix = "coreruleset-" + REVISION + "/"
            if not entry.filename.startswith(prefix):
                continue
            name = entry.filename[len(prefix):]
            if name == "crs-setup.conf.example" or (name.startswith("rules/") and name.endswith((".data", ".conf"))):
                require(name not in result and entry.file_size < 4 << 20 and len(result) < 46)
                result[name] = archive.read(entry)
    return result


def build(stage, checkout=None):
    files = _assets(checkout)
    fingerprint = hashlib.sha256()
    for name, data in sorted(files.items()):
        fingerprint.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
    # Nothing downloaded is written, interpreted or executed before verification.
    require(fingerprint.hexdigest() == RULES, "unexpected CRS 4.31.0 inputs")
    (stage / "rules").mkdir()
    for name, data in files.items():
        (stage / name).write_bytes(data)
    for filename in ("go.mod", "go.sum", "main.go", "bundle.go"):
        shutil.copyfile(MODULE / filename, stage / filename)
    binary = shutil.which("go")
    require(binary and Path(binary).is_absolute(), "Go 1.25.6 or later is required for this optional build")
    env = {key: os.environ[key] for key in ("PATH", "HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "SystemRoot",
           "TEMP", "TMP", "TMPDIR", "GOCACHE", "GOMODCACHE", "GOPATH", "GOPROXY") if key in os.environ}
    env.update(GOWORK="off", GOENV="off", GOTOOLCHAIN="local", CGO_ENABLED="0")
    env.setdefault("GOPROXY", "https://proxy.golang.org")

    def go(*args):
        return subprocess.check_output([binary, *args], cwd=stage, env=env, text=True, timeout=600).strip()

    go("mod", "download")
    go("mod", "verify")
    module = go("list", "-mod=readonly", "-m", "-f", "{{.Dir}}", "github.com/corazawaf/coraza/v3")
    data = (Path(module) / "coraza.conf-recommended").read_bytes()
    require(hashlib.sha256(data).hexdigest() == CONFIG, "unexpected Coraza defaults")
    (stage / "coraza.conf-recommended").write_bytes(data)
    target = stage / ("worker" + EXE)
    go("build", "-mod=readonly", "-trimpath", "-tags=bundled", "-o", target.name, ".")
    require(all((stage / name).read_bytes() == (MODULE / name).read_bytes() for name in ("go.mod", "go.sum")))
    target.chmod(0o700)
    return target


def write(path, data):
    pending = None
    try:
        with NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as f:
            pending = Path(f.name)
            json.dump(data, f, sort_keys=True)
        os.replace(pending, path)
    finally:
        if pending:
            pending.unlink(missing_ok=True)


def installed(home):
    directory = home / "waf"
    require(not directory.is_symlink())
    with (directory / "current.json").open("rb") as f:
        receipt = parse(f.read(4097), 4096)
    require(isinstance(receipt, dict) and receipt.get("version") == VERSION and receipt.get("rules") == RULES)
    key = receipt.get("sha256")
    require(isinstance(key, str) and HEX.fullmatch(key))
    target = directory / (key + EXE)
    require(not target.is_symlink() and target.is_file() and target.stat().st_size <= 128 << 20)
    require(hashlib.sha256(target.read_bytes()).hexdigest() == key, "worker digest mismatch")
    return target, key


def install(home, checkout=None, *, bundled_only=False):
    """The default web path has no downloads or compiler. Never overwrite an existing release on startup."""
    from .waf import Worker
    directory = home / "waf"
    require(not directory.is_symlink())
    directory.mkdir(mode=0o700, exist_ok=True)
    if os.name == "posix":
        require(not directory.stat().st_mode & 0o022, "worker directory must not be group or world writable")
    with TemporaryDirectory(prefix="waf-build-", dir=directory) as scratch:
        if checkout is None and (bundled_only or BUNDLE.is_dir()):
            receipt = parse((BUNDLE / "manifest.json").read_bytes(), 4096)
            target = Path(scratch) / ("worker" + EXE)
            shutil.copyfile(BUNDLE / target.name, target)
            require(receipt == {"version": VERSION, "rules": RULES,
                                "sha256": hashlib.sha256(target.read_bytes()).hexdigest()},
                    "invalid web bundle")
            target.chmod(0o700)
        else:
            target = build(Path(scratch), checkout)
        key = hashlib.sha256(target.read_bytes()).hexdigest()
        with Worker(target) as process:
            require(type(process.judge("GET", "/", "HTTP/1.1", {"host": "example.org"}, b"")) is bool)
        destination = directory / (key + EXE)
        require(not destination.is_symlink())
        if not destination.exists() or hashlib.sha256(destination.read_bytes()).hexdigest() != key:
            os.replace(target, destination)
        receipt = {"version": VERSION, "rules": RULES, "sha256": key}
        write(directory / "current.json", receipt)
        return {**receipt, "installed": True, "enforcement": False}
