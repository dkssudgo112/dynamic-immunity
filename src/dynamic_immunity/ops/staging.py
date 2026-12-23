"""Offline staging of pre-authorized artifacts. No shell or live deployment credentials."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from ..control.model import canonical, digest, exact, require
from ..control.gaps import read_object
from ..feeds import exposure
from ..feeds.response import read_pin

LIMIT = 128 * 1024 * 1024


def _version(value):
    require(re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){1,3}", value), "unrecognized release series")
    parts = tuple(map(int, value.split(".")))
    return parts + (0,) * (4 - len(parts))


def compatibility(case, spec):
    """Conservative release policy. The platform check runs separately."""
    old, new = map(_version, (case["version"], case["target"]))
    require(new > old, "non-upgrade target")
    require(new[0] == old[0] or spec.get("allow_major") is True, "major version needs explicit opt-in")
    require(case["runtime_sha256"] != spec["candidate"]["sha256"], "candidate matches running artifact")
    return "major" if old[0] != new[0] else "minor" if old[1] != new[1] else "patch"


def _copy(pin, root, *, wheel=False):
    name = Path(pin["file"]).name
    require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,239}", name))
    require(not wheel or name.endswith(".whl"), "expected wheel")
    target = root / name
    with target.open("xb") as stream:
        stream.write(read_pin(pin, LIMIT))
    return target


def artifact(spec, root):
    candidate = spec["candidate"]
    exact(candidate, ("version", "file", "sha256"))
    return _copy(dict(file=candidate["file"], sha256=candidate["sha256"]), root,
                 wheel="driver" not in spec)


def _env(root):
    """Packages under test can run code whenever their interpreter starts, so it never sees the operator's environment."""
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "COMSPEC", "LANG") if k in os.environ}
    env.update(HOME=str(root), USERPROFILE=str(root), PATH=os.defpath,
               TMPDIR=str(root), TEMP=str(root), TMP=str(root), PIP_CONFIG_FILE=os.devnull)
    return env


def _run(argv, root, timeout, phase, payload=None):
    try:
        result = subprocess.run(list(map(str, argv)), input=canonical(payload) if payload else b"",
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                cwd=root, env=_env(root), timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(phase + " unavailable") from exc
    if result.returncode != 0:
        raise ValueError(phase + " failed")


def _pip_version(python, root, timeout):
    try:
        text = subprocess.run([str(python), "-I", "-m", "pip", "--version"], cwd=root, env=_env(root), stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("pip unavailable") from exc
    found = re.match(r"pip (\d+)\.(\d+)", text)
    require(found, "pip unavailable")
    return tuple(map(int, found.groups()))


def _check_version(env, name, version):
    if os.name == "nt":
        site = env / "Lib/site-packages"
    else:
        site = env / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"
    versions = [r["version"] for r in exposure.installed_python(site)
                if r["name"] == exposure._name("PyPI", name)]
    require(versions == [version], "installed package mismatch")


def _wheel_test(root, spec, case, target, timeout):
    require(case["ecosystem"] == "PyPI", "other ecosystems require a registered isolation driver")
    prior = spec["baseline"]
    require(prior["sha256"] == case["runtime_sha256"], "baseline is not the running artifact")
    original = _copy(prior, root, wheel=True)
    deps = spec.get("dependencies", [])
    require(type(deps) is list and len(deps) <= 64)
    wheels = [_copy(pin, root, wheel=True) for pin in deps]
    env = root / "staged"
    _run([sys.executable, "-I", "-m", "venv", env], root, timeout, "venv")
    python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    pip = [python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check", "--no-input", "--no-cache-dir"]
    install = [*pip, "install", "--no-index", "--only-binary=:all:", "--no-deps"]
    _run([*install, original, *wheels], root, timeout, "baseline_install")
    _check_version(env, case["package"], case["version"])
    # --dry-run needs pip 22.2. A separate throwaway directory answers the same question on older ones.
    trial = ["--dry-run", "--upgrade"] if _pip_version(python, root, timeout) >= (22, 2) else ["--target", root / "trial"]
    _run([*install, *trial, target], root, timeout, "compatibility")
    _run([*install, "--upgrade", target], root, timeout, "isolated_upgrade")
    _check_version(env, case["package"], case["target"])
    _run([*pip, "check"], root, timeout, "dependency_check")
    return python


@contextmanager
def staged_candidate(spec):
    """Pass a fresh copy of exactly the approved bytes to the deployment tool."""
    with TemporaryDirectory(prefix="di-release-") as tmp:
        yield artifact(spec, Path(tmp))


def qualify(entry, case):
    spec = entry["response"]
    timeout = entry.get("timeout", 300)
    change = compatibility(case, spec)
    with TemporaryDirectory(prefix="di-qualification-") as tmp:
        root = Path(tmp)
        target = artifact(spec, root)
        test = _copy(spec["test"], root)
        context = dict(service=case["service"], ecosystem=case["ecosystem"], package=case["package"],
                       current=case["version"], target=case["target"], artifact=str(target),
                       sha256=spec["candidate"]["sha256"], case=case["case"])
        if "driver" in spec:
            # A site-owned driver provisions and checks a disposable runner.
            # Only the trusted file from the plan can be an executable here.
            driver = _copy(spec["driver"], root)
            python = sys.executable
            for phase in ("compatibility", "isolated_upgrade", "dependency_check"):
                _run([python, "-I", driver, phase], root, timeout, phase, context)
            receipt = read_object(root / "installed.json")
            require(receipt == dict(case=context["case"], version=context["target"], sha256=context["sha256"]),
                    "isolation driver did not attest the requested release")
            mode = "site_driver"
        else:
            python = _wheel_test(root, spec, case, target, timeout)
            mode = "offline_venv"
        require(hashlib.sha256(test.read_bytes()).hexdigest() == spec["test"]["sha256"])
        _run([python, "-I", test], root, timeout, "independent_test", context)
        require(hashlib.sha256(target.read_bytes()).hexdigest() == context["sha256"])
        return dict(mode=mode, change=change, artifact=context["sha256"], test=spec["test"]["sha256"],
                    steps=["compatibility", "isolated_upgrade", "dependency_check", "independent_test"],
                    plan=digest(entry))


def recheck_inputs(spec):
    read_pin(spec["test"], LIMIT)
    if "driver" in spec:
        read_pin(spec["driver"], LIMIT)
    else:
        read_pin(spec["baseline"], LIMIT)
        for pin in spec.get("dependencies", []):
            read_pin(pin, LIMIT)
