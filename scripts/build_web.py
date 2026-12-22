"""Build the platform-specific DI web wheel from the same source as the lean wheel."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import sysconfig
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from dynamic_immunity import waf, waf_install


def notices(stage, checkout):
    env = dict(os.environ, GOWORK="off", GOENV="off", CGO_ENABLED="0", GOTOOLCHAIN="local")

    def go(*args):
        return subprocess.check_output(["go", *args], cwd=stage, env=env, text=True).strip()

    rows = go("list", "-deps", "-mod=readonly", "-tags=bundled", "-f",
              "{{if .Module}}{{if not .Module.Main}}{{.Module.Path}}@{{.Module.Version}}|{{.Module.Dir}}{{end}}{{end}}", ".")
    goroot = Path(go("env", "GOROOT"))
    go_license = next(folder / "LICENSE" for folder in (goroot, goroot.parent) if (folder / "LICENSE").is_file())
    parts = ["OWASP Core Rule Set 4.31.0", (checkout / "LICENSE").read_text(encoding="utf-8"),
             "Go", go_license.read_text(encoding="utf-8")]
    for row in sorted(set(rows.splitlines()) - {""}):
        name, directory = row.split("|", 1)
        parts.extend([name, (Path(directory) / "LICENSE").read_text(encoding="utf-8")])
        for path in sorted(Path(directory).glob("NOTICE*")):
            if path.is_file():
                parts.append(path.read_text(encoding="utf-8"))
    return "\n\n".join(parts)


def build(checkout, output):
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output, prefix="web-wheel-") as tmp:
        stage = Path(tmp)
        native = stage / "native"
        native.mkdir()
        worker = waf_install.build(native, checkout)
        with waf.Worker(worker) as process:
            if process.judge("GET", "/", "HTTP/1.1",
                             {"host": "example.org", "accept": "*/*", "user-agent": "DI check"}, b""):
                raise RuntimeError("worker rejected the normal startup control")
        for name in ("README.md", "LICENSE", "NOTICE"):
            shutil.copyfile(ROOT / name, stage / name)
        for name in ("src/dynamic_immunity", ".agents/skills/immunity-connect"):
            shutil.copytree(ROOT / name, stage / name, ignore=shutil.ignore_patterns("__pycache__", "_web", "*.pyc"))
        bundle = stage / "src/dynamic_immunity/_web"
        bundle.mkdir()
        shutil.copyfile(worker, bundle / worker.name)
        (bundle / "manifest.json").write_text(json.dumps(dict(
            version=waf_install.VERSION, rules=waf_install.RULES,
            sha256=hashlib.sha256(worker.read_bytes()).hexdigest())), encoding="utf-8")
        (bundle / "NOTICES.txt").write_text(notices(native, checkout), encoding="utf-8")
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        project = project.replace("setuptools>=68", "setuptools>=75").replace(
            'dynamic_immunity = ["innate/', 'dynamic_immunity = ["_web/*", "innate/')
        (stage / "pyproject.toml").write_text(project, encoding="utf-8")
        # The worker is a separate native executable, independent of the Python ABI.
        tag = sysconfig.get_platform().replace("-", "_").replace(".", "_")
        if sys.platform == "darwin":
            tag = f"macosx_{platform.mac_ver()[0].split('.')[0]}_0_{platform.machine()}"
        (stage / "setup.py").write_text(f"""from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel
class WebWheel(bdist_wheel):
    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False
        self.build_number = '1web'
    def get_tag(self):
        return 'py3', 'none', {tag!r}
setup(cmdclass={{'bdist_wheel': WebWheel}})
""", encoding="utf-8")
        subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-cache-dir",
                        "--wheel-dir", str(output.resolve()), "."], cwd=stage, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--crs-directory", type=Path, required=True, help="CRS 4.31.0 source with LICENSE")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    build(args.crs_directory.resolve(), args.output.resolve())
