"""Install a single, shipped skill in an explicit application workspace. No registry fetch or global edits."""
from __future__ import annotations

import hashlib
import tempfile
from importlib import metadata
from pathlib import Path

from ..control.model import digest, require

NAME = "immunity-connect"
FILES = ("SKILL.md", "agents/openai.yaml", "references/bridge.md", "references/defense.md")


def register(add):
    cmd = add("skill", "install the unsupported-product skill in one application workspace", "project")
    cmd.add_argument("--agent", choices=("codex", "claude", "agy"), default="codex")


def _source():
    package = Path(__file__).resolve().parents[2]
    if package.name == "src" and (package.parent/"pyproject.toml").is_file():
        return package.parent/".agents"/"skills"/NAME
    try:
        dist = metadata.distribution("dynamic-immunity")
        suffix = ("share", "dynamic-immunity", NAME, "SKILL.md")
        match, = [f for f in dist.files or () if f.parts[-4:] == suffix]
    except (metadata.PackageNotFoundError, ValueError) as exc:
        raise ValueError("missing packaged skill") from exc
    return Path(dist.locate_file(match)).parent


def install(args):
    source = _source()
    files = {filename: (source/filename).read_bytes() for filename in FILES}
    project = Path(args.project).resolve(strict=True)
    require(project.is_dir(), "choose an existing application workspace")
    folder = ".claude" if args.agent == "claude" else ".agents"
    base = project
    for part in (folder, "skills"):
        base /= part
        require(not base.is_symlink() and base.resolve() == base, "use a local skill directory")
        base.mkdir(mode=0o700, exist_ok=True)
    dest = base/NAME
    require(not dest.is_symlink() and dest.resolve() == dest)
    result = {"stage": "installed", "skill": NAME, "location": dest.relative_to(project).as_posix(),
              "sha256": digest({k: hashlib.sha256(v).hexdigest() for k, v in files.items()})}
    if dest.exists():
        require(dest.is_dir() and all(not (dest/k).is_symlink() and (dest/k).resolve() == dest/k
                and (dest/k).is_file() and (dest/k).read_bytes() == v for k, v in files.items()),
                "local skill differs, review it before replacing")
        return dict(result, stage="unchanged")
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        draft = Path(tmp)/NAME
        for filename, data in files.items():
            target = draft/filename
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.write_bytes(data)
        draft.rename(dest)
    return result
