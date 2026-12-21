"""Project an operator-attested code review onto a closed set of runtime facts."""
from __future__ import annotations

from collections import Counter
import hashlib
from pathlib import Path, PurePosixPath, PureWindowsPath

from ..control.gaps import alias
from ..control.model import FACTS, PRESENCE, digest, exact, parse, require
from .response import read_pin

LIMIT = 4 * 1024 * 1024
SEVERITY = ("critical", "high", "medium", "low")


def target(value):
    require(value in FACTS and value not in PRESENCE, "invalid review target")
    return value


def _relative(value):
    require(isinstance(value, str) and 0 < len(value) <= 512 and value.isprintable()
            and "\\" not in value and ":" not in value and not PureWindowsPath(value).drive
            and not PurePosixPath(value).is_absolute()
            and all(part not in ("", ".", "..") for part in value.split("/")), "invalid review path")
    return value


def _hash(path):
    require(path.is_absolute() and not path.is_symlink() and path.is_file(), "expected a regular file")
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    require(len(data) <= LIMIT, "oversized review input")
    return hashlib.sha256(data).hexdigest()


def _files(root, mapping):
    require(root.is_absolute() and root.is_dir() and not root.is_symlink(), "invalid source root")
    require(isinstance(mapping, dict) and 0 < len(mapping) <= 32, "invalid source mapping")
    result = {}
    for relative, fact in mapping.items():
        path = root / _relative(relative)
        require(path.resolve() == root.resolve() / relative, "source mapping follows a link")
        result[relative] = dict(fact=target(fact), sha256=_hash(path))
    return result


def _survey(store, root):
    data = store.get("self_profile", {})
    require(data.get("root") == str(root.resolve()), "no survey for this project")
    return data


def pin(store, root, mapping, report=None):
    """Print an opt-in configuration fragment. Only the operator supplies paths."""
    root = root.absolute()
    files = _files(root, mapping)
    if report is None:
        review = digest(_survey(store, root))
    else:
        report = report.absolute()
        review = dict(file=str(report), sha256=_hash(report))
    source = dict(provider="survey" if report is None else "claude", root=str(root),
                  files=files, review=review)
    inspect(store, source)
    return source


def _claude(pin):
    data = parse(read_pin(pin, LIMIT), LIMIT)
    require(isinstance(data, dict) and "error" not in data
            and data.get("analysis_summary", {}).get("review_completed") is True,
            "incomplete Claude review")
    rows = data.get("findings")
    require(type(rows) is list, "missing Claude findings")
    if "filtering_summary" in data:
        kept = data["filtering_summary"].get("kept_findings")
        require(type(kept) is int and kept == len(rows), "inconsistent Claude results")
    # The Action also emits excluded_findings_details. They are deliberately ignored.
    return rows


def inspect(store, source):
    exact(source, ("provider", "root", "files", "review"))
    root, files, provider = Path(source["root"]), source["files"], source["provider"]
    require(provider in ("claude", "survey"), "unknown review provider")
    require(isinstance(files, dict) and 0 < len(files) <= 32)
    expected = _files(root, {key: row["fact"] for key, row in files.items()})
    require(files == expected, "reviewed version changed")
    if provider == "claude":
        rows = _claude(source["review"])
    else:
        profile = _survey(store, root)
        require(digest(profile) == source["review"], "survey changed")
        rows = profile.get("weaknesses")
    require(type(rows) is list and 0 < len(rows) <= 512, "no usable review")
    seen, counts, refs = set(), {}, []
    for row in rows:
        require(isinstance(row, dict))
        relative = _relative(row.get("file"))
        if relative not in files:
            continue
        severity, line = row.get("severity"), row.get("line")
        require(isinstance(severity, str) and severity.lower() in SEVERITY
                and type(line) is int and (1 if provider == "claude" else 0) <= line <= 10_000_000,
                "invalid review finding")
        severity = severity.lower()
        key = (relative, line, severity)
        if key in seen:
            continue
        seen.add(key)
        fact = files[relative]["fact"]
        counts.setdefault(fact, Counter())[severity] += 1
        refs.append(dict(file_ref=digest(relative), line=line, severity=severity, fact=fact))
    require(counts, "no finding mapped to this service")
    return dict(provider=provider, counts={k: dict(v) for k, v in counts.items()}, findings=refs)


def context(store, plan):
    """A missing or broken source review is never interpreted as runtime-only consent."""
    mode = plan.get("mode")
    require(mode in ("source", "runtime"), "choose source or runtime")
    extra = "source" if mode == "source" else "targets"
    options = {}
    if "history_days" in plan:
        from ..control.long_cases import PERIODS
        days = plan["history_days"]
        require(type(days) is int and days in PERIODS, "unsupported history period")
        options["history_days"] = days
    exact(plan, ("mode", "scope", "directory", "author", "automatic", extra, *options))
    require(plan["author"] in ("ai", "local") and type(plan["automatic"]) is bool)
    require(Path(plan["directory"]).is_absolute(), "absolute ledger directory required")
    alias(plan["scope"])
    if mode == "source":
        review = inspect(store, plan["source"])
        targets = sorted(review["counts"])
    else:
        targets = plan["targets"]
        require(type(targets) is list and 0 < len(targets) <= len(FACTS)
                and len({target(f) for f in targets}) == len(targets), "invalid runtime targets")
        review = dict(provider="none", counts={}, findings=[])
    return dict(mode=mode, targets=targets, review=review, binding=digest(plan), **options)
