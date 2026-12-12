"""Read upstream nginx security advisories. No text from the page is ever run."""
from __future__ import annotations

import re
import subprocess
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable

URL = "https://nginx.org/en/security_advisories.html"
VERSION = r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}"
LIMIT = 1_000_000


def installed(settings: dict[str, Any]) -> str:
    """Only upstream builds. A distribution's backport status needs its own advisory feed."""
    binary = settings.get("binary")
    value = settings.get("version")
    if binary is not None:
        if value is not None or not isinstance(binary, str) or not Path(binary).is_absolute():
            raise ValueError("choose an absolute nginx binary or an upstream version")
        result = subprocess.run([binary, "-v"], stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, errors="replace", timeout=8, check=True)
        match = re.search(r"nginx/(" + VERSION + r")(?=\s|$)", result.stderr + result.stdout)
        value = match.group(1) if match else ""
    if not isinstance(value, str) or not re.fullmatch(VERSION, value):
        raise ValueError("expected an upstream nginx version x.y.z")
    return value


def _version(value: str) -> tuple[int, ...]:
    if not re.fullmatch(VERSION, value):
        raise ValueError("invalid nginx release")
    return tuple(int(piece) for piece in value.split("."))


def patched(version: str, fixes: list[str]) -> bool:
    current = _version(version)
    # A stable branch fix does not fix an earlier patch of the next mainline branch.
    return bool(fixes) and (current >= max(map(_version, fixes)) or any(
        current[:2] == _version(release)[:2] and current >= _version(release) for release in fixes))


class _List(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.items: list[list[str]] = []
        self.fields: list[str] = []

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag == "li":
            self.fields = [""]
        elif tag == "br" and self.fields:
            self.fields.append("")

    def handle_data(self, data: str) -> None:
        if self.fields:
            self.fields[-1] += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "li":
            self.items.append([" ".join(x.split()) for x in self.fields])
            self.fields = []


def parse(html: str, version: str) -> list[dict[str, Any]]:
    parser = _List()
    parser.feed(html)
    parser.close()
    current = _version(version)
    found: dict[str, dict[str, Any]] = {}
    parsed = 0
    for fields in parser.items:
        ids = re.findall(r"\bCVE-\d{4}-\d{4,10}\b", " ".join(fields))
        if not ids:
            continue
        fixed = next((line.partition(":")[2].strip() for line in fields if line.startswith("Not vulnerable:")), "")
        vulnerable = next((line.partition(":")[2].strip() for line in fields if line.startswith("Vulnerable:")), "")
        fixes = [] if fixed.lower() == "none" else [p.strip().removesuffix("+") for p in fixed.split(",")]
        if not all(re.fullmatch(VERSION, v) for v in fixes):
            raise ValueError("unrecognised nginx fixed versions")
        parsed += 1
        if patched(version, fixes):
            continue
        if vulnerable.lower() != "all":
            ranges = [part.strip().split("-") for part in vulnerable.split(",")]
            if any(len(pair) > 2 or not all(re.fullmatch(VERSION, v) for v in pair) for pair in ranges):
                raise ValueError("unrecognised nginx affected range")
            if not any(_version(pair[0]) <= current <= _version(pair[-1]) for pair in ranges):
                continue
        for identifier in ids:
            found[identifier] = dict(id=identifier, ecosystem="nginx", package="nginx", version=version,
                                     fixed=", ".join(fixes), fixes=fixes, source=URL, summary=fields[0][:240],
                                     severity="urgent")
    if not parsed:
        raise ValueError("no recognisable nginx security advisories")
    return list(found.values())


def fetch_page() -> str:
    request = urllib.request.Request(URL, headers={"User-Agent": "dynamic-immunity/advisories"})
    with urllib.request.urlopen(request, timeout=12) as response:
        if response.geturl() != URL:
            raise ValueError("unexpected nginx advisory source")
        data = response.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("nginx advisory page too large")
    return data.decode("utf-8")


def check(settings: dict[str, Any], fetch: Callable[[], str] | None = None) -> list[dict[str, Any]]:
    version = installed(settings)
    return parse((fetch or fetch_page)(), version)
