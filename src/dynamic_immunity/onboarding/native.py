"""Trusted host callbacks. Caller identity comes from the authenticating product, never from a model."""
from __future__ import annotations

import os
import re
import sys

from ..control import gates
from ..control.model import require
from .plugins import NATIVES

REVISION = re.compile("(?:[0-9a-f]{40}|[0-9a-f]{64})")
JENKINS = """// Place in a trusted Jenkins shared library. Use an administrator-owned agent and executable.
def call(Closure approvedWork) {
    withCredentials([string(credentialsId: 'di-site-client', variable: 'DI_SITE_CLIENT')]) {
        sh(label: 'Check deployment policy', script: '/opt/dynamic-immunity/hooks/di-jenkins')
    }
    approvedWork()
}
"""


def generate(directory, identifier):
    filename = NATIVES[identifier][0]
    code = """#!/usr/bin/env python3
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from product import Product
from dynamic_immunity.onboarding.native import run
raise SystemExit(run(Product))
"""
    gates.atomic_write(directory / filename, code.encode())
    (directory / filename).chmod(0o700)
    if identifier == "jenkins-deploy":
        folder = directory / "vars"
        folder.mkdir(mode=0o700)
        gates.atomic_write(folder / "diDeploy.groovy", JENKINS.encode())


def _ref(old, new, ref):
    require(REVISION.fullmatch(old) and REVISION.fullmatch(new) and len(old) == len(new))
    require(old != new and len(ref) <= 512 and ref.startswith("refs/") and ref.isprintable())
    verb = "create" if not old.strip("0") else "delete" if not new.strip("0") else "update"
    if ref in ("refs/heads/main", "refs/heads/master") or ref.startswith("refs/heads/release/"):
        branch = "protected"
    elif ref.startswith("refs/heads/"):
        branch = "branch"
    elif ref.startswith("refs/tags/"):
        branch = "tag"
    else:
        branch = "other"
    return {"change": verb, "category": branch, "ref": ref, "old": old, "new": new}


def git_updates(source):
    rows = []
    while True:
        line = source.readline(1025)
        if not line:
            break
        require(line.endswith(b"\n") and len(line) <= 1024 and len(rows) < 128)
        old, new, ref = line[:-1].decode("utf-8").split(" ")
        rows.append(_ref(old, new, ref))
    require(rows)
    return rows


def gerrit(argv):
    require(len(argv) in (12, 14))
    fields = dict(zip(argv[::2], argv[1::2]))
    required = {"--project", "--refname", "--uploader", "--uploader-username", "--oldrev", "--newrev"}
    require(len(fields) * 2 == len(argv) and set(fields) in (required, required | {"--cmdref"}))
    row = _ref(fields["--oldrev"], fields["--newrev"], fields["--refname"])
    row["project"] = fields["--project"]
    if "--cmdref" in fields:
        row["cmdref"] = fields["--cmdref"]
    return fields["--uploader-username"], row


def deployment(env):
    body = {"job": env["JOB_NAME"], "build": env["BUILD_NUMBER"],
            "environment": env["DI_DEPLOY_ENV"], "approval": env["DI_CHANGE_APPROVED"]}
    require(body["job"] and body["build"].isdecimal() and body["environment"]
            and body["approval"] in ("yes", "no"))
    return env["DI_JENKINS_ACTOR"], body


def managed_hook(client, identifier, argv):
    """The product owns the operation and identity. A remote check can only add a veto."""
    target = NATIVES[identifier][2]
    if identifier == "linux-open":
        from .file_gate import serve

        class Host:
            def __init__(self):
                self.binding = {"mode": "gate"}

            @staticmethod
            def before_openFile(actor, body):
                return body["trusted"] is True and client.permits(target, actor=actor)

        serve(Host(), argv)
        return False
    if identifier == "gerrit-review":
        actor, _ = gerrit(argv)
    elif identifier == "git-receive":
        require(not argv)
        git_updates(sys.stdin.buffer)
        actor = os.environ["DI_GIT_ACTOR"]
    elif identifier == "jenkins-deploy":
        require(not argv)
        actor, context = deployment(os.environ)
        if context["approval"] != "yes":
            return False
    else:
        return False
    require(actor and actor == actor.strip() and actor.isprintable())
    return client.permits(target, actor=actor)


def run(product):
    """Exit nonzero on every missing identity, malformed input, site failure or veto."""
    try:
        identifier = product.binding["interface"]["plugin"]["id"]
        # This callback is a secondary veto inside a trusted server hook after product authentication.
        connector = product(None, gate_env="DI_SITE_CLIENT", port=int(os.environ["DI_SITE_PORT"]),
                            authorize=lambda actor, action, data: True)
        if identifier == "git-receive":
            actor = os.environ["DI_GIT_ACTOR"]
            allow = all(connector.before_push(actor, body) for body in git_updates(sys.stdin.buffer))
        elif identifier == "gerrit-review":
            actor, body = gerrit(sys.argv[1:])
            allow = connector.before_push(actor, body)
        elif identifier == "jenkins-deploy":
            actor, body = deployment(os.environ)
            allow = connector.before_deploy(actor, body)
        elif identifier == "linux-open":
            from .file_gate import serve
            serve(connector, sys.argv[1:])
            return 1
        else:
            allow = False
    except (ValueError, TypeError, KeyError, OSError, AttributeError):
        allow = False
    if not allow:
        print("Operation refused by the registered local gate.", file=sys.stderr)
    return 0 if allow else 1
