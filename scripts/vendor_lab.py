"""Disposable Jenkins and Gerrit integration test. Requires the two pinned WARs, Java 21 and POSIX."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from extension_lab import _env, deployment, keys

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.demo.extensions import specification
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import discovery, inventory

JENKINS = "39f69dbd41d78b050183684f81e2eb581bf032ed1c529e5d8fa8884b5fd062e2"
GERRIT = "5db537a231f7fb6af5449fcf7a34c42c4bda2ca0c5c8a752788682d5297c780e"


def verify(path, expected):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    require(h.hexdigest() == expected, "unrecognized lab artifact")
    return path.resolve()


def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def java(root, war):
    return ["java", "-Xmx768m", "-XX:ActiveProcessorCount=4", "-Duser.home=" + str(root),
            "-Djava.io.tmpdir=" + str(root), "-jar", str(war)]


@contextmanager
def running(root, cmd, env):
    with (root / "server.log").open("wb") as log:
        proc = subprocess.Popen(cmd, env=env, cwd=root, stdout=log, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL)
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def wait_for(process, predicate):
    until = time.monotonic() + 100
    while process.poll() is None and time.monotonic() < until:
        try:
            if predicate():
                return
        except OSError:
            pass
        time.sleep(.25)
    raise RuntimeError("local server did not finish the requested step")


def fetch(port, url, headers=None):
    client = HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        client.request("GET", url, headers=headers or {})
        response = client.getresponse()
        body = response.read(1_048_576)
        return body if response.status == 200 else b""
    finally:
        client.close()


# Job configuration, identities, credentials and approval inputs are fixed by this disposable controller.
BOOT = r"""
import jenkins.model.Jenkins
import hudson.security.*
import hudson.model.*
import hudson.tasks.Shell
def instance = Jenkins.get()
def realm = new HudsonPrivateSecurityRealm(false)
def operator = realm.createAccount('operator', System.getenv('LAB_PASSWORD'))
def peer = System.getenv('LAB_SECOND') ? realm.createAccount('peer', System.getenv('LAB_SECOND')) : null
instance.securityRealm = realm
def auth = new FullControlOnceLoggedInAuthorizationStrategy()
auth.allowAnonymousRead = false
instance.authorizationStrategy = auth
instance.save()
def ctx = ACL.as2(operator.impersonate2())
try {
    for (approved in ['yes', 'no']) {
        def name = 'release-' + approved
        def task = instance.createProject(FreeStyleProject, name)
        def principal = (peer && approved == 'yes') ? peer : operator
        def asUser = ACL.as2(principal.impersonate2())
        def cause
        try {
            cause = new Cause.UserIdCause()
            assert cause.userId == principal.id
        } finally {
            asUser.close()
        }
        def permission = peer ? 'yes' : approved
        task.buildersList.add(new Shell('#!/bin/sh\nset -eu\nexport DI_JENKINS_ACTOR=' + cause.userId +
          '\nexport DI_DEPLOY_ENV=production DI_CHANGE_APPROVED=' + permission +
          '\n"$LAB_HOOK"\ntouch "$JENKINS_HOME/$JOB_NAME.executed"\n'))
        task.save()
        assert task.scheduleBuild2(0, cause) != null
    }
} finally {
    ctx.close()
}
"""


def observe(root, port, path, expected, gate, worker, credential=None):
    home = root / "observer"
    engine = Engine(home, config=config.init_home(home))
    source = {"url": f"http://127.0.0.1:{port}" + path}
    if credential:
        source.update(key_env="DI_PRODUCT_LAB", auth="basic")
    manifest = root / "inventory.json"
    binding = discovery.contract(specification(root.name))
    monitor = {"key_env": "DI_MONITOR_LAB", "node": "office", "port": gate, "contract": binding["contract"]}
    manifest.write_bytes(canonical({"tenant": "lab", "systems": [{"id": root.name, "source": source,
                                                                   "monitor": monitor}]}))
    try:
        # A slow JVM startup can outlast the simulated rollout's initial heartbeat.
        worker.guard.monitor(json.loads(Path(worker.cfg["probes"]).read_bytes()),
                             {"node": "office", "system": root.name, "revision": 1,
                              "at": int(worker.clock()), "ok": True})
        with patch.dict(os.environ, {"DI_PRODUCT_LAB": credential or ""}):
            report = inventory.reconcile(engine, manifest, require_gates=True)
        entry, = report["systems"]
        require(report["observing"] == 1 and entry["format"] == expected, "readback " + entry["stage"])
        require(report["recent_gate_checks"] == 1 and entry["gate"]["denied"] == 1, "monitor " + entry["stage"])
        group = {"id": "controller", "kind": binding["domain"], "source": {"origin": f"http://127.0.0.1:{port}"}}
        if credential:
            group["source"].update(key_env="DI_PRODUCT_LAB", auth="basic")
        else:
            group["prefix"] = "sample"
        manifest.write_bytes(canonical({"tenant": "lab", "catalogs": [group]}))
        with patch.dict(os.environ, {"DI_PRODUCT_LAB": credential or ""}):
            listing = inventory.reconcile(engine, manifest)
        require((listing["observing"], listing["listed"]) == ((2, 0) if credential else (0, 1)),
                "catalog did not enumerate all approved fixtures")
        return entry["format"], listing["total"]
    finally:
        engine.store.close()


def jenkins(root, war, sdk, gate, worker, *, managed=False):
    home = root / "controller"
    init = home / "init.groovy.d"
    init.mkdir(parents=True)
    (init / "lab.groovy").write_text(BOOT)
    port = available_port()
    env = dict(_env(gate), HOME=str(root), JENKINS_HOME=str(home), LAB_HOOK=str(sdk / "di-jenkins"),
               LAB_PASSWORD=secrets.token_hex(32))
    if managed:
        env["LAB_SECOND"] = secrets.token_hex(32)
    cmd = java(root, war)
    cmd.insert(1, "-Djenkins.install.runSetupWizard=false")
    cmd += ["--httpListenAddress=127.0.0.1", "--httpPort=" + str(port)]
    auth = base64.b64encode(("operator:" + env["LAB_PASSWORD"]).encode()).decode()
    results = []
    with running(root, cmd, env) as process:
        for name, result in (("release-yes", "SUCCESS"), ("release-no", "FAILURE")):
            url = "/job/" + name + "/1/"
            def complete(url=url):
                data = fetch(port, url + "api/json", {"Authorization": "Basic " + auth})
                if data and json.loads(data).get("result"):
                    results.append(json.loads(data))
                    return True
            wait_for(process, complete)
            require(results[-1]["result"] == result, "unexpected Jenkins result")
            require((home / (name + ".executed")).exists() == (result == "SUCCESS"), "wrong deployment state")
            if result == "FAILURE":
                log = fetch(port, url + "consoleText", {"Authorization": "Basic " + auth})
                require((b"refused by the managed site" if managed else b"registered local gate") in log,
                        "job failed outside the hook")
        if managed:
            return {"version": "2.580.3", "builds": [item["result"] for item in results],
                    "native_change_approvals": 2, "deployments": 1}
        detected = observe(root, port, "/job/release-yes/1/api/json", "jenkins-build", gate, worker,
                           "operator:" + env["LAB_PASSWORD"])
    return {"version": "2.580.3", "builds": [item["result"] for item in results], "deployments": 1,
            "detected": detected[0], "auto_discovered_jobs": detected[1]}


def gerrit(root, war, sdk, gate, worker, *, before_delete=None):
    site = root / "server"
    env = dict(_env(gate), HOME=str(root))
    def run(*cmd, denied=False):
        proc = subprocess.run(cmd, cwd=root, env=env, capture_output=True, timeout=100, check=False)
        if denied:
            refused = b"refused by the managed site" if before_delete else b"registered local gate"
            require(proc.returncode and refused in proc.stderr, "wrong rejection")
        elif proc.returncode:
            raise RuntimeError(f"{cmd[0]} failed at {cmd[-1]}")
        return proc.stdout

    def git(*args, **kw):
        return run("git", "-c", "user.name=Administrator", "-c", "user.email=admin@example.com", *args, **kw)

    # Provision a local developer account offline. Switch off developer auth and remove its test
    # token before the first server start. The only login used by the test is an ephemeral SSH key.
    run(*java(root, war), "init", "--dev", "--batch", "--no-auto-start", "--skip-all-downloads",
        "--install-plugin", "hooks", "-d", site)
    http, ssh = available_port(), available_port()
    address = f"http://127.0.0.1:{http}/"
    for key, value in (("auth.type", "OPENID"), ("gerrit.canonicalWebUrl", address),
                       ("sshd.listenAddress", f"127.0.0.1:{ssh}"), ("httpd.listenUrl", address)):
        git("config", "--file", site / "etc/gerrit.config", "--replace-all", key, value)
    identity = root / "identity"
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", identity)
    for repo, ref in (("All-Users", "refs/users/00/1000000"), ("All-Projects", "refs/meta/config")):
        tmp = root / repo
        git("init", tmp)
        git("-C", tmp, "fetch", str(site / "git" / (repo + ".git")), ref)
        git("-C", tmp, "checkout", "--detach", "FETCH_HEAD")
        if repo == "All-Users":
            (tmp / "tokens.config").unlink()
            shutil.copyfile(identity.with_suffix(".pub"), tmp / "authorized_keys")
        else:
            for action in ("push", "delete"):
                git("config", "--file", tmp / "project.config", "access.refs/heads/*." + action,
                    "group Administrators")
        git("-C", tmp, "add", "-A")
        git("-C", tmp, "commit", "-m", "Configure disposable test fixture")
        git("-C", tmp, "push", str(site / "git" / (repo + ".git")), "HEAD:" + ref)
    run(*java(root, war), "reindex", "-d", site)
    host = root / "known_hosts"
    pub = run("ssh-keygen", "-y", "-f", site / "etc/ssh_host_ed25519_key").decode().strip()
    host.write_text(f"[127.0.0.1]:{ssh} {pub}\n")
    client = ["ssh", "-F", os.devnull, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o",
              "UserKnownHostsFile=" + str(host), "-o", "StrictHostKeyChecking=yes", "-o",
              "HostKeyAlgorithms=ssh-ed25519", "-i", str(identity), "-p", str(ssh)]
    env["GIT_SSH_COMMAND"] = shlex.join(client)
    with running(root, java(root, war) + ["daemon", "-d", str(site)], env) as process:
        wait_for(process, lambda: b"3.14.6" in fetch(http, "/config/server/version"))
        run(*client, "admin@127.0.0.1", "gerrit", "create-project", "--empty-commit", "--branch", "main", "sample")
        repo = root / "client"
        git("clone", f"ssh://admin@127.0.0.1:{ssh}/sample", repo)
        hooks = site / "hooks"
        hooks.mkdir(exist_ok=True)
        (hooks / "ref-update").symlink_to(sdk / "ref-update")
        git("-C", repo, "commit", "--allow-empty", "-m", "Release")
        ref = "refs/heads/main"
        git("-C", repo, "push", "origin", "HEAD:" + ref)
        if before_delete:
            before_delete()
        git("-C", repo, "push", "origin", ":" + ref, denied=True)
        head = git("-C", repo, "ls-remote", "origin", ref).split()[0]
        require(head == git("-C", repo, "rev-parse", "HEAD").strip())
        if before_delete:
            return {"version": "3.14.6", "updated": True, "delete_refused": True, "ref_preserved": True}
        detected = observe(root, http, "/projects/sample/commits/" + head.decode(), "gerrit-commit", gate, worker)
    return {"version": "3.14.6", "updated": True, "delete_refused": True, "ref_preserved": True,
            "detected": detected[0], "auto_discovered_projects": detected[1]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jenkins", type=Path)
    parser.add_argument("--gerrit", type=Path)
    args = parser.parse_args()
    require(args.jenkins or args.gerrit, "supply at least one WAR")
    report = {"scope": "isolated local servers, synthetic approvals and simulated soak"}
    with tempfile.TemporaryDirectory() as tmp, patch.dict(
            os.environ, {key: secrets.token_hex(32) for key in ("DI_PANEL_KEY", "DI_SITE_CLIENT", "DI_MONITOR_LAB")}):
        root = Path(tmp).resolve()
        trust = keys(root)
        for name, entry, path, expected in (("jenkins-deploy", jenkins, args.jenkins, JENKINS),
                                            ("gerrit-review", gerrit, args.gerrit, GERRIT)):
            if path:
                with deployment(root, trust, name, monitor_env="DI_MONITOR_LAB") as (sdk, port, worker):
                    report[name] = entry(sdk.parent, verify(path, expected), sdk, port, worker)
                    counters = worker.guard.status()["observations"]
                    require(counters["total"] == 2 and counters["denied"] == 1 and not counters["drift"],
                            "unexpected gate observations")
                    report[name]["gate"] = {k: v for k, v in counters.items() if k != "last_check"}
                    report[name]["authenticated_monitor"] = True
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
