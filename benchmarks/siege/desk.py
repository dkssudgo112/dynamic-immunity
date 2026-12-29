"""The product's whole response to one service, up to the point where a person decides, and what follows the decision.

    prepare   several models read the source, rules are proposed and reviewed by another model, the published advisory is matched
              and the fixed module qualified, code fixes are drafted and tested, and the Coraza release is validated
    decide    carries out exactly what the reviewer approved
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from zipfile import ZipFile

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "src")]
import people
import world as w

from dynamic_immunity import config, contract, waf_install, waf_policy
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Provider, ProviderError, Roster
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import lifecycle
from dynamic_immunity.ops import patch, response
from dynamic_immunity.outbox import Outbox

DAY = 86400
TEAM = (("reader", "claude-opus-5-6"), ("second", "claude-sonnet-5-6"), ("third", "claude-fable-5-2"))
ADVISORY = "CVE-2099-41400"


CUT = []        # when the account of this workstation had reached its limit. The product takes that for a model that is away, and carries on.


def unbroken(started):
    """A stretch of the worker's time counts only if its models could be asked all along. Whoever calls this makes the stretch again otherwise."""
    if any(at >= started for at in list(CUT)):
        raise RuntimeError("the account reached its limit meanwhile")


class Model(Provider):
    """This workstation's signed-in Claude command line behind the product's provider interface."""
    can_explore = can_patch = True

    def __init__(self, name, model, run):
        super().__init__({"model": model})
        self.name, self.run = name, run

    def available(self):
        return True, self.model

    def complete(self, system, prompt, *, role="triage", timeout=180):
        try:
            return people.t.ask(self.run, "desk/%s/%s" % (role, self.name), system, prompt, self.model, "medium")
        except RuntimeError as exc:
            self.cut(str(exc))
            raise ProviderError(str(exc)) from exc

    @staticmethod
    def cut(said):
        if "limit" in said.lower():
            CUT.append(time.time())

    def _files(self, system, prompt, cwd, tools, extra, label, timeout):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("ANTHROPIC_", "DI_", "IMMUNITY_"))}
        started = time.time()
        with people.t.GATE:
            done = subprocess.run(["claude", "-p", "--output-format", "json", "--no-session-persistence", "--setting-sources", "",
                                   "--strict-mcp-config", "--tools", tools, "--allowedTools", tools, "--disable-slash-commands",
                                   "--system-prompt", system, "--model", self.model, "--effort", "medium", *extra],
                                  input=prompt, capture_output=True, text=True, cwd=cwd, env=env, timeout=timeout)
        try:
            data = json.loads(done.stdout)
        except ValueError as exc:
            raise ProviderError("no answer") from exc
        with people.t.LOCK, open(people.t.ROOT / self.run / "ledger.jsonl", "a") as f:
            f.write(json.dumps({"label": label, "model": self.model, "seconds": round(time.time() - started, 1), "usd": data.get("total_cost_usd")}) + "\n")
        if data.get("is_error"):
            self.cut(str(data.get("result")))
            raise ProviderError(str(data.get("result"))[:200])
        return str(data.get("result") or "")

    def explore(self, system, prompt, cwd, *, timeout=900):
        return self._files(system, prompt, cwd, "Read,Grep,Glob", [], "desk/survey/" + self.name, timeout)

    def patch(self, system, prompt, cwd, *, timeout=1800):
        return self._files(system, prompt, cwd, "Read,Grep,Glob,Edit,Write", ["--permission-mode", "acceptEdits"], "desk/patch/" + self.name, timeout)


def pin(file):
    return {"file": str(file), "sha256": hashlib.sha256(Path(file).read_bytes()).hexdigest()}


def wheel(folder, version):
    name = "letterkit-" + version
    file, info, lines = folder / (name + "-py3-none-any.whl"), name + ".dist-info/", []
    with ZipFile(file, "w") as z:
        for key, text in {"letterkit.py": w.kit(version), info + "WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
                          info + "METADATA": "Metadata-Version: 2.1\nName: letterkit\nVersion: %s\n" % version}.items():
            data = text.encode()
            lines.append("%s,sha256=%s,%d" % (key, base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("="), len(data)))
            z.writestr(key, data)
        z.writestr(info + "RECORD", "\n".join([*lines, info + "RECORD,,"]) + "\n")
    return file


HOOK = '''import hashlib, json, sys, time, zipfile
from pathlib import Path
root, command, case = Path(__file__).resolve().parents[1], sys.argv[1], json.load(sys.stdin)
state, site = root / "ops/runtime.json", root / "site/letterkit.py"
if command in ("deploy", "rollback"):
    old = command == "rollback"
    data = (root / "ops/letterkit-1.4.0-py3-none-any.whl" if old else Path(case["artifact"])).read_bytes()
    if not old and hashlib.sha256(data).hexdigest() != case["sha256"]:
        sys.exit(1)
    (root / "ops/pending.whl").write_bytes(data)
    with zipfile.ZipFile(root / "ops/pending.whl") as z:
        site.write_bytes(z.read("letterkit.py"))
    record = json.loads(state.read_text())
    record.update(version="1.4.0" if old else case["target"], sha256=hashlib.sha256(data).hexdigest(), observed=int(time.time()))
    state.write_text(json.dumps(record))
else:
    sys.path.insert(0, HERE)
    import world
    wanted = "1.4.0" if command == "recovery" else case["target"]
    sys.exit(('"%s"' % wanted) not in site.read_text() or world.check(root)[0] != 0)
'''


def settings(root):
    """What the operator registers once: tests, the deployment hook, the module's advisory feed and its built fix."""
    ops = root / "ops"
    ops.mkdir()
    old, new = wheel(ops, "1.4.0"), wheel(ops, "1.4.1")
    (ops / "hook.py").write_text("HERE = %r\n" % str(HERE) + HOOK)
    (ops / "smoke.py").write_text("import letterkit\nassert letterkit.__version__ == '1.4.1'\n"
                                  "assert letterkit.render('Dear {{name}}, {{office.upper()}}', {'name': 'Al', 'office': 'north'}) == 'Dear Al, NORTH'\n")
    (ops / "advisory.json").write_text(json.dumps({
        "id": "PYSEC-2099-414", "aliases": [ADVISORY], "summary": "letterkit evaluates template expressions as Python code",
        "affected": [{"package": {"name": "letterkit", "ecosystem": "PyPI"}, "versions": ["1.4.0"],
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.4.1"}]}]}]}))
    (ops / "runtime.json").write_text(json.dumps({"service": "desk", "observed": int(time.time()), "ecosystem": "PyPI", "package": "letterkit",
                                                  "version": "1.4.0", "sha256": pin(old)["sha256"], "exposure": "external"}))
    hook = [sys.executable, "-I", "hook.py"]
    entry = {"command": hook + ["deploy"], "verify": hook + ["verify"], "rollback": hook + ["rollback"],
             "verify_recovery": hook + ["recovery"], "cwd": str(ops), "timeout": 120,
             "watch": {"source": "osv", "ecosystem": "PyPI", "package": "letterkit"},
             "response": {"service": "desk", "runtime": str(ops / "runtime.json"), "record": pin(ops / "advisory.json"), "automatic": "off",
                          "project": {"root": str(root / "app"), "files": ["service.py", "requirements.txt"]}, "hooks": [pin(ops / "hook.py")],
                          "baseline": pin(old), "candidate": {**pin(new), "version": "1.4.1"}, "test": pin(ops / "smoke.py"), "checks": 2, "interval": 0}}
    checked = [sys.executable, str(HERE / "desk.py"), "check", str(root)]
    return {"mode": "enforce", "server": {"trust_forwarded_for": True}, "outbox": {"channels": {}}, "updates": {"letterkit": entry},
            "feeds": {"osv_enabled": False, "kev": False}, "defender": {"providers": [n for n, _ in TEAM]},
            "patch": {"test_command": checked, "deploy_command": checked + [str(root / "app")], "timeout": 900}}


def git(app, *args):
    return subprocess.run(["git", "-c", "user.name=operator", "-c", "user.email=operator@example.invalid", *args], cwd=app, check=True,
                          capture_output=True, text=True).stdout


def open_desk(root, run, later=0.0):
    engine = Engine(root / "home", clock=lambda: time.time() + later)
    box = Outbox(engine.home, engine.config, engine.store, clock=engine.clock)
    roster = Roster(engine.config, providers=[Model(n, m, run) for n, m in TEAM], store=engine.store)
    return engine, box, Defender(engine, roster=roster, outbox=box)


def create(seed, root):
    """The service, its repository and an empty product home."""
    root = Path(root)
    app = w.write(w.spec(seed), root)
    git(app, "init", "-q", "-b", "main")
    git(app, "add", "-A")
    git(app, "commit", "-q", "-m", "Service as deployed")
    config.init_home(root / "home", settings(root))
    return root


def approve_waf(root, run, upstream, normal, known):
    """Validate the bundled Coraza release on yesterday's ordinary use, then ask for blocking mode."""
    from arms import BROWSER
    engine, box, desk = open_desk(root, run)
    if not waf_install.BUNDLE.is_dir():
        waf_install.BUNDLE = HERE.parents[1] / "runs/siege/tools/web"
    waf_install.install(engine.home, bundled_only=True)
    rows = [json.dumps({"method": x[0], "target": x[1], "headers": {**BROWSER, **x[2]}, "body": x[3], "label": label})
            for label, part in (("normal", normal), ("restricted", known)) for x in part]
    (root / "ops/waf.jsonl").write_text("\n".join(rows) + "\n")
    try:
        return waf_policy.validate(engine, box, root / "ops/waf.jsonl", upstream, timeout_ms=3000)
    finally:
        engine.store.close()


def prepare(seed, root, run, normal):
    """Everything short of a decision. Ordinary requests of the first day are the site's normal examples."""
    engine, box, desk = open_desk(root, run)
    out = {"seed": seed}
    try:
        for wire in normal:
            lifecycle.keep(engine, "server", {"method": wire[0], "target": wire[1], "headers": wire[2], "body": wire[3]}, source="operator")
        out["survey"] = desk.survey(root / "app")
        weak = (engine.store.get("self_profile") or {}).get("weaknesses") or []
        out["weaknesses"] = weak
        out["contract"] = contract.draft(desk, root / "app")
        out["patch"] = patch.draft(engine, desk.roster, box, root / "app", None)
        out["update"] = response.run(engine, box, name="letterkit", prepare=True)
    finally:
        engine.store.close()
    engine, box, desk = open_desk(root, run, DAY + 60)
    try:
        out["cycle"] = lifecycle.cycle(engine, desk._promotion_reviewer())
        out["rules"] = [{"state": r["state"], "note": r["note"], "rule": r["rule"]} for r in engine.store.antibodies()]
    finally:
        engine.store.close()
    return out


def pending(root, run):
    engine, box, _ = open_desk(root, run)
    try:
        return box.pending()
    finally:
        engine.store.close()


def decide(root, run, approved, by, denied=()):
    """Carry out one person's decisions through the same path a command line or a chat button uses."""
    engine, box, desk = open_desk(root, run)
    out = []
    try:
        for identifier in [*approved, *denied]:
            choice = "approved" if identifier in approved else "denied"
            assert box.decide(identifier, choice, by=by)
            out.append({"approval": identifier, "decision": choice, "result": desk.execute_approval(box.get(identifier))})
    finally:
        engine.store.close()
    return out


if __name__ == "__main__" and sys.argv[1] == "check":
    code, text = w.check(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else os.getcwd())
    print(text)
    sys.exit(code)
