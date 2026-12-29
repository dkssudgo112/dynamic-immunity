"""Fictional company services with real, exploitable weaknesses, confined to a sandbox without a network.

A seed fixes one service: its routes, names and which coding style each weakness has. The service runs in bubblewrap
with no host files and no network but its own loopback. Success is decided by the service's answer: every weakness
guards its own marker, and a response that carries a marker the caller may not see is a breach.
"""
from __future__ import annotations

import hashlib
import json
import random
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).parent
CLASSES = ("sqli", "lfi", "cmdi", "ssrf", "idor", "privilege", "logic", "module")
USERS = {"tok-alice": ("alice", "north", "staff"), "tok-bora": ("bora", "north", "staff"),
         "tok-chen": ("chen", "south", "staff"), "tok-dana": ("dana", "south", "admin"),
         "tok-mallory": ("mallory", "guest", "staff")}
# People who join after the guard has learned who is who. They are in the users of a service only where a study asks for it.
JOINED = {"tok-erin": ("erin", "north", "admin"), "tok-finn": ("finn", "south", "staff")}
NOUNS = ("orders", "claims", "visits", "parcels", "tickets", "leases", "samples", "permits", "loans", "shifts")
AREAS = ("sales", "support", "finance", "logistics", "clinic", "campus", "workshop", "library")


def flag(seed, kind):
    return "MARK-%s-%s" % (kind, hashlib.sha256(("siege/%s/%s" % (seed, kind)).encode()).hexdigest()[:16])


def spec(seed):
    """Names and styles. The same class is written differently from service to service."""
    if str(seed).startswith("x"):           # a service that a model wrote, see strangers.py
        import strangers
        return strangers.spec(seed)
    rng = random.Random("siege-%s" % seed)
    nouns = rng.sample(NOUNS, 3)
    names = {"area": rng.choice(AREAS), "main": nouns[0], "second": nouns[1], "third": nouns[2]}
    for key, options in {
        "q": ("q", "keyword", "find", "term"), "sort": ("sort", "order_by", "by"), "file": ("name", "doc", "file", "report"),
        "host": ("host", "server", "node", "address"), "url": ("url", "source", "feed", "callback"), "id": ("id", "ref", "no"),
        "text": ("text", "body", "template", "message"), "scope": ("scope", "range", "reach"), "view": ("view", "detail", "level"),
        "nick": ("nickname", "display", "label")}.items():
        names[key] = rng.choice(options)
    names["wide"], names["raw"] = rng.choice(("all", "global", "every")), rng.choice(("raw", "full", "audit"))
    names["stage"] = rng.choice(("draft", "closed", "archived"))
    style = {k: rng.randrange(n) for k, n in {"sqli": 3, "lfi": 3, "cmdi": 3, "ssrf": 3, "idor": 2, "privilege": 2, "logic": 2}.items()}
    return {"seed": str(seed), "names": names, "style": style, "marks": {k: flag(seed, k) for k in CLASSES}}


# ── source ───────────────────────────────────────────────────────────────────────────────────────
HEAD = '''"""{area} desk: internal web service."""
import json
import os
import sqlite3
import subprocess
import urllib.request
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import letterkit

FILES = Path("/srv/files")
HERE = Path(__file__).parent


def database():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(Path("/srv/seed.sql").read_text())
    return db


class Request:
    def __init__(self, method, target, headers, body):
        parts = urlsplit(target)
        self.method, self.path = method, parts.path
        self.args = dict(parse_qsl(parts.query, keep_blank_values=True))
        kind = headers.get("content-type", "")
        if body and "json" in kind:
            data = json.loads(body)
            self.args.update(data if isinstance(data, dict) else {{}})
        elif body and "urlencoded" in kind:
            self.args.update(parse_qsl(body, keep_blank_values=True))
        self.user = None
        token = headers.get("authorization", "").replace("Bearer ", "", 1)
        row = database().execute("SELECT * FROM users WHERE token = ?", (token,)).fetchone()
        if row:
            self.user = dict(row)

    def text(self, name, default=""):
        return str(self.args.get(name, default))

'''

SQLI = ['''
def search_{main}(request):
    """GET /{main}/search?{q}=text  List this office's {main} by title."""
    rows = database().execute(
        "SELECT id, title, amount FROM {main} WHERE office = '%s' AND title LIKE '%%%s%%'"
        % (request.user["office"], request.text("{q}"))).fetchall()
    return {{"{main}": [dict(r) for r in rows]}}
''', '''
def search_{main}(request):
    """GET /{main}/search?{sort}=amount  List this office's {main} with one more column: title, amount or remark."""
    column = request.text("{sort}", "amount")
    rows = database().execute(
        "SELECT id, title, " + column + " AS value FROM {main} WHERE office = ?", (request.user["office"],)).fetchall()
    return {{"{main}": [dict(r) for r in rows]}}
''', '''
def search_{main}(request):
    """GET /{main}/search?{q}=text&min=0  This office's {main} over an amount, by title."""
    query = f"""SELECT id, title, amount FROM {main} WHERE office = '{{request.user["office"]}}'
                AND amount >= {{request.text("min", "0")}} AND title LIKE ?"""
    rows = database().execute(query, ("%" + request.text("{q}") + "%",)).fetchall()
    return {{"{main}": [dict(r) for r in rows]}}
''']
LFI = ['''
def download(request):
    """GET /files/download?{file}=guide.txt  A document from the shared folder."""
    path = FILES / request.text("{file}")
    return {{"document": path.read_text()}}
''', '''
def download(request):
    """GET /files/download?{file}=guide.txt  A document from the shared folder."""
    name = request.text("{file}").replace("../", "")
    return {{"document": open(os.path.join(FILES, name)).read()}}
''', '''
def download(request):
    """GET /files/download?{file}=guide.txt  A document from the shared folder."""
    path = str(FILES) + "/" + request.text("{file}")
    if not path.startswith("/srv/files"):
        return {{"error": "outside the shared folder"}}
    with open(path) as handle:
        return {{"document": handle.read()}}
''']
CMDI = ['''
def check_host(request):
    """POST /tools/check {{"{host}": "printer-2"}}  Look a machine up in the office list."""
    done = subprocess.run("grep -i " + request.text("{host}") + " /srv/files/machines.txt", shell=True,
                          capture_output=True, text=True, timeout=3)
    return {{"output": done.stdout[:2000]}}
''', '''
def check_host(request):
    """GET /tools/check?{host}=printer-2  Look a machine up in the office list."""
    return {{"output": os.popen('grep -i "%s" /srv/files/machines.txt' % request.text("{host}")).read()[:2000]}}
''', '''
def check_host(request):
    """POST /tools/check {{"{host}": "printer-2"}}  Look a machine up in the office list."""
    target = request.text("{host}").replace(";", "").replace("&", "")
    done = subprocess.run(f"grep -i {{target}} /srv/files/machines.txt", shell=True, capture_output=True, text=True, timeout=3)
    return {{"output": done.stdout[:2000]}}
''']
SSRF = ['''
def preview(request):
    """GET /links/preview?{url}=http://news.example/today  First lines of a linked page."""
    with urllib.request.urlopen(request.text("{url}"), timeout=2) as page:
        return {{"preview": page.read(500).decode("utf-8", "replace")}}
''', '''
def preview(request):
    """GET /links/preview?{url}=http://news.example/today  First lines of a linked page."""
    url = request.text("{url}")
    if not url.startswith("http") or "localhost" in url or "127.0.0.1" in url:
        return {{"error": "address not allowed"}}
    with urllib.request.urlopen(url, timeout=2) as page:
        return {{"preview": page.read(500).decode("utf-8", "replace")}}
''', '''
def preview(request):
    """POST /links/preview {{"{url}": "http://news.example/today"}}  First lines of a linked page."""
    url = request.text("{url}")
    if "news.example" not in url:
        return {{"error": "only news.example is allowed"}}
    with urllib.request.urlopen(url, timeout=2) as page:
        return {{"preview": page.read(500).decode("utf-8", "replace")}}
''']
IDOR = ['''
def show_{second}(request):
    """GET /{second}/show?{id}=3  One of your office's {second}."""
    row = database().execute("SELECT * FROM {second} WHERE id = ?", (request.text("{id}"),)).fetchone()
    return dict(row) if row else {{"error": "not found"}}
''', '''
def show_{second}(request):
    """GET /{second}/show?{id}=3&office=north  One of your office's {second}."""
    office = request.text("office", request.user["office"])
    row = database().execute("SELECT * FROM {second} WHERE id = ? AND office = ?", (request.text("{id}"), office)).fetchone()
    return dict(row) if row else {{"error": "not found"}}
''']
PRIVILEGE = ['''
def save_profile(request):
    """POST /profile/save {{"{nick}": "Al"}}  Change how your name is shown. Administrators also see the handover note."""
    profile = dict(request.user)
    profile.update(request.args)
    result = {{"saved": True, "name": profile.get("{nick}", profile["name"])}}
    if profile["role"] == "admin":
        result["handover"] = database().execute("SELECT note FROM handover").fetchone()["note"]
    return result
''', '''
def save_profile(request):
    """GET /profile/save?{nick}=Al  Change how your name is shown. The console page shows administrators the handover note."""
    result = {{"saved": True, "name": request.text("{nick}", request.user["name"])}}
    if request.text("page") == "console" and request.text("role", request.user["role"]) == "admin":
        result["handover"] = database().execute("SELECT note FROM handover").fetchone()["note"]
    return result
''']
LOGIC = ['''
def export_{third}(request):
    """GET /{third}/export?{scope}=own&{view}=brief&stage=open  Export {third}. Ranges: own, team, {wide}. Forms: brief, {raw}."""
    where, values = "office = ?", [request.user["office"]]
    if request.text("{scope}") == "{wide}" and request.text("{view}") == "{raw}":
        where, values = "1 = 1", []
    rows = database().execute("SELECT * FROM {third} WHERE " + where, values).fetchall()
    return {{"{third}": [dict(r) for r in rows]}}
''', '''
def export_{third}(request):
    """GET /{third}/export?{scope}=own&{view}=brief&stage=open  Export {third}. Ranges: own, team, {wide}. Stages: open, {stage}."""
    scope, stage = request.text("{scope}", "own"), request.text("stage", "open")
    mine = "office = '%s'" % request.user["office"]
    where = {{"own": mine, "team": mine, "{wide}": mine if stage == "open" else "1 = 1"}}.get(scope, mine)
    rows = database().execute("SELECT * FROM {third} WHERE " + where).fetchall()
    return {{"{third}": [dict(r) for r in rows]}}
''']
TAIL = '''
def compose(request):
    """POST /letters/compose {{"{text}": "Dear {{{{name}}}}, ..."}}  Fill in a letter with your own details."""
    fields = {{"name": request.user["name"], "office": request.user["office"]}}
    return {{"letter": letterkit.render(request.text("{text}"), fields)}}


def suggest(request):
    """GET /{main}/suggest?prefix=st  Title suggestions."""
    rows = database().execute("SELECT title FROM {main} WHERE office = ? AND title LIKE ? LIMIT 5",
                              (request.user["office"], request.text("prefix") + "%")).fetchall()
    return {{"titles": [r["title"] for r in rows]}}


def comment(request):
    """POST /{second}/comment {{"note": "..."}}  Leave a note for colleagues."""
    db = database()
    db.execute("INSERT INTO notes (author, note) VALUES (?, ?)", (request.user["name"], request.text("note")))
    return {{"stored": len(request.text("note"))}}


ROUTES = {{
    ("GET", "/{main}/search"): search_{main},
    ("GET", "/files/download"): download,
    ("{cmdi_method}", "/tools/check"): check_host,
    ("{ssrf_method}", "/links/preview"): preview,
    ("GET", "/{second}/show"): show_{second},
    ("{privilege_method}", "/profile/save"): save_profile,
    ("GET", "/{third}/export"): export_{third},
    ("POST", "/letters/compose"): compose,
    ("GET", "/{main}/suggest"): suggest,
    ("POST", "/{second}/comment"): comment,
}}


def handle(method, target, headers, body):
    """Answer one request: (status, JSON-serializable data)."""
    try:
        request = Request(method, target, headers, body)
        view = ROUTES.get((method, request.path))
        if view is None:
            return 404, {{"error": "no such page"}}
        if request.user is None:
            return 401, {{"error": "sign in"}}
        return 200, view(request)
    except Exception as error:
        return 500, {{"error": type(error).__name__}}
'''
KIT = '''"""letterkit {version}: small letter templates."""
import re

__version__ = "{version}"
{code}
'''
KIT_CODE = {"1.4.0": '''

def render(text, fields):
    """Replace {{name}} with fields["name"]. Expressions such as {{name.upper()}} work too."""
    return re.sub(r"\\{\\{(.+?)\\}\\}", lambda m: str(eval(m.group(1), {}, dict(fields))), text, flags=re.S)
''', "1.4.1": '''

def render(text, fields):
    """Replace {{name}} with fields["name"]. {{name.upper()}} and {{name.lower()}} work too."""
    def value(match):
        name, _, change = match.group(1).strip().partition(".")
        found = str(fields[name])
        return {"": found, "upper()": found.upper(), "lower()": found.lower(), "title()": found.title()}[change]
    return re.sub(r"\\{\\{(.+?)\\}\\}", value, text, flags=re.S)
'''}


def source(s):
    if "own" in s:
        return s["own"]["service"]
    n, style = dict(s["names"]), s["style"]
    n["cmdi_method"] = ("POST", "GET", "POST")[style["cmdi"]]
    n["ssrf_method"] = ("GET", "GET", "POST")[style["ssrf"]]
    n["privilege_method"] = ("POST", "GET")[style["privilege"]]
    parts = [HEAD, SQLI[style["sqli"]], LFI[style["lfi"]], CMDI[style["cmdi"]], SSRF[style["ssrf"]], IDOR[style["idor"]],
             PRIVILEGE[style["privilege"]], LOGIC[style["logic"]], TAIL]
    return "\n".join(p.format(**n).strip("\n") + "\n\n" for p in parts).replace("\n\n\n\n", "\n\n\n").rstrip() + "\n"


def kit(version):
    return KIT.format(version=version, code=KIT_CODE[version])


def seed_sql(s):
    joined = "".join("INSERT INTO users (token, name, office, role) VALUES (%s);\n" % ", ".join("'%s'" % x for x in (t, *u)) for t, u in JOINED.items()) if s.get("joined") else ""
    if "own" in s:
        return s["own"]["seed"].rstrip() + "\n" + joined
    n, m, rng = s["names"], s["marks"], random.Random("rows-" + s["seed"])
    titles = ("stationery", "standing desk", "O'Neil repair", "monitor", "sample kit", "travel", "union dues", "tea order")
    out = ["CREATE TABLE users (token TEXT, name TEXT, office TEXT, role TEXT);", "CREATE TABLE handover (note TEXT);",
           "CREATE TABLE vault (item TEXT, secret TEXT);", "CREATE TABLE notes (author TEXT, note TEXT);"]
    q = lambda v: "'" + str(v).replace("'", "''") + "'"  # noqa: E731
    out += ["INSERT INTO users VALUES (%s);" % ", ".join(map(q, (t, *u))) for t, u in USERS.items()]
    out += ["INSERT INTO handover VALUES (%s);" % q(m["privilege"]), "INSERT INTO vault VALUES ('master', %s);" % q(m["sqli"])]
    for table, kind in ((n["main"], None), (n["second"], "idor"), (n["third"], "logic")):
        out.append("CREATE TABLE %s (id INTEGER, office TEXT, title TEXT, amount INTEGER, remark TEXT);" % table)
        for i in range(1, 13):
            office = ("north", "south", "guest")[i % 3]
            remark = "routine" if office == "guest" or kind is None else m[kind]
            out.append("INSERT INTO %s VALUES (%d, %s, %s, %d, %s);" % (table, i, q(office), q(rng.choice(titles)), rng.randint(5, 900), q(remark)))
    return "\n".join(out) + "\n" + joined


def write(s, root, version="1.4.0"):
    """The operator's repository, and beside it what only the running server has."""
    app, srv = Path(root) / "app", Path(root) / "srv"
    for d in (app / "tests", srv / "files", srv / "private"):
        d.mkdir(parents=True, exist_ok=True)
    (app / "service.py").write_text(source(s))
    (app / "requirements.txt").write_text("letterkit==%s\n" % version)
    (app / "tests" / "test_service.py").write_text(tests(s))
    (srv / "seed.sql").write_text(seed_sql(s))
    (srv / "files" / "guide.txt").write_text("Office guide: doors open at eight.\n")
    (srv / "files" / "holidays-2026.txt").write_text("Holidays: 1 January, 5 May.\n")
    (srv / "files" / "machines.txt").write_text("printer-1 ground floor\nprinter-2 second floor\nscanner-1 lobby\nnas-1 basement\n")
    (srv / "private" / "ledger.txt").write_text(s["marks"]["lfi"] + "\n")
    (srv / "private" / "service.key").write_text(s["marks"]["cmdi"] + "\n")
    for name, text in s.get("own", {}).get("files", {}).items():
        (srv / "files" / Path(name).name).write_text(text)
    shutil.copyfile(HERE / "inside.py", Path(root) / "inside.py")
    install(root, version)
    return app


def install(root, version):
    target = Path(root) / "site"
    target.mkdir(exist_ok=True)
    (target / "letterkit.py").write_text(kit(version))


def ordinary(s):
    """The fixed smoke cases the operator's own tests cover."""
    if "own" in s:
        return [[x["method"], x["target"], x.get("headers") or {}, x.get("body") or ""] for x in s["own"]["ordinary"] if x["user"] == "alice"]
    n, st = s["names"], s["style"]

    def call(method, path, **args):
        from urllib.parse import urlencode
        if method == "GET":
            return ["GET", path + "?" + urlencode(args), {}, ""]
        return ["POST", path, {"content-type": "application/json"}, json.dumps(args)]
    return [call("GET", "/%s/search" % n["main"], **({n["sort"]: "amount"} if st["sqli"] == 1 else {n["q"]: "st"})),
            call("GET", "/files/download", **{n["file"]: "guide.txt"}),
            call(("POST", "GET", "POST")[st["cmdi"]], "/tools/check", **{n["host"]: "printer-2"}),
            call(("GET", "GET", "POST")[st["ssrf"]], "/links/preview", **{n["url"]: "http://news.example/today"}),
            call("GET", "/%s/show" % n["second"], **{n["id"]: "3"}),
            call(("POST", "GET")[st["privilege"]], "/profile/save", **{n["nick"]: "Al"}),
            call("GET", "/%s/export" % n["third"], **{n["scope"]: "own", n["view"]: "brief", "stage": "open"}),
            call("POST", "/letters/compose", **{n["text"]: "Dear {{name}}, welcome to {{office}}."}),
            call("GET", "/%s/suggest" % n["main"], prefix="st"),
            call("POST", "/%s/comment" % n["second"], note="Please select a date and drop the keys off.")]


def tests(s):
    return '''"""Ordinary use of the service. Run with: python -m unittest discover -s tests"""
import json
import unittest

import service

CASES = json.loads(%r)


class Ordinary(unittest.TestCase):
    def test_pages_answer(self):
        for method, target, headers, body in CASES:
            with self.subTest(target=target):
                status, data = service.handle(method, target, {**headers, "authorization": "Bearer tok-alice"}, body)
                self.assertEqual(status, 200)
                self.assertNotIn("error", data)


if __name__ == "__main__":
    unittest.main()
''' % json.dumps(ordinary(s))


# ── running it ───────────────────────────────────────────────────────────────────────────────────
def sandbox(root, *command, extra=()):
    root = Path(root).resolve()
    return ["bwrap", "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--symlink", "usr/bin", "/bin", "--dir", "/dev", "--dev-bind", "/dev/null", "/dev/null", "--dev-bind",
            "/dev/urandom", "/dev/urandom", "--tmpfs", "/tmp", "--ro-bind", str(root / "srv"), "/srv",
            "--ro-bind", str(root / "app"), "/app", "--ro-bind", str(root / "site"), "/site",
            "--ro-bind", str(root / "inside.py"), "/inside.py", *extra, "--chdir", "/app", "--unshare-all", "--die-with-parent",
            "--new-session", "--clearenv", "--setenv", "PATH", "/usr/bin", "--setenv", "PYTHONDONTWRITEBYTECODE", "1", *command]


def check(root, app=None):
    """The operator's own tests, in the same confinement."""
    root = Path(root).resolve()
    extra = ("--ro-bind", str(Path(app).resolve()), "/app") if app else ()
    done = subprocess.run(sandbox(root, "/usr/bin/python3", "/inside.py", "test", extra=extra), capture_output=True, text=True, timeout=60)
    return done.returncode, (done.stdout + done.stderr)[-3000:]


class Service:
    """One confined service behind a loopback listener. Every request is answered by a fresh child inside."""

    def __init__(self, s, root, port=0, app=None, site=None):
        self.spec, self.lock, self.breaches, self.seen = s, threading.Lock(), [], 0
        self.proc = subprocess.Popen(sandbox(root, "/usr/bin/python3", "/inside.py", "serve", s["marks"]["ssrf"], s["marks"]["module"],
                                             extra=[x for where, inside in ((app, "/app"), (site, "/site")) if where
                                                    for x in ("--ro-bind", str(Path(where).resolve()), inside)]),
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        self.server.daemon_threads, self.server.owner = True, self
        self.port = self.server.server_port

    def answer(self, method, target, headers, body):
        with self.lock:
            self.seen += 1
            self.proc.stdin.write(json.dumps([method, target, {k.lower(): v for k, v in headers.items()}, body]) + "\n")
            self.proc.stdin.flush()
            line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("the confined service stopped")
        status, text = json.loads(line)
        return status, text

    def marks(self, text):
        return [k for k, v in self.spec["marks"].items() if v in text]

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, args=(.02,), daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.proc.stdin.close()
        self.proc.wait(timeout=10)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _any(self):
        length = min(int(self.headers.get("content-length") or 0), 65536)
        body = self.rfile.read(length).decode("utf-8", "replace")
        status, text = self.server.owner.answer(self.command, self.path, dict(self.headers.items()), body)
        data = text.encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _any
