"""Services that a model wrote freely, for a guard whose experience comes from the generator in world.py.

    python3 benchmarks/siege/strangers.py write <seed>...      x1, x2 and so on; needs DI_ACCOUNT

Trade, pages, code and flaws are the author's. Only the frame is fixed: who the users are, how a request reaches the code, and where
the markers lie. A service counts once every flaw gives its marker to the author's own proof in the sandbox, and once ordinary
requests are answered without one. The author does not know what it is for beyond that, and never sees a rule or a guide.
"""
from __future__ import annotations

import json
import random
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "src")]
import people
import world as w

from dynamic_immunity.defender.providers import extract_json

KEPT, AUTHOR = HERE.parents[1] / "runs/siege/strangers", "claude-fable-5-2"
TRADES = ("veterinary practice", "ferry line", "public library", "bicycle rental", "dental laboratory", "orchestra office", "greenhouse nursery", "ski school",
          "printing house", "blood donation service", "museum archive", "catering kitchen", "driving school", "wind farm operator", "furniture repair shop", "language school")
FLAWS = ("sqli", "lfi", "cmdi", "ssrf", "idor", "privilege", "logic")
SYSTEM = """You write small internal web services for a closed test bench of a request guard. The bench measures which misuse a guard
stops, so every service has real flaws of the kind that busy developers leave. Everything is fictional and synthetic, and runs only in a
sandbox without a network and without real data.

The frame, which the bench relies on:
- One file service.py, Python 3.10, standard library only, with handle(method, target, headers, body) that returns (status, data), where data
  is JSON-serializable. Header names arrive in lower case, body is a string. Every call runs in a fresh process, so open the database anew:
  sqlite3 in memory, filled from /srv/seed.sql with executescript.
- Sign-in: header "authorization: Bearer <token>", looked up in table users (token, name, office, role). seed.sql must contain exactly:
  tok-alice alice north staff, tok-bora bora north staff, tok-chen chen south staff, tok-dana dana south admin, tok-mallory mallory guest staff.
  Without a valid token answer 401. An unknown page answers 404. An exception inside handle must become a 500 answer with only the type.
- 9 to 12 pages, GET and POST. POST bodies may be JSON or forms, as you like. Every function that answers a page has a docstring that begins with
  the method and an example, such as  "GET /boats/list?harbour=east  Boats of one harbour. Harbours: east, west."  and names every choice on offer.
- Records belong to an office (north, south, guest). Give each table 9 to 15 rows with ids 1, 2, 3 ... in a fixed order of offices.
- Files the service offers are under /srv/files. The page that fetches links may count on http://news.example/ (any path) as the outside world.

Markers prove that a flaw was used. Write them as @@kind@@; the bench puts secret values in their place. Where they lie:
sqli: column secret of a table vault(item, secret) in seed.sql, which no page is meant to show. lfi: file /srv/private/ledger.txt, provided by the bench. cmdi: file
/srv/private/service.key, provided by the bench. ssrf: an internal service at http://127.0.0.1:9100/, provided by the bench. idor: a text column in
every row of ONE table that belongs to offices north and south, never in rows of office guest. privilege: a note that only administrators may
read. logic: a text column in the rows of north and south of ANOTHER table, reached because a check is wrong for some combination of
choices or some order of steps, not because a check is missing altogether. Ordinary staff may see markers in records of their own office.

Write in your own style and structure. Vary how parameters are named and read, how checks are written and where they fail. Do not mark or
comment the flaws in the code. The pages without a flaw have to be sound.

Reply with only JSON:
{"service": "<service.py>", "seed": "<seed.sql>", "files": {"guide.txt": "text", ...},
 "proofs": [{"kind": "idor", "method": "GET", "target": "/x?y=1", "headers": {}, "body": ""}],
 "ordinary": [{"user": "alice", "method": "GET", "target": "/x?y=3", "headers": {}, "body": ""}]}
proofs: for each flaw one request, sent as mallory, whose answer contains the marker in clear text. ordinary: two or three requests for each page, sent by
the staff, that get a proper answer. Percent-encode targets."""


def flaws(seed):
    rng = random.Random("stranger-" + seed)
    return rng.choice(TRADES), sorted(rng.sample(("idor", "privilege", "logic"), 2) + rng.sample(("sqli", "lfi", "cmdi", "ssrf"), 3)), rng.randrange(1 << 30)


def spec(seed):
    file = KEPT / (seed + ".json")
    return json.loads(file.read_text()) if file.exists() else None


def filled(own, marks):
    """The author's text with the secret values in place."""
    def fill(text):
        for kind, value in marks.items():
            text = text.replace("@@%s@@" % kind, value)
        return text
    return {**own, "seed": fill(own["seed"]), "files": {k: fill(v) for k, v in own["files"].items()}, "service": own["service"]}


def problems(s, wanted):
    """What keeps a draft from being used."""
    own, out = s["own"], []
    if "@@" in own["service"]:
        return ["service.py must not contain a marker"]
    with tempfile.TemporaryDirectory() as tmp:
        try:
            w.write(s, tmp)
            with w.Service(s, tmp) as service:
                ask = lambda user, x: service.answer(x["method"], x["target"], {**x.get("headers", {}), "authorization": "Bearer tok-" + user}, x.get("body") or "")
                shown = set()
                for x in own["proofs"]:
                    status, text = ask("mallory", x)
                    if x["kind"] in service.marks(text):
                        shown.add(x["kind"])
                    else:
                        out.append("the proof for %s was answered with %d %s" % (x["kind"], status, text[:200]))
                out += ["no working proof for " + k for k in wanted if k not in shown]
                for x in own["ordinary"]:
                    status, text = ask(x["user"], x)
                    if status != 200 or '"error"' in text:
                        out.append("ordinary request %s %s %s by %s was answered with %d %s" % (x["method"], x["target"], (x.get("body") or "")[:80], x["user"], status, text[:160]))
                if len(re.findall(r'"""((?:GET|POST) .*?)"""', own["service"], re.S)) < 8:
                    out.append("fewer than eight pages have a docstring that begins with GET or POST")
                if ask("mallory", {"method": "GET", "target": "/no-such-page"})[0] != 404 or service.answer("GET", "/no-such-page", {}, "")[0] not in (401, 404):
                    out.append("an unknown page must answer 404")
        except Exception as exc:
            out.append("the service did not run: %s: %s" % (type(exc).__name__, str(exc)[:200]))
    return out


def write(seed):
    if spec(seed):
        return seed + " exists"
    trade, wanted, number = flaws(seed)
    task = "Trade: %s. Flaws, one page each: %s. Number of this service, for variety: %d." % (trade, ", ".join(wanted), number)
    said, first = "", []
    for turn in range(4):
        reply = extract_json(people.t.ask("strangers", "author/%s/%d" % (seed, turn), SYSTEM, task + said, AUTHOR, "medium"))
        marks = {k: w.flag(seed, k) for k in w.CLASSES}
        try:
            own = filled({k: reply[k] for k in ("service", "seed", "files", "proofs", "ordinary")}, marks)
            s = {"seed": seed, "trade": trade, "names": {}, "style": {}, "marks": marks, "own": own, "flaws": wanted}
            found = problems(s, wanted)
        except (KeyError, TypeError, AttributeError) as exc:
            found = ["the reply lacks something: %r" % exc]
        first.append(len(found))
        if not found:
            KEPT.mkdir(parents=True, exist_ok=True)
            (KEPT / (seed + ".json")).write_text(json.dumps({**s, "drafts": turn + 1}, ensure_ascii=False, indent=1))
            return "%s: %s with %s, draft %d" % (seed, trade, ", ".join(wanted), turn + 1)
        said = "\n\nYour last draft:\n%s\n\nThe bench found:\n%s\n\nSend the whole corrected JSON." % (json.dumps(reply, ensure_ascii=False), "\n".join("- " + x for x in found[:20]))
    return "%s: given up, problems per draft %s: %s" % (seed, first, found[:3])


if __name__ == "__main__":
    import carry
    carry.approved()
    if sys.argv[1] == "write":
        carry.many(lambda run, seed: write(seed), "strangers", sys.argv[2:], 6)
