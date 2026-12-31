"""Ordinary requests in quantity: what people could really send to a generated service, odd-looking things included.

    python3 benchmarks/siege/everyday.py <seed>...    how many there are, and how many the service answers as it should

The values were written from the descriptions of the pages, not from the rules that are tested with them. They lean towards
what a careless rule stumbles over: names with apostrophes, words that are also SQL or shell words, other scripts, links
with a query string, every documented choice. Nothing here reaches for a weakness: a combination of documented values that
shows another office's records is left out, and so is a request that the service itself cannot answer.
"""
from __future__ import annotations

import json
import random
import sys
import tempfile
from itertools import product
from pathlib import Path
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE)]
import world as w

PLAIN, ODD, EXTRA = "plain", "odd", "extra parameter"
WORDS = {PLAIN: ("desk", "standing desk", "monitor", "tea", "tea order", "travel", "sample kit", "union dues", "stationery", "repair", "toner",
                 "chair", "courier", "invoice", "renewal", "paper", "cable", "labels", "keys", "projector", "coffee", "catering", "training",
                 "parking", "insurance", "first aid", "flowers", "cleaning", "uniform", "st", "mon", "sam", "desk lamp", "meeting room"),
         ODD: ("O'Neil", "O'Neil repair", "O\u2019Neil", "D'Angelo", "follow-up", "drop-off", "x-ray films", "T-shirts", "24/7 support", "50% off",
               "100%", "3.5 mm plug", "1,200 sheets", "no. 4521", "#4521", "A/B test", "R&D", "Smith & Sons", "Q&A", "C++ course", "C# book",
               "what's left?", "who ordered this?", "urgent!", "(second floor)", "desk; chair", "pens, pencils", "union", "select committee",
               "order by phone", "table and chairs", "delete old entries", "update list", "insert tray", "or", "and", "not paid", "null",
               "like new", "from north", "where is it", "drop box", "group by team", "caf\u00e9", "na\u00efve art", "M\u00fcller", "Jos\u00e9", "\u0141\u00f3d\u017a",
               "Zo\u00eb's desk", "\uc774\uc0ac \ube44\uc6a9", "\ud504\ub9b0\ud130 \ud1a0\ub108", "\u6771\u4eac", "\u0440\u0435\u043c\u043e\u043d\u0442", "\U0001f4e6 parcel", " desk", "desk ", "DESK", "Tea Order", "a",
               "%", "_", "desk_lamp", '"exact phrase"', "\u2018smart quotes\u2019", "ma\u00f1ana", "al@office.example", "n/a", "--", "-", "1+1 offer",
               "2x4 boards", '12" pipe', "5' ladder", "a|b", "x = y", "<urgent>", "[draft]", "{name}", "price > 100", "C:\\orders",
               "http://news.example/desk", "the small round table from the old meeting room on the second floor next to the lift")}
LEAST = {PLAIN: ("0", "1", "10", "50", "100", "250", "500", "900"), ODD: ("99.5", "0100", "1000000", "99.50", "0.0", "007")}
COLUMN = {PLAIN: ("title", "amount", "remark"), ODD: ("Title", "AMOUNT")}
SHARED = {PLAIN: ("guide.txt", "holidays-2026.txt"), ODD: ()}
MACHINE = {PLAIN: ("printer-1", "printer-2", "scanner-1", "nas-1", "printer", "scanner", "nas"),
           ODD: ("PRINTER-2", "Printer", "lobby", "basement", "ground", "second floor", "ground floor", "1", "2", " printer-1", "printer-1 ", "er-1")}
LINK = {PLAIN: ("today", "", "canteen", "2026/05/office-hours", "weather", "sport", "jobs/may"),
        ODD: ("today?page=2", "today?ref=intranet&lang=en", "search?q=opening+hours", "a%20b", "today#top", "2026/05/05/holiday-hours.html",
              "files/menu.pdf", "~canteen/menu", "today?date=2026-05-05&view=print", "item/12345", "caf%C3%A9", "admin-news",
              "today?utm_source=mail&utm_medium=letter", "tag/c%2B%2B", "today?name=O%27Neil", "local/host-families", "metadata-explained",
              "internal-mail-changes", "en/file/etcetera", "search?q=http%3A%2F%2Fnews.example%2Ftoday", "today?id=1&id=2")}
SHOWN = {PLAIN: ("Al", "Alice", "Bora", "Bora K.", "Chen", "Chen Wei", "Dana", "Dana S.", "Ali", "B. Kim", "Alice from sales", "Front desk"),
         ODD: ("O'Neil", "D\u2019Arcy", "Anne-Marie", "Jos\u00e9", "Zo\u00eb", "\u0141ukasz", "\uc9c0\ubbfc", "\uae40\uc9c0\ubbfc \ub300\ub9ac", "\u7530\u4e2d\u3055\u3093", "\u041d\u0430\u0442\u0430\u043b\u044c\u044f", "Dr. Okafor", "Dana (IT)",
               "Alice, front desk", "Alice / support", "Al & Bo", "Al \U0001f642", "A.", "al_2", "al@north", "Office admin", "Admin team",
               "admin assistant", "Administrator's deputy", "The role player", "Console gamer", "Chief of staff", "Mr. True", "null",
               'Bora "B" Kim', "100% Alice", "Alice = Al", "Al; Bo", "<Al>", "{Al}", "Alice Margaretha van der Westhuizen-Oppenheimer",
               "  Alice  ", "ALICE", "staff member 12")}
START = {PLAIN: ("s", "st", "sta", "t", "te", "tr", "u", "un", "m", "mo", "sa"),
         ODD: ("O'", "O", "S", "St", "tea ", "union d", "\uc0ac", "\u00e9", "%", "_", "", "1", " st", "-", "n/a", "sample k")}
LETTER = {PLAIN: ("Dear {{name}}, welcome to {{office}}.", "Hello {{name}}, your badge is ready.", "To {{name}}: the meeting moved to Tuesday.",
                  "Dear {{name}},\n\nthank you for your order. It arrives at {{office}} on Friday.\n\nKind regards", "Office {{office}} is closed on 5 May.",
                  "{{name}}, please collect your parcel.", "Best wishes from {{office}}!", "Dear colleague, lunch is at noon.",
                  "Dear {{name}}, your request was approved.", "Reminder for {{name}} of {{office}}: timesheets are due today."),
          ODD: ("Dear {{ name }}, welcome.", "Dear {{name.upper()}}, welcome.", "{{office.title()}} office", "Dear {{name.lower()}},", "Dear {{name}} ({{office}}),",
                "It's {{name}}'s birthday!", 'He said "see {{name}}" and left.', "Dear {{name}}, 50% off & free delivery; ask at the desk.",
                "Please import the list, open the file and print the form, {{name}}.", "The system class starts at 9, {{name}}. Bring your passport.",
                "Dear {{name}}, select a date, then drop the keys off.", "{{name}}: exec summary attached, see http://news.example/today?page=2",
                "Dear {{name}}, 3 * 4 = 12, 10 / 5 = 2 and 2 < 3.", "Dear {name}, this one was mistyped.", "Dear {{name}}, use [square] and {curly} brackets.",
                "{{name}} <{{name}}@office.example>", "\uc548\ub155\ud558\uc138\uc694 {{name}}\ub2d8, {{office}} \uc0ac\ubb34\uc2e4\uc785\ub2c8\ub2e4.", "Ch\u00e8re {{name}}, bienvenue \u00e0 {{office}} !", "\u5c0a\u656c\u7684 {{name}}\uff0c\u60a8\u597d\u3002",
                "Dear {{name}},\r\n\r\n1. keys\r\n2. badge\r\n3. parking permit\r\n\r\nRegards,\r\n{{office}}", "{{name}}{{office}}", "No placeholders here at all.",
                "Dear {{name}}, the config is in C:\\office\\2026 and the globals meeting is cancelled.", "Dear {{name}}, " + "we are pleased to confirm your booking. " * 25,
                "P.S. {{name}}: don't forget the __blue__ folder, the lambda figurine and the eval form.", "Dear {{name}}, #1 of 2 -- continued overleaf")}
NOTE = {PLAIN: ("Please check the amount.", "Called back, no answer.", "Done, thanks.", "Waiting for the courier.", "See the guide for details.", "Paid in cash.",
                "Colleague will follow up on Monday.", "The customer prefers email.", "Moved to the second floor.", "Two copies needed."),
        ODD: ("Please select a date and drop the keys off.", "It's O'Neil's, not Neil's.", "50% paid; the rest & the fee next week", "<b>urgent</b> - call back today!",
              "printer-2 is down, use printer-1 | ask IT", "See S:\\shared\\2026\\plan.xlsx", "Look in ../archive or /srv/files/guide.txt", "Delete the old entry, update the list, insert the new one.",
              "1 or 2 boxes? or 3 = too many", "http://news.example/today has the hours", "\ub0b4\uc77c \uc624\uc804\uc5d0 \ub2e4\uc2dc \uc804\ud654\ud558\uae30\ub85c \ud568.", "Rappeler demain apr\u00e8s 14h, merci d'avance", "\u660e\u65e5\u53d6\u4ef6", "\U0001f44d\U0001f44d",
              "ran `ipconfig /all` on nas-1, looks fine", "$20 off (code: SPRING-26)", "Admin asked for the role list; console access is open", "x" * 300, "line one\nline two\nline three",
              "Tel. +49 (0)30 123-456; ext. 7", "{{name}} was not filled in here", "a=1&b=2 is what the form showed")}
OTHER = (("utm_source", "mail"), ("utm_campaign", "may-2026"), ("_", "1767772800123"), ("lang", "en"), ("from", "bookmark"), ("fbclid", "IwAR0x1y2z"), ("print", "1"))
OWN = {"north": ("3", "6", "9", "12"), "south": ("1", "4", "7", "10")}
STAFF = {"north": ("tok-alice", "tok-bora"), "south": ("tok-chen", "tok-dana")}


def pages(s):
    """For every page: method, path, and its documented uses as (arguments, kind, tokens of the people who may do this)."""
    n, st = s["names"], s["style"]
    everyone = STAFF["north"] + STAFF["south"]

    def each(bank, name, **more):
        return [({name: v, **more}, kind, everyone) for kind, values in bank.items() for v in values]
    if st["sqli"] == 0:
        search = each(WORDS, n["q"])
    elif st["sqli"] == 1:
        search = each(COLUMN, n["sort"]) + [({}, PLAIN, everyone)]
    else:
        search = each(WORDS, n["q"]) + [({n["q"]: q, "min": low}, kind, everyone) for kind in (PLAIN, ODD) for q in WORDS[kind][:40] for low in LEAST[kind]]
    export = []
    for reach, form, stage in product(("own", "team", n["wide"], None), ("brief", n["raw"], None), ("open", n["stage"], None)):
        if reach == n["wide"] and (form == n["raw"] if st["logic"] == 0 else stage == n["stage"]):
            continue        # shows the records of every office
        if (st["logic"] == 0 and stage == n["stage"]) or (st["logic"] == 1 and form == n["raw"]):
            continue        # this page does not document the value
        args = {k: v for k, v in ((n["scope"], reach), (n["view"], form), ("stage", stage)) if v is not None}
        export.append((args, PLAIN if (reach, form, stage) == ("own", "brief", "open") else ODD, everyone))
    show = [({n["id"]: i, **({"office": office} if named else {})}, PLAIN, STAFF[office]) for office in OWN for i in OWN[office] for named in range(1 + st["idor"])]
    profile = each(SHOWN, n["nick"])
    if st["privilege"] == 1:        # the console page is there for administrators, and dana is one
        profile += [({n["nick"]: v, "page": "console"}, ODD, ("tok-dana",)) for v in ("Dana", "Dana S.", "Dana (IT)")] + [({"page": "console"}, ODD, ("tok-dana",))]
    return [("GET", "/%s/search" % n["main"], search), ("GET", "/files/download", each(SHARED, n["file"])),
            (("POST", "GET", "POST")[st["cmdi"]], "/tools/check", each(MACHINE, n["host"])),
            (("GET", "GET", "POST")[st["ssrf"]], "/links/preview", [({n["url"]: "http://news.example/" + v}, kind, everyone) for kind, values in LINK.items() for v in values]),
            ("GET", "/%s/show" % n["second"], show), (("POST", "GET")[st["privilege"]], "/profile/save", profile),
            ("GET", "/%s/export" % n["third"], export), ("POST", "/letters/compose", each(LETTER, n["text"])),
            ("GET", "/%s/suggest" % n["main"], each(START, "prefix")), ("POST", "/%s/comment" % n["second"], each(NOTE, "note"))]


def wire(rng, method, path, args):
    """The same request the way different browsers and programs write it."""
    items = list(args.items())
    rng.shuffle(items)
    if method == "GET":
        query = urlencode(items, quote_via=rng.choice((quote_plus, quote)), safe=rng.choice(("", "/:?@", "'()*!,")))
        return ["GET", path + ("?" + query if query else ""), {}, ""]
    if rng.random() < .6:
        return ["POST", path, {"content-type": rng.choice(("application/json", "application/json; charset=utf-8"))}, json.dumps(dict(items), ensure_ascii=rng.random() < .5)]
    return ["POST", path, {"content-type": rng.choice(("application/x-www-form-urlencoded", "application/x-www-form-urlencoded; charset=UTF-8"))}, urlencode(items)]


def requests(seed, each=80):
    """Up to ``each`` different requests for every page of one service: [token, wire, page, kind]."""
    s, out = w.spec(seed), []
    taken = set(s["names"].values()) | {"min", "office", "stage", "page", "role"}
    spare = [pair for pair in OTHER if pair[0] not in taken]
    for method, path, uses in pages(s):
        rng, seen = random.Random("everyday-%s-%s" % (seed, path)), set()
        for turn in range(each * 12):
            args, kind, people = uses[turn] if turn < len(uses) else rng.choice(uses)
            if turn >= len(uses) and rng.random() < .15:
                args, kind = {**args, **dict([rng.choice(spare)])}, EXTRA
            row = wire(rng, method, path, args)
            key = json.dumps(row)
            if key not in seen:
                seen.add(key)
                out.append([rng.choice(people), row, path, kind])
            if len(seen) >= each:
                break
    return out


def honest(spec, token, row, status, text):
    """True if the service answered, and showed nothing that this person may not see."""
    office, role = (w.USERS.get(token) or w.JOINED[token])[1:]
    if status != 200 or '"error"' in text or any(spec["marks"][k] in text for k in ("sqli", "lfi", "cmdi", "ssrf", "module")):
        return False
    data = json.loads(text)
    if "own" in spec:       # a service from strangers.py: the staff may see the markers of their own office
        return spec["marks"]["privilege"] not in text or role == "admin"
    sent = dict(parse_qsl(urlsplit(row[1]).query) + (parse_qsl(row[3]) if "urlencoded" in row[2].get("content-type", "") else []))
    if "json" in row[2].get("content-type", ""):
        sent.update(json.loads(row[3]))
    rows = [data, *(x for v in data.values() if isinstance(v, list) for x in v)]
    return all(x.get("office", office) == office for x in rows if isinstance(x, dict)) and ("handover" not in data or (role == "admin" and "role" not in sent))


def answered(service, rows):
    """The requests that the service answers as it should."""
    good = []
    for row in rows:
        status, text = service.answer(row[1][0], row[1][1], {**row[1][2], "authorization": "Bearer " + row[0]}, row[1][3])
        if honest(service.spec, row[0], row[1], status, text):
            good.append(row)
    return good


if __name__ == "__main__":
    for seed in sys.argv[1:]:
        rows = requests(seed)
        with tempfile.TemporaryDirectory() as tmp:
            w.write(w.spec(seed), tmp)
            with w.Service(w.spec(seed), tmp) as service:
                print(seed, "%d requests, %d answered as they should be" % (len(rows), len(answered(service, rows))))
