"""Forms in many spellings, read by Werkzeug and by the guard: is there a field Werkzeug gives the
application whose value the guard has not read?

Every part carries a mark of its own (zq<number>zq) in its content. A mark that is in a value of
Werkzeug's `request.form` and not in the body of the guard's view is a finding. Marks in what
Werkzeug takes for files are not looked at: what a file contains is not read on purpose.
"""
import random, re, sys, time
sys.path.insert(0, "edge/tools"); sys.path.insert(0, "src")
from werkzeug.wrappers import Request
import reference
from dynamic_immunity.events import http_event

MARK = re.compile(r"zq\d+zq")
ENDS = (b"\r\n",) * 12 + (b"\n", b"\n", b"\r", b"\n\r", b"")
AFTER = (b"",) * 14 + (b" ", b"\t", b" \t", b"\x0b", b"\x0c", b"--", b"-- ", b";", b"x", b"\r")
BLANKS = (None,) * 10 + (b"\n", b"\r\n", b"\r", b"\n\n", b"\r\r", b"\r\n\r\n", b"", b" \r\n")
TYPES = ("multipart/form-data; boundary=XyZ",) * 12 + tuple(kind.replace("%s", "XyZ") for kind in reference.MULTIPART_TYPES) + (
    'multipart/form-data; boundary="XyZ"', "multipart/form-data; boundary=XyZ; boundary=Other", "multipart/form-data; boundary=Other; boundary=XyZ")


def build(rng, number):
    marker = b"--XyZ"
    eol = rng.choice((b"\r\n",) * 6 + (b"\n", b"\r"))
    out = [rng.choice((b"",) * 8 + (b"preamble" + eol, eol, b"zq%dzq" % next(number) + eol))]
    for n in range(rng.randint(1, 4)):
        end = eol if rng.random() < 0.85 else rng.choice(ENDS)
        mark = b"zq%dzq" % next(number)
        name, file = "n%d" % n, rng.choice(reference.FILE_NAMES + ("a.png", "a.png", "b c.txt"))
        written = rng.choice(reference.DISPOSITIONS + reference.PLAIN_DISPOSITIONS * 4 + ('form-data; name="{n}"',) * 20)
        head = rng.choice(reference.DISPOSITION_HEADS + (b"Content-Disposition: ",) * 40) + written.replace("{n}", name).replace("{f}", file).encode("utf-8", "replace") + end
        for lines in (reference.HEADER_LINES, reference.ENCODING_LINES):
            if rng.random() < 0.2:
                line = rng.choice(lines) + end
                head = head + line if rng.random() < 0.6 else line + head
        if rng.random() < 0.05:
            head = rng.choice((b"\r\n", b"\n", b"\r", b" \r\n")) + head
        blank = rng.choice(BLANKS)
        content = mark
        roll = rng.random()
        if roll < 0.2:                      # a second field behind something that may be a delimiter to some
            between = rng.choice((b"\r", b"\r\n", b"\n", b" ", b"\n\r", b"")) + marker + rng.choice(AFTER) + rng.choice(ENDS)
            content += between + b'Content-Disposition: form-data; name="hidden"' + rng.choice((b"\r\n\r\n", b"\n\n", b"\r\r", b"\r\n\n")) + b"zq%dzq" % next(number)
        elif roll < 0.3:
            content = rng.choice((b"\r\n\r\n", b"\n\n", b"\r\r", b"x\r\n\r\n", b"\x00")) + content
        out.append(marker + rng.choice(AFTER) + end + head + (end if blank is None else blank) + content + end)
    out.append(rng.choice((marker + b"--" + eol,) * 6 + (b"", marker + b"--", marker + eol, marker + b"-- junk" + eol)))
    return b"".join(out)


def marks_of_werkzeug(body, content_type):
    request = Request.from_values(data=body, content_type=content_type, method="POST")
    try:
        form = request.form
    except Exception:
        return set()
    return {mark for key, value in form.items(multi=True) for mark in MARK.findall(value)}


def main(count, seed):
    rng = random.Random(seed)
    number = iter(range(1, 10 ** 9))
    started = time.time()
    fields = findings = 0
    shown = 0
    for at in range(count):
        content_type = rng.choice(TYPES)
        body = build(rng, number)
        theirs = marks_of_werkzeug(body, content_type)
        if not theirs:
            continue
        fields += len(theirs)
        ours = set(MARK.findall(http_event("POST", "/x", {"Content-Type": content_type}, body, "203.0.113.7").view["body"]))
        missing = theirs - ours
        if missing:
            findings += 1
            if shown < 12:
                shown += 1
                print("NOT READ %s under %r:\n   %r" % (sorted(missing), content_type, body))
    print("%d forms, %d values Werkzeug gave as fields, %d forms with a value the guard did not read, %.0f s" % (count, fields, findings, time.time() - started))


main(int(sys.argv[1]) if len(sys.argv) > 1 else 100000, int(sys.argv[2]) if len(sys.argv) > 2 else 7)
