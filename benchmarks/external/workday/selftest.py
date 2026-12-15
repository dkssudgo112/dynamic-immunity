"""End-to-end format tests with invented, inert records. No datasets or API keys."""

from __future__ import annotations

import io
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
from author import validate
from corpus import SOURCES, prepare, sha
from flow_independent import check, fingerprint, load
from grade import extract
from study import Experiment, add, packet, start
from vector import Panel

from dynamic_immunity.control.workday import History, control, evaluators


def fixture(work):
    source = work / "source"
    source.mkdir()
    headers = {
        "email": "to,cc,bcc,from,size,attachments,content",
        "logon": "activity",
        "device": "activity",
        "http": "url,content",
        "file": "filename,content",
    }
    data = {k: ["id,date,user,pc," + v] for k, v in headers.items()}
    answer = []
    for t in range(260):
        s = (datetime(2010, 1, 1, tzinfo=timezone.utc) + timedelta(days=t)).strftime(
            "%m/%d/%Y"
        )
        for i in range(24):
            row = f"{t}_{i},{s} 05:35:00,U{i},D{i},Logon"
            data["logon"].append(row)
            if i == 1 and 80 <= t < 105:
                answer.append("logon," + row)
        data["device"].append(f"dev{t},{s} 05:36:00,U1,D1,Connect")
        data["file"].append(f"file{t},{s} 05:38:00,U1,D1,test,data")
        data["email"].append(
            f"out{t},{s} 05:39:00,U1,D1,q@local.invalid,,,x@local.invalid,512,1,filler"
        )
        data["http"].append(
            f"web{t},{s} 05:40:00,U1,D1,https://example.invalid/,filler"
        )
    for name, files in (
        ("r4.2", {"r4.2/" + k + ".csv": v for k, v in data.items()}),
        ("answers", {"answers/r4.2-1/test.csv": answer}),
    ):
        dst = source / (name + ".tar.bz2")
        with tarfile.open(dst, mode="w:bz2") as tar:
            for filename, lines in files.items():
                member = tarfile.TarInfo(filename)
                raw = ("\r\n".join(lines) + "\r\n").encode("ascii")
                member.size = len(raw)
                tar.addfile(member, io.BytesIO(raw))
        SOURCES[name] = [None, dst.stat().st_size, sha(dst)]


def check_vectors(code):
    rng = np.random.default_rng(325)
    values = [
        (d, i, *map(int, rng.integers(0, 15, 16)))
        for d in range(217)
        for i in range(92)
        if rng.uniform() < 0.45
    ]
    p = Panel(np.array(values, dtype="<u8"))
    m = evaluators(code)
    scores = p.author(code)
    h = History()
    fixed = p.controls()
    for t, sl in p.spans:
        rows = {k: r for day, k, *r in values[sl]}
        _, v, a = h.score(t, rows, m)
        check(np.array_equal(a, scores[sl]))
        for j, series in enumerate(p.base):
            check(np.array_equal(series[sl], [x[j] for x in v]))
        for k, q in fixed.items():
            check(np.array_equal([control(k, r) for r in v], q[sl]))


if __name__ == "__main__":
    s = "def observe(counts):\n    return [min(1000000,counts[17]+counts[22]+counts[30])]\ndef rank(counts):\n    return [min(1000000,counts[52]+counts[56]+counts[58]+counts[55]+counts[54]+counts[57]+counts[53])]"
    check_vectors(s)
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        fixture(root)
        prepare(root, "r4.2", 2)
        extract(root, "development")
        meta = load(root / "development-labels.json")["meta"]
        check(meta["details"] == 25 and meta["unmatched"] == 0)
        exp = Experiment(root, "development")
        check(exp.receipt()["targets"] == 25)
        check(exp.panel.raw[exp.panel.raw[:, 4] == 1][0].tolist() == [1] * 16)
        state = start(exp)
        validate(packet(state), 1)
        add(
            exp,
            state,
            {
                "author": "gpt-5.5",
                "proposals": [s],
                "request": fingerprint(packet(state)),
                "usage": {"calls": 1, "estimated_calls": 0},
            },
        )
        validate(packet(state), 2)
        print("fixture checks complete")
