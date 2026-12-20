"""Read verified summaries. Never pass personal attributes, amounts or grades to the scheduler."""
from __future__ import annotations

import csv
from datetime import datetime, timezone
from hashlib import sha256
from io import TextIOWrapper
import json
from pathlib import Path
from zipfile import ZipFile

from dynamic_immunity.control.model import require
from event_transfer import ordered, past, verified
from hourly_study import Recording

INPUTS = Path(__file__).with_name("hourly_inputs.json")


def check(path):
    verified(path, json.loads(INPUTS.read_text(encoding="utf-8"))[path.name])


def payments(directory, train):
    source = directory / "transactions.zip"
    check(source)
    member = "fraudTrain.csv" if train else "fraudTest.csv"
    with ZipFile(source) as z:
        require(z.getinfo(member).file_size <= 360_000_000)
        with TextIOWrapper(z.open(member), encoding="utf-8", newline="") as f:
            reader = csv.reader(f)
            header = next(reader)
            indices = [header.index(n) for n in ("trans_date_trans_time", "cc_num", "merchant", "category", "is_fraud")]
            for row in reader:
                date, account, peer, action, label = (row[i] for i in indices)
                require(account.isdigit() and label in ("0", "1") and peer and action)
                actor = sha256(account.encode("ascii")).digest()
                if (actor[0] < 128) == train:
                    t = int(datetime.fromisoformat(date).replace(tzinfo=timezone.utc).timestamp())
                    yield t, actor, peer, action, int(label)


def develop(directory, source, scratch):
    records = []
    for key, rows in past(directory):
        records.append(Recording(key, ((x[0], x[1], x[2], x[3], x[-1]) for x in ordered(rows, scratch)), train=True))
    require(len(records) == 17)
    records.append(Recording("payments", sorted(payments(source, True), key=lambda r: r[0]), train=True))
    return records
