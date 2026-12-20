"""Verified inputs. Only pseudonymous equality of actor, peer and action reaches ranking."""
from __future__ import annotations

from pathlib import Path

from dynamic_immunity.control.model import require
from event_transfer import load, ordered, past, verified
from schedule_study import Study, recording


def develop(directory, scratch):
    def series():
        for key, events in past(directory):
            yield recording(key, ((x[0], x[1], x[2], x[3], x[-1])
                                  for x in ordered(events, scratch)), train=True)

    return Study(series())


def cloud(source):
    import calendar
    from datetime import datetime
    import json
    from zipfile import ZipFile

    with ZipFile(source) as archive:
        member = "merged_cloudtrail.json"
        require(archive.getinfo(member).file_size < 128 * 1024 ** 2)
        with archive.open(member) as stream:
            records = json.load(stream)["Records"]
    require(len(records) == 24087)
    for row in records:
        actor, peer, action = (row[k] for k in ("sourceIPAddress", "eventSource", "eventName"))
        require(all(type(x) is str and x for x in (actor, peer, action)))
        require(type(row["should_sample"]) is bool)
        time = calendar.timegm(datetime.strptime(row["eventTime"], "%Y-%m-%dT%H:%M:%SZ").timetuple())
        yield time, actor, peer, action, int(row["should_sample"])


def industry(stream):
    import calendar
    import csv
    from datetime import datetime

    for row in csv.DictReader(stream):
        label = row["Label"]
        require(label in ("NORMAL", "ARP_POISONING"))
        # Retain the displayed wall clock. Only intervals within the same file matter.
        date, stamp, half = row["Timestamp"].split()
        parsed = datetime.strptime(date + " " + stamp, "%d/%m/%Y %I:%M:%S")
        require(half in ("AM", "PM"))
        elapsed = int(row["Flow Duration"])
        require(elapsed >= 0)
        time = calendar.timegm(parsed.timetuple()) + 43200 * (half == "PM") + elapsed // 1_000_000
        yield time, row["Src IP"], row["Dst IP"], int(row["Dst Port"]), int(label != "NORMAL")


def external(directory, scratch):
    import subprocess
    from tempfile import TemporaryDirectory

    sources = load(Path(__file__).with_name("schedule_inputs.json"))
    c, d = directory / "cloud.zip", directory / "dnp3.7z"
    verified(c, sources["cloud"])
    verified(d, sources["industry"])
    yield "cloud", [recording("test", ordered(cloud(c), scratch))]
    names = sources["industry"]["members"]
    require(len(set(names)) == len(names) == 9)
    # Read only the predeclared CSV summaries, never the packet files.
    with TemporaryDirectory(dir=scratch) as temp:
        for name in names:
            require(name.startswith("202005") and name.endswith("LABELED.csv")
                    and ".." not in Path(name).parts and not set("*?[]\\") & set(name))
        subprocess.run(["tar", "-xf", str(d.absolute()), "-C", temp, *names], check=True, timeout=120)
        records = []
        for i, name in enumerate(names):
            path = Path(temp) / name
            require(path.resolve().is_relative_to(Path(temp).resolve()) and path.stat().st_size <= 16 * 1024 ** 2)
            with path.open(encoding="utf-8-sig", newline="") as stream:
                records.append(recording("master" + str(i + 1), ordered(industry(stream), scratch)))
        yield "industry", records


def regression(directory, scratch):
    from incremental_sources import INPUTS, profiles

    for key, events in profiles(directory, load(INPUTS)["tqh"]):
        yield recording(key, ((x[0], x[1], x[2], x[3], x[-1]) for x in ordered(events, scratch)))
