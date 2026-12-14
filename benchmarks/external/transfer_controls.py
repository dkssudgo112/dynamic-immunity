"""Extra clean controls previously excluded from fitting the cross-service dictionary."""
import argparse
import json
from pathlib import Path

from common import guard
from dynamic_immunity.events import http_event
from dynamic_immunity.innate import web_transfer as transfer
from web_release import held_clean


def controls(root):
    dictionary = Path(transfer.__file__).with_name("transfer.json")
    matcher = transfer.Matcher(json.loads(dictionary.read_bytes())["patterns"])
    count = hits = extra = single = 0
    with guard() as prior:
        for _, method, target, headers, body in held_clean(root):
            event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000)
            count += 1
            sample = transfer.fields(event.view)
            if matcher.hit(sample, corroborate=False):
                single += 1
                if matcher.hit(sample):
                    hits += 1
                    extra += int(not prior.evaluate(event).blocked)
    return {"negative": count, "single": single, "paired": hits, "additional": extra}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    print(json.dumps(controls(parser.parse_args().root), sort_keys=True, indent=2))
