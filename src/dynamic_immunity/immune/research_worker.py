"""One-shot isolated evaluation. Input is JSON with fit and development partitions only."""

from __future__ import annotations


def main():
    import json
    import sys
    from pathlib import Path

    if not (sys.flags.isolated and sys.flags.no_site):
        raise SystemExit(2)
    if sys.platform != "win32":
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (35, 36))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if sys.platform.startswith("linux"):
            resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2, 512 * 1024**2))
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from dynamic_immunity.immune import observer

    packet = json.loads(sys.stdin.buffer.read(4_194_305))
    expected = {"fit", "dev", "baseline", "job"}
    if "rank_code" in packet.get("job", {}).get("proposal", {}):
        expected.add("timing")
    if set(packet) != expected:
        raise SystemExit(3)
    study = {"parts": [packet["fit"], packet["dev"], None], "baseline": packet["baseline"]}
    if "timing" in packet:
        if type(packet["timing"]) is not list or len(packet["timing"]) != 2:
            raise SystemExit(3)
        study["timing"] = packet["timing"]
    try:
        result = observer._trial(study, packet["job"])
    except (ValueError, TypeError, IndexError, KeyError, ArithmeticError, RecursionError):
        result = {"rejected": "invalid measurement, sampling or score"}
    sys.stdout.buffer.write(json.dumps(result, separators=(",", ":"), allow_nan=False).encode("ascii"))


if __name__ == "__main__":
    main()
