# Contributing

Thank you for looking. Bug reports, false positives and rule ideas are all useful.

## Ground rules

- Python 3.10+, standard library only in `src/`. The one exception is an optional provider SDK imported lazily inside its provider.
- Must work on Windows, Linux and macOS. Use `pathlib`, threads rather than `select` on pipes, no `fork`.
- Code, comments and CLI output are in English.
- Tests use `unittest` and never touch the network. Replace remote services with a local stand-in.
- This project is defensive. Changes that send traffic to systems the operator does not own, or that give the AI defender a way to loosen a defense or run commands, will not be merged.

## Running the tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -p "test_*.py"
PYTHONPATH=src python -m dynamic_immunity demo all
```

## Proposing a rule

1. Say what it stops and give two or three request lines or commands it should match.
2. Give examples of legitimate traffic that looks similar and must not match.
3. Add both to the tests. A rule without a "must not match" case will be asked for one.
4. Tag it with a public category (CWE, OWASP, ATLAS) where one fits.

Prefer a rule that adds danger (`tag`) over one that refuses outright when the pattern can appear in normal use.

## Reporting a false positive

Open an issue with the reason shown (the rule id in square brackets) and what was blocked, with anything private removed.

## Layout

`docs/internals.md` has a short map of the code.

## Regenerating the README images

```bash
IMMUNITY_COLOR=1 PYTHONPATH=src python -m dynamic_immunity demo agent | python scripts/render_terminal.py --title "immunity demo agent" > docs/assets/demo-agent.svg
```

Screen captures in `docs/assets/screen-*.png` and `dashboard*.png` were taken from `immunity demo dashboard`.
