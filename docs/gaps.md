# Find missed incidents across security tools

[한국어](gaps.ko.md) · [CLI](cli.md#gaps) · [AI gateway](ai-gateway.md) · [Evidence reader](../src/dynamic_immunity/control/gaps.py) · [Rule checks](../src/dynamic_immunity/immune/gap_rules.py) · [Approved alerts](adapt.md)

Run `immunity gaps` alongside an existing stack. It reconciles a complete activity ledger with tool decisions and independent incident reviews, proposes a temporal rule for the residual misses, and tests it on a later batch. Every output is advisory. Nothing changes vendor settings or installs a blocking rule.

## Try the local workflow

Install this source checkout in a virtual environment with `python -m pip install .`. Run in a fresh private working directory.

```sh
immunity gaps demo example
immunity gaps audit example/train --show-references
immunity gaps propose example/train --local --out local.json
immunity gaps verify example/train example/check --candidate local.json --html review.html
immunity gaps shadow example/train example/check example/incoming --candidate local.json --out queue.jsonl
```

This fixture uses no network or model. It correlates an identity risk, a host process and a sensitive web operation for the same actor. In the 22-event validation batch, two incidents were already detected, three confirmed misses receive additional alerts and one incident lacks enough detector evidence to score. The final command writes three review leads from a third batch. The fixture demonstrates behavior and provides no estimate of real detection performance.

To see a rejection, run the same verification on the synthetic drift example. One legitimate activity now matches. The command writes the rejection report, exits with status 1 and leaves policy unchanged.

```sh
immunity gaps verify example/train example/drift --candidate local.json --html rejected.html
```

## Supply an export

Use a private directory per organization and period. Map the organization's authorized exports to four UTF-8 files. The generated demo provides complete working examples. There is no vendor login, unstructured log parser or automatic deployment in this workflow.

| File | Required fields | Meaning |
|---|---|---|
| `stack.json` | `format`, `scope`, `tools` | One JSON object. Use `di.gaps.v1` and declare every expected tool, including missing feeds. |
| `events.jsonl` | `scope`, `id`, `at`, `actor`, `fact` | One row per event, including activity with no alert. Up to 50,000 rows. |
| `decisions.jsonl` | `scope`, `id`, `tool`, `decision` | At most one row for each event and tool. |
| `reviews.jsonl` | `scope`, `id`, `reviewed_at`, `verdict` | At most one independent adjudication per event. Use `incident`, `normal` or `unknown`. |

- Use stable 64-character lowercase hexadecimal pseudonyms for organization scope, event ID and actor. Join across tools on a trusted event reference. Avoid collapsing different actors behind a shared address. Tool aliases start with a lowercase letter, use lowercase letters, digits, dots, underscores or hyphens, and have at most 64 characters. Declare 1–16 tools.
- Times are past integer Unix seconds. A verdict must arrive strictly after its event. Use an observed signal from [FACTS](../src/dynamic_immunity/control/model.py), such as `cloud.access`, `network.egress` or `database.bulk`. Keep later verdicts and detector decisions out of the signal mapping.
- Each JSONL line has a 2,048-byte limit. Empty decision and review files are valid. Unknown IDs, duplicate fields or judgements, extra keys and mixed scopes are rejected. Protect exported aliases and case references locally.

To start from a DI central observer, read recorded cases and the reviews available before the cutoff. The event interval includes the start and excludes the end. Populate the empty decisions file with trusted external results before auditing. The export covers only captured sensor cases.

```sh
immunity --home CENTRAL gaps export training --start 1700000000 --end 1700086400 --tool edr --tool waf
```

An `alert` or `block` from any tool preserves the original detection. One incident counts once in the combined baseline. `clear` means a tool explicitly checked the event without detecting it. `na` means the tool was confirmed inapplicable. Missing decisions and `unknown` never count as clear. A confirmed miss requires an incident verdict, at least one clear and only clear or inapplicable decisions. Alert-only feeds cannot establish this.

`audit` reports confirmed misses, distinct actors, signals, individual tool misses and incidents another tool caught. `--show-references` includes at most 100 local references. Unreviewed events are separate from confirmed normal activity.

## Request one AI proposal

Use an initialized home with an authorized [research route](ai-gateway.md), permission to send research summaries and a configured budget. Provider charges may apply. `--local` works without that home.

```sh
immunity --home RESEARCH gaps propose training --ai --out candidate.json
immunity gaps verify training validation --candidate candidate.json --show-references --html evidence.html
```

The local comparison checks up to eight preceding signal types associated with misses for each target, using one or two prerequisites and windows of 60, 300 or 3,600 seconds. It prioritizes fewer conflicts and then broader subject and incident support. The first available authorized research profile receives at most 32 aggregate patterns, including counts and the longest observed hit span rounded up to 30 seconds. The prompt excludes operator text, tool names, identifiers, raw timestamps and validation data.

The model can combine advertised prerequisites for a target and synthesize an integer window of 30–3,600 seconds. The only accepted response is a typed rule. No generated code is executed. An invalid response does not silently select the local alternative.

```json
{"when":"web.sensitive","after":["iam.risk","host.process"],"within":300}
```

For the same actor, each prerequisite's latest occurrence strictly before the target must be in the window, in the given order. Equal seconds cannot establish ordering. Each batch starts with empty history.

## Review and handoff

1. Training requires newly detected incidents for at least two actors and reviewed normal controls for at least two actors on the target signal. Any additional false positive, unreviewed match or match with incomplete detector coverage prevents qualification.
2. `verify` reconstructs the training fingerprint and baseline. The validation ledger must use the same scope and tools, disjoint event IDs and a period strictly after all training events and reviews. It repeats the checks and requires at least one previously unseen actor in each of the incident and normal groups. The report compares individual gains against the frozen local rule. The optional standalone HTML report uses Korean labels.
3. `shadow` reruns the checks and reads a third later batch with empty reviews. It writes a new advisory JSONL file with candidate, event and prerequisite references. Existing detections and incomplete decisions stay out of the queue. These leads still need analyst review.
4. Keep the frozen proposal and independent assessment under separate custody. Fingerprints identify changes and do not authenticate the author or the original logs. Never select a replacement on the validation set. Production use requires independent assessment and human approval through a separate process.

Files are written exclusively. Exit code 0 means processing completed, 1 means rejection or insufficient evidence, and 2 signals invalid input, model failure or a refused operation.
