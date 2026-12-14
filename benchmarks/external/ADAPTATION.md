# Cross-service HTTP evaluation and safe relearning

[한국어 운영 가이드](../../docs/web-adaptation.ko.md) · [Recorded measurements](../results/adaptation/) · [Earlier web study](WEB.md) · [Offline checks](check_adaptation.py)

The study asks what transfers to a service without seeing its data, what changes after observing its normal traffic, and what additional protection requires a history of labeled incidents. We reused a scoring program from the previous model study and trained new dictionaries locally. No new provider calls were made. All classifications run on local data. No replay sends a request to an external service.

## Findings

All counts below are **additional positive detections / additional clean interventions** over the same packaged baseline. They are alternatives. The datasets are familiar to this project. “Cold” means a target contributed no rows to fitting the new dictionary. The existing base detectors and research decisions have historical exposure to the benchmarks.

| Method | ECML/PKDD | SR-BH | Open-appsec |
|---|---:|---:|---:|
| Baseline positive / clean interventions | 4,983 / 15 | 48,111 / 12,053 | 39,711 / 340 |
| Cold dictionary, one matching window | 2,481 / 1,080 | 253 / 15 | 15,340 / 7 |
| Cold dictionary, corroboration | 418 / 63 | 1 / 0 | 3,040 / 0 |
| Local clean veto, one matching window | 1,098 / 7 | 237 / 15 | — |
| **Local clean veto, corroboration** | **167 / 0** | **1 / 0** | — |
| Normal-only four-fold scoring | 3,315 / 1 | 935 / 234 | 0 / 0 |
| Earlier labeled service history, one window | — | 19,768 / 2,593 | — |
| **Earlier labeled history, corroboration** | — | **7,505 / 29** | — |

[Transfer comparisons](../results/adaptation/transfer.json) use the full ECML test split of 15,110 positive and 10,502 normal requests. SR-BH has 167,413 positives and 441,378 controls after the time boundary. Open-appsec has 55,491 positives and 64,701 controls from the earlier audit split. The latter is a within-source comparison. It does not establish generalization to another service.

**Cold transfer had unacceptable costs on ECML.** With the 24,504 clean training records used only to veto overlapping patterns, corroboration left 240 of 305 windows and detected 167 additional distinct, new positive triples. On the [site installation path](../results/adaptation/site.json), 386 targets outside origin form were excluded by the input format. The actual profile passed independent verification in the disposable site, retained all 167 gains after restart in observe mode, and was withdrawn. The table includes all test targets. Site JSONL contains method, target, content type and body. The offline evaluator can also read recorded request headers, so prior intervention counts in these two runs can differ.

The normal-only score improved ECML detection from 32.98% to 54.92%, with one new clean hit. The SR-BH history model moved detection from 28.74% to 33.22%, with 29 new clean hits. **Both fail the local zero-additional-clean-hit gate.** No candidate is enabled by default. A service needs representative clean and labeled examples, an independent local replay and explicit approval.

## How the comparisons work

1. [Readers](adaptation.py) validate the [pinned sources and splits](WEB.md#study-boundaries). Training positives for the cross-service dictionary are distinct requests missed by the incumbent in the CRS fixtures, CSIC and the open-appsec development split. The veto includes 267,865 controls. No ECML or SR-BH example is included in this dictionary. Existing rules stay in force. Request labels, response codes, site names, source IPs and headers are excluded from the learned representation.
2. [The learner](../../src/dynamic_immunity/innate/web_transfer.py) takes bounded runs from the path, query, body and first 16 argument values. It compares neighboring word fingerprints and shorter representations of structural relationships. Each retained window must cover at least six different positive triples without intervening on a control. The local set-cover procedure selects at most 384 windows with incremental coverage. Hashes for common words can be guessed. Keep local models private.
3. The original single-match comparison generated too many false interventions. The follow-up requires evidence in the same input. A path requires both lexical and structural support. A value requires two distinct windows or an anchored relationship with two different words. The stricter test was added after observing the initial failures, so it is exploratory. An [additional 520,362 open-appsec controls](../results/adaptation/fresh.json) excluded from fitting had 59 single-window hits, eight corroborated hits and eight additional clean interventions. This control set had also been used in the previous project study.
4. [Normal-only scoring](crossfit.py) reuses the earlier time-free AI program. For each site we split trusted records by the first byte of a SHA-256 digest of method, target and body into four groups. Each group is scored using the other three as normal. We refit on all normal records and use one point above the largest held-out normal score. The [sensitivity check](../results/adaptation/normal.json) raised the normal maximum by 25% before adding one. ECML then gained 1,310 cases with the same single additional clean hit. These estimates do not imply a guaranteed false positive rate.
5. [SR-BH](https://fkie-cad.github.io/COMIDDS/content/datasets/sr_bh_2020/) is a pooled stream. The historical model uses both labels from July 17 and the first six hours of July 18. There were 215,207 positive labels and 83,815 controls in that earlier period. Only previously missed positives contribute candidate support. No later record enters this model. Timings partition the records but do not enter its features. Of the 7,505 added detections, 7,498 were unique triples absent from earlier inputs. This is supervised site adaptation. Source addresses do not identify individual users.
6. A [time-ordered follow-up](../results/adaptation/forward.json) reserved the next 68,138 records through noon for a further clean veto. All 29 additional clean hits were in that interval. On the subsequent 145,853 positives and 394,800 controls, the unchanged and recalibrated models respectively gained 7,372 and 7,349 with zero additional clean hits in either case. No improvement can be attributed to this second veto.
7. A second fitting procedure reserved separate lexical and structural budgets. On SR-BH it raised historical gains to 12,040 but added 297 clean interventions. [Later replay](../results/adaptation/forward2.json) still added 46. The separate-budget source dictionary gained 89 rather than 167 on calibrated ECML. The packaged source dictionary retains the original joint selection. The site learner tries separate budgets only if the original cannot corroborate three distinct positive training requests. This prevents tiny histories from producing a nominally fitted model that never matches.

Request triples collapse some forms of repeated traffic. Related inputs remain correlated. Inspecting the same datasets during development makes prospective site evidence essential. The research gates and the stricter local rollout checks are distinct. The source hashes identify observations, without authenticating labels.

## Local operation

Set up [one installation per web service](WEB.md#local-verification-before-approval). Keep existing HTTP defenses. The installed profile and its predecessor are stored locally. Site training JSONL is capped at 100,000 lines per file and 128 KiB per line. The benchmark evaluator handles larger static corpora independently.

| Mode | Inputs to `immunity web-profile --prepare MODE` |
|---|---|
| `transfer` | `--calibrate clean.jsonl --validate independent.jsonl` |
| `crossfit` | `--train normal-a.jsonl --calibrate normal-b.jsonl --validate independent.jsonl` |
| `history` | `--train past-labeled.jsonl --calibrate clean.jsonl --validate independent.jsonl` |

The original `patterns`, `contract` and `context` modes remain available. Fit and calibration records are trusted normal traffic except for `history` training, which requires explicit boolean `positive` labels. Independent records require both classes. A new profile must add at least three distinct positive detections, pass at least 1,000 fresh distinct controls, and cause no additional clean refusal. Approval requires the resulting proof. Local observation mode is preserved.

For a change, run `--retrain MODE` with the same inputs and repeat `--regression FILE` in order for **each** original validation cohort. Old files are checked by canonical line content and order. For an installation that predates cohort hashes, the first replacement checks the original counts and outcomes. Verify the provenance of that legacy file separately. Both profiles are evaluated independently alongside the other active protections. No old positive may be lost, and the new data must show incremental benefit. Failed verification leaves the active pointer unchanged. Approval atomically replaces it in SQLite. Workers take up the revision on their usual reload. The preceding model remains available for one-step rollback. `--withdraw` removes protection supplied by the active model.

```sh
immunity --home "$home" web-profile --retrain contract \
  --train fit.jsonl --calibrate cal.jsonl --validate new.jsonl --regression original.jsonl
immunity --home "$home" web-profile
immunity --home "$home" web-profile --approve NEW_PROOF
immunity --home "$home" web-profile --rollback NEW_PROOF
```

For automatic evaluation, designate a private directory outside version control with `--watch DIRECTORY`. Publish inputs using `--stage MODE` in place of `--retrain MODE`. This copies the supplied files into that directory and publishes `ready.json` last. Keep write access restricted and manage retention of these files. The aggregate release limit is 256 MiB. The Defender cycle checks file digests, parent, lease, pending review and evidence before staging a candidate. No model calls or automatic approvals are involved. `--refresh` runs the check now. `--stop-watch` revokes the watcher, `--discard PROOF` drops a pending proposal, and `--approve PROOF` promotes a reviewed candidate. Existing notification channels receive a generic review notice when enabled.

### Account history

Pass `authenticated_user` to the WSGI or ASGI middleware after the application's authentication layer. It is a synchronous function of the environment or scope returning `(tenant_string, account_string)` or `None`. Alternatively call `engine.evaluate_authenticated(event, tenant=tenant, subject=subject)` followed by `engine.feedback(event.id, status=status)`. Use identities already verified by the application. A client-supplied header and a shared network address do not establish account identity. The Rust HTTP engine supports the site models. It cannot infer verified application accounts.

An installation-specific HMAC key protects tenant, subject and action references. Preserve the private `immunity.db.users-key` file. Only unflagged normal requests with confirmed 2xx responses on the same UTC day can establish recurring behavior. After seven separate successful days, stable operations require three days of support and six-hour UTC bins require two. Above-normal volume, an unusual time or a changed operation generates a tag and review alert. This does not authorize or automatically deny a request. Changes require three separate successful days and a separate operator decision to expand the profile. Keep the ordinary authentication and access checks.

Use `immunity web-users`, `--show REF`, `--accept REF PROOF` and `--forget REF`. Daily summaries retain 90 days, and inactive profiles expire after 90 days. The store caps subjects at 50,000 and distinct daily action samples at 64 per subject. User history is separate from ordinary incident logs. The [120-day simulation](../results/adaptation/behavior.json) uses twelve synthetic accounts, shared and changing addresses and eleven restarts. It verifies eighteen changed operations, twelve time deviations, rejected regression, supervised approval and rollback. It does not estimate detection performance for real people.

## Reproduction

No credentials are required. The first check validates aggregate results and reruns the disposable application and account exercise. Full replay uses [pinned files and a local interpreter](WEB.md#reproduction). Keep `work`, the structural `cache` and `py` from those instructions. Use a private directory with the raw public inputs and disable outbound access when scoring. The transfer cache includes normalized request text and must not be published.

```sh
export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1
python benchmarks/external/check_adaptation.py
python benchmarks/web_adaptation.py
db="$work/adaptation"
mkdir -m 700 "$db"
for site in crs csic wcp ecml sr-bh; do
  "$py" benchmarks/external/adaptation.py "$work" "$db" "$site"
done
for arm in source history; do
  "$py" benchmarks/external/transfer_learning.py "$db" "$arm" > "$db/$arm.json"
  "$py" benchmarks/external/transfer_learning.py "$db" "$arm" --separate > "$db/$arm-2.json"
done
for site in wcp ecml sr-bh; do
  "$py" benchmarks/external/transfer_learning.py "$db" "$site" --source "$db/source.json" --history "$db/history.json"
  "$py" benchmarks/external/transfer_learning.py "$db" "$site" --source "$db/source.json" --history "$db/history.json" --corroborate
  "$py" benchmarks/external/transfer_learning.py "$db" "$site" --source "$db/source-2.json" --history "$db/history-2.json" --corroborate
done
for site in csic ecml sr-bh wcp; do
  "$py" benchmarks/external/crossfit.py "$cache" "$site"
done
"$py" benchmarks/external/forward_web.py "$work" "$db" "$db/history.json"
"$py" benchmarks/external/forward_web.py "$work" "$db" "$db/history-2.json"
"$py" benchmarks/external/transfer_site.py "$work"
"$py" benchmarks/external/transfer_controls.py "$work"
```
