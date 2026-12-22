# Web protection with Coraza and OWASP CRS

[한국어 설계와 실측 결과](waf.ko.md) · [Reproduction](../benchmarks/external/WAF.md) · [Measurements](../benchmarks/results/waf)

The web wheel includes [Coraza 3.8.1](https://github.com/corazawaf/coraza/tree/v3.8.1) and [CRS 4.31.0](https://github.com/coreruleset/coreruleset/tree/af4996c059bb1bdfc269f685b5c816d33027f242). New web homes start with WAF observation. Existing homes keep their settings. A qualified release starts blocking on the next proxy start after human approval. DI keeps its own decision, risk history, decoys and global observation mode.

## Install a release wheel

Download the matching `1web` wheel and `SHA256SUMS` from [GitHub Releases](https://github.com/dkssudgo112/dynamic-immunity/releases/tag/v0.2.0). Verify the digest, install with `python -m pip install ./FILE.whl` in a fresh virtual environment and skip the build and install commands below. The `py3-none-any` wheel is the lean edition.

## Install from this source tree

Build on the target platform with Go 1.25.6 or later and a pinned CRS checkout. The web wheel includes a verified native worker, the rules and license notices. A deployment host needs neither Go nor a rule download. Rebuild Rust Edge for this version if using it. The commands below assume a new virtual environment, a new private directory and a loopback app you control. Startup checks send GET requests to the configured upstream.

```sh
python3 scripts/build_web.py --crs-directory /path/to/crs-4.31.0
python3 -m pip install dist/*-1web-*.whl
export IMMUNITY_HOME="$HOME/.immunity-web"
immunity --home "$IMMUNITY_HOME" init --mode enforce --no-ai
immunity protect --upstream http://127.0.0.1:8000
```

The global DI mode in this example is enforce. The WAF starts in observe. Use `proxy` to run a globally observing site. Both `protect --upstream` and `proxy` support `--waf off|observe|enforce`. The old `--waf-shadow` flag means observe. These flags apply to one run. Other integrations, including external authorization, middleware, agents and database gates, do not start the WAF.

The lean package works independently. To add Coraza run `immunity waf install` and `immunity waf mode observe`, then restart the proxy. A source build downloads pinned inputs. With an existing module cache use `GOPROXY=off immunity waf install --crs-directory PATH`. On web wheels the default installation uses the embedded build. Use a trusted home writable only by its administrator.

## Approval and rollback

Use a second terminal with the same home. Provide an independent, labelled validation file in the format below, omitting `waf_blocked`. Include both normal and restricted cases, representative headers, bodies and all critical workflows. The validation runs locally. Every row needs a label, at least one restricted request must trigger a WAF denial and the WAF must accept every normal control, operator keep and configured server allow example. The operator still assesses coverage, performance and the cost of a missing verdict.

```sh
export IMMUNITY_HOME="$HOME/.immunity-web"
immunity waf validate validation.jsonl --upstream http://127.0.0.1:8000 --on-error di --timeout-ms 100
immunity approvals show ID
immunity approvals approve ID
immunity waf status
```

Use the returned ID. Follow the configured approval channel, or deny with `approvals deny ID`. The worker handles dashboard and messaging decisions. Restart the proxy with the same upstream URL. An explicit `--waf enforce` also requires approval. A new executable, target, inspection limit or protected example set requires revalidation. To withdraw the approval and cancel pending requests, run `immunity waf mode observe` or `immunity waf mode off` and restart. Running listeners keep their startup policy.

The WAF can veto a DI pass with HTTP 403. DI denials and decoys take precedence. A veto supplies no application response to DI and creates no normal sample or extra risk penalty. The queue holds 32 requests and processes up to eight at once. The request budget is 1–3000 ms, default 100 ms. A timeout, full queue, unavailable worker or unsupported size counts as missing. The default `--on-error di` preserves the DI result. Choose `--on-error deny` to return HTTP 503 in those cases. This affects legitimate uploads too. A requested worker must start successfully.

The worker sees headers including cookies and a request body over local pipes. Only enable this processing where permitted. It uses a substitute address and inspects requests only. Limits are 8,192 target bytes and the lesser of 64 KiB and the site's body limit. Use one proxy per home. Check `mode_on_restart` separately from `last_session.mode`, worker health, timestamps and counts. Late comparisons can differ from actual vetoes. Restart a terminated worker with the proxy.

## Reviewed feedback

The status file retains counts and up to 64 recent disagreements with opaque event IDs, times, the intervening engine and up to 16 matched rule IDs. Older workers return verdicts only. Existing DI retention still applies. Within 24 hours use independent evidence to run `immunity waf review EVENT_ID normal` or `restricted`. Use `unknown` to defer. From the latest 1,000 reviews, the next authorized research round receives only confirmed counts over 90 days, capped at 100 per category. No automatic labels, penalties, rules or changes to production scores follow from a disagreement.

## Local timing

The [single-client loopback measurement](../benchmarks/results/waf/approved-loopback.json) rotates six configurations with DI enforcing, 20 warmups and 600 timed normal calendar requests per configuration. With WAF enforcement, p95 increased from 0.3428 to 0.6804 ms on Rust and from 0.4860 to 0.9118 ms on Python. Neither enforcement run fell back to DI or timed out. Measure concurrent traffic and representative bodies separately before rollout. See [the reproducible fixture](../benchmarks/waf_loopback.py) and [web wheel checks](../tests/test_waf_web.py).

## Offline comparison

Use `immunity waf compare requests.jsonl` for the installed worker, or `immunity waf compare requests.jsonl --recorded` with decisions exported from an existing WAF. The latter needs no Go installation. Preserve the requests at a common point before either decision. Neither mode forwards the requests. Each starts with a detached local DI policy snapshot.

```jsonl
{"method":"GET","target":"/calendar","headers":{"Host":"calendar.example.org","Accept":"text/html"},"label":"normal","waf_blocked":false}
```

Include the Boolean `waf_blocked` only for recorded decisions. Fields `headers`, UTF-8 string `body` and `label` are optional. Choose `restricted` or `normal` only with independent evidence. Other cases default to `unknown`. Up to one million lines, 256 KiB per line. Review `both`, `immunity_only`, `waf_only` and `neither` for each cohort. In particular, adding every WAF intervention would also add every WAF-only error.

On 25,065 CSIC anomaly labels, an exploratory local DI profile added 1,248 hits beyond CRS while CRS alone found 3,059 that the profile missed. On the site-specific SR-BH panel the same approach increased DI-only positives by two and DI-only clean interventions by 75 over baseline. The default CRS configuration intervened on every ECML request. These are request-phase comparisons with reused panels, incomplete HTTP metadata and no site tuning of CRS. Do not extrapolate them to production.
