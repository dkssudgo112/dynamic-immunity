# Optional WAF observation

[한국어 설계와 실측 결과](waf.ko.md) · [Reproduction](../benchmarks/external/WAF.md) · [Measurements](../benchmarks/results/waf)

Dynamic Immunity continues to work on its own. Enable the local observer to measure what [Coraza](https://github.com/corazawaf/coraza/tree/v3.8.1) and [OWASP CRS](https://github.com/coreruleset/coreruleset/tree/af4996c059bb1bdfc269f685b5c816d33027f242) would have decided. The observer has no authority to block, approve, or train. There is no synchronous two-firewall mode or conversion to SecLang.

## Install from this source tree

Use a new home for the example. Skip initialization on an existing installation. Use a test app you control. The proxy's normal startup checks send GET requests to its own upstream. Rebuild the Rust binary for this revision if using Edge.

```sh
python3 -m pip install .
immunity init --mode observe --no-ai
immunity waf install
immunity waf status
immunity proxy --upstream http://127.0.0.1:8000 --listen 127.0.0.1:8080 --waf-shadow
```

Only the optional build requires Go 1.25.6 or later, downloads and a writable, trusted home. The wheel includes Go source, a module lock file and checksums. Installation fetches the pinned public CRS archive over HTTPS. The build verifies the rules, recommended configuration and Go modules, embeds them in a local worker, then checks the worker on a local sample before switching the installation pointer. For a prepared module cache and CRS checkout use `GOPROXY=off immunity waf install --crs-directory PATH`. Installing or updating does not start or change a running proxy. Stop observation by restarting the proxy without `--waf-shadow`. Review upstream licensing before redistributing built binaries.

The opt-in process sees HTTP request data including potentially sensitive cookies, headers and bodies over local pipes. Only enable it where that processing is permitted. It has no listening socket. Its additional status file holds aggregate counts. Existing DI retention still applies. The observer has a 32-entry queue and a batch limit of eight. Bodies above the smaller of the site's inspection limit and 64 KiB, and targets above 8,192 bytes on Rust or characters on Python, are omitted. A missing worker prevents startup when explicitly requested. Runtime observation failures do not relax or strengthen DI enforcement. Both engines report on requests that reached the DI decision stage. Forwarded session history, raw wire parsing, client addresses and response processing may differ from other products. Use one proxy per home for monitoring. Poll `immunity waf status` from another terminal. Check freshness, worker health, counts and omissions before comparing.

## Compare offline

Use `immunity waf compare requests.jsonl` for the installed worker, or `immunity waf compare requests.jsonl --recorded` with decisions exported from an existing WAF. The latter needs no Go installation. Preserve the requests at a common point before either decision. Neither mode forwards the requests. Each starts with a detached local DI policy snapshot.

```jsonl
{"method":"GET","target":"/calendar","headers":{"Host":"calendar.example.org","Accept":"text/html"},"label":"normal","waf_blocked":false}
```

Include the Boolean `waf_blocked` only for recorded decisions. Fields `headers`, UTF-8 string `body` and `label` are optional. Choose `restricted` or `normal` only with independent evidence. Other cases default to `unknown`. Up to one million lines, 256 KiB per line. Review `both`, `immunity_only`, `waf_only` and `neither` for each cohort. In particular, adding every WAF intervention would also add every WAF-only error.

On 25,065 CSIC anomaly labels, an exploratory local DI profile added 1,248 hits beyond CRS while CRS alone found 3,059 that the profile missed. On the site-specific SR-BH panel the same approach increased DI-only positives by two and DI-only clean interventions by 75 over baseline. The default CRS configuration intervened on every ECML request. These are request-phase comparisons with reused panels, incomplete HTTP metadata and no site tuning of CRS. Do not extrapolate them to production.
