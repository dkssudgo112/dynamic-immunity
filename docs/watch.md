# Watch for security advisories

[한국어](watch.ko.md) · [CLI](cli.md#watch) · [Virtual patches](virtual-patching.md) · [Updates](response.md) · [AI profiles](ai-gateway.md)

The optional Defender job polls every five minutes by default while the worker runs. It collects bulletin IDs, checks registered deployments independently of the news, and can prepare two separate approval requests. Installing the package does not enable polling.

## Try a disposable service

Run in one shell after installing the checkout. Use fresh keys solely for this exercise.

```sh
export DI_VIRTUAL_HEALTH="$(openssl rand -hex 32)"
export DI_WATCH_WITNESS="$(openssl rand -hex 32)"
immunity watch demo watch-lab --mode runtime --target database.read --grouped
immunity --home watch-lab watch run
immunity --home watch-lab watch status
immunity --home watch-lab approvals
```

Here `--grouped` covers two columns while preserving a normal read. Use `immunity --home watch-lab virtual status export` to inspect exclusive support and approval status. A running [`protect`](cli.md#protect) with the site worker enabled can handle these checks without another worker.

The synthetic publisher, verifier, test wheels and approval store are local. Repeat the poll to check deduplication. For a service with source, try `--mode source --target agent.tool` in a fresh directory. Neither example needs a remote model or a messaging channel.

## Connect a site once

1. Set up a [registered update plan](response.md) including runtime observations, exposure, pinned tests, deployment and recovery. Set `response.automatic` to `scan` for correlation or `prepare` to rehearse and request approval. The job skips `off` plans. Use `release_file` for artifacts that arrive after publication.
2. Select sources in the private home’s `config.json`. The examples cover subsets of public announcements. No source guarantees complete coverage or immediate delivery.

```json
{
  "advisory_watch": {
    "sources": {
      "github": {"url": "https://api.github.com/advisories?per_page=30"},
      "debian": {"url": "https://www.debian.org/security/dsa-long"},
      "cisa": {"url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
      "vendor": {"file": "/srv/site/bulletins.txt"}
    }
  }
}
```

3. Add `"witness": {"file": "/srv/site/independent.json", "key_env": "DI_WATCH_WITNESS"}` to each `updates.NAME.response`. **Migration affects this entire home.** Review all plans before enabling the job. Existing response plans without independent evidence cannot qualify. The watcher suppresses legacy feed authors and automatic direct update requests from feeds.
4. Keep each [virtual patch plan](virtual-patching.md) bound to its service, operation, source or runtime mode, probes, pilot size and lifetime. Replace these fields to let a newly verified ID and new test hashes arrive without editing configuration. Register separate slots for concurrent protections.

```json
{
  "advisory": "auto",
  "automatic": true,
  "author": "auto",
  "training": {"file": "/srv/site/train.json"},
  "validation": {"file": "/srv/site/check.json"}
}
```

5. Check once with `immunity --home SITE watch run`. Load the configuration in the existing worker or run `immunity --home SITE defender run` for a dedicated worker. `defender.timers.advisory-watch` sets the interval in seconds. Zero disables periodic collection. The separate virtual patch monitor continues. `watch status` shows the last poll and its age. Use `virtual status NAME` and `respond status NAME` to check current decisions and enforcement.

## Treat publishers as untrusted

The collector scans UTF-8 RSS, Atom, JSON or text for CVE, GHSA, PYSEC and MAL identifiers. It never follows embedded links, expands XML entities, executes instructions or supplies articles to the model. Each of up to 12 sources is limited to 4 MiB and 8,192 unique IDs. Public HTTPS uses port 443, checked public addresses, hostname verification and no redirects or compression. Have a separate collector atomically publish regular files for authenticated APIs. Keep credentials out of URLs.

The `inventory` section correlates recent SBOM or installation findings from the inventory worker. A deployment requires a runtime observation no older than 15 minutes and an OSV match or a reviewed publisher record. OSV lookup sends registered package names, ecosystems and versions. Use `feeds.osv_enabled=false` with pinned `response.record` for offline verification. Missing headlines cannot suppress the authoritative lookup. Headlines alone cannot cause a model call, trial installation or approval request.

Operate the verifier independently of the publisher. Two mirrors of one compromised origin are a single source. Verify affected and fixed versions, binary hashes and independent test evidence before issuing this statement. Never automatically sign the collector’s output. Replace the placeholder hashes and example times with verified data.

```json
{
  "update": "orders", "service": "orders", "ecosystem": "PyPI", "package": "di-example",
  "version": "1.0.0", "runtime_sha256": "RUNTIME_SHA256",
  "serial": 42, "issued": 1900000000, "expires": 1900003600,
  "advisories": [{"id": "CVE-2099-90001", "fixed": ["1.0.1"]}],
  "release": {"version": "1.0.1", "sha256": "ARTIFACT_SHA256"},
  "protections": {}
}
```

```sh
immunity watch attest DI_WATCH_WITNESS --panel export train.json check.json < reviewed.json > independent.new
```

Only on success, publish the result atomically at the configured location. Repeat `--panel` for additional slots. Provide [disjoint labeled panels](virtual-patching.md) with the same service, version, runtime hash, advisory and target. The verifier computes both pins. The model never gets the independent panel. Missing labels cannot be inferred from an article. A verified overlay can proceed separately with `release` set to `null`.

- Use a dedicated random HMAC-SHA256 key shared only by the site verifier and worker. Isolate it from publisher access, model credentials and health probes. A worker holding this secret could also authenticate reports. This design cannot prove organizational independence or protect against simultaneous compromise of the trusted systems.
- `issued` and `expires` are Unix seconds with a maximum lifetime of 24 hours. Increase `serial` per plan for every change. The home database retains the latest authenticated revision. Identical polls are idempotent. Rollback, conflicting revisions and expired statements fail closed. Renew before expiry to keep an automatic veto effective. Revoke by publishing a higher revision with empty `advisories` and `protections` and a null `release`.
- Each publisher record must match a corroborated ID or alias and the exact sorted unique `fixed` list. Extra aliases cannot expand the authorization. Inspect `witness_*` for missing or conflicting evidence, `release_conflict` for a disputed artifact, and `unavailable` versus `no_identifiers` for source health. Outages do not demonstrate repair.

## Model and approval boundaries

`local` selects a deterministic candidate. `ai` requires a permitted model. `auto` uses the local choice when no authorized research route is available. At most three eligible [managed research profiles](ai-gateway.md) are tried in order within the existing budgets. Explicit refusals stop routing. An unchanged failure does not trigger repeated scheduled model calls.

Use the managed Chat, Responses, Messages, Gemini, Ollama or CLI profiles. For other APIs or tools, expose a supported protocol in a site adapter. For example, a `custom` adapter can return `{"choices":[{"message":{"content":"{\"choice\":0}"}}]}` from `POST /chat/completions`. No arbitrary executable is registered by a bulletin. Models receive aggregate evidence and available field names and can only select a candidate by integer index.

A temporary veto needs independent controls, human approval, a bounded pilot and healthy samples. Permanent updates require separate isolated testing and a separate grant. Both paths recheck evidence at execution. Watched deployments use a minimal environment. Use a site identity for deployment and a separate sandbox for untrusted packages. A Python virtual environment alone cannot contain hostile code.

See [OWASP on indirect prompt injection](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) and [TUF on expiration and rollback checks](https://theupdateframework.github.io/specification/latest/). This feature does not implement the full TUF specification.
