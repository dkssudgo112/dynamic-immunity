# Replaying the optional WAF comparison

Use the clean CRS checkout, exact commits, source terms and offline prerequisites from [the external protocol](README.md#reproduction). Build the four HTTP caches under `$work/http` as described in [the web study](PROSPECTIVE.md#reproduction-without-api-calls), with original input files under `$work/data`. Keep all external records outside the repository. The benchmark reader verifies digests. The operational worker has stricter size limits than this offline comparator.

```sh
set -eu
umask 077
export PYTHONPATH=src:benchmarks/external
(cd src/dynamic_immunity/waf_worker && go mod download && go mod verify && go build -mod=readonly -o "$work/coraza" .)
export GOPROXY=off
for site in csic ecml wcp sr-bh; do
  python benchmarks/external/waf_pair.py "$work" "$site" "benchmarks/results/waf/$site.json" --verify
done
cargo build --release --locked --manifest-path edge/Cargo.toml
python benchmarks/waf_loopback.py "$work/crs"
python benchmarks/external/check_access.py
```

The portable check compares counts and a digest of ordered decisions. For new timing results use a new output path and `--timed` instead of `--verify`. In the [framing control](waf_pair.py) the method, target, headers and body are the same on both sides. Fill missing host and accept fields and repair the length if transfer encoding is absent. Preserve the remaining metadata. The default DI result is kept even if an extra profile would pass the record. Local profiles come from the corresponding site's earlier trusted input. WCP positives use the existing held-out triple split. Cases include repeated inputs. The [Coraza worker](../../src/dynamic_immunity/waf_worker/main.go) runs inbound CRS, paranoia level 1, threshold 5, with no local exclusions. The original data do not supply complete wire sessions.

Timing in the four panel files measures Coraza from transaction creation to decision and Python from event construction through dry-run classification. Profile times add the individual scorer after the shared baseline. Fixture conversion, network and responses are excluded. Measurements overlap other work on the host. Use [the separate loopback trial](../waf_loopback.py) for client-observed time including application and proxy. It compares sequential normal requests across four arms with equal upstream connection reuse and rotates their order. The historical `loopback.json` predates Rust observation. The `edge-loopback.json` and `batch-loopback.json` files compare single-item and bounded parallel worker protocols on the same machine. Absolute times and queue drops will vary.

The [paper comparison and review logic](../../docs/adaptive-evidence.ko.md) distinguish observed errors from rule disagreement. An unlabelled record is never assumed benign.

## Business workflow control

[The local fixture comparison](../waf_contracts.py) reads an existing, isolated [field service](../../scripts/field_service.py) and an installed observer from a separate WAF home. It requires a current, matching replica. Both passes run on event objects with the same business obligations. No HTTP traffic is sent. Run from the repository root with `PYTHONPATH=src:scripts python benchmarks/waf_contracts.py FIXTURE WAF_HOME NEW_OUTPUT`. Learned rules and recent event counts depend on service age. The [recorded result](../results/waf/fixture.json) came from the already running loopback installation and measures recognition of its configured business obligations.
