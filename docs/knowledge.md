# Defense knowledge graph

[한국어](knowledge.ko.md) · [Operator manual](README.md) · [CLI](cli.md#knowledge) · [Retention](memory.md)

Trace an incident to its evidence, the model's assessment, independent checks, human decisions and later outcomes. This feature is in the source tree after the `v0.1.0` tag. Back up existing homes and upgrade workers together. Install from a checkout with `python -m pip install .`.

## Follow an incident

Sign in to the dashboard, select an incident and choose **Trace decision**. In **Defense knowledge**, select any linked record to explore its neighbors. Some links may be absent after retention or an upgrade.

```sh
immunity --home "$HOME/.immunity-site" knowledge status
immunity --home "$HOME/.immunity-site" knowledge list incident
immunity --home "$HOME/.immunity-site" knowledge trace --incident INCIDENT_ID
immunity --home "$HOME/.immunity-site" knowledge trace --id NODE_ID --depth 4
```

Use a local ID from `immunity incidents` for `INCIDENT_ID`. Use the 64-character graph reference from the list for `NODE_ID`. References keep account names, file paths and service names out of the graph.

| Start with | Follow the links to |
|---|---|
| Incident | Observations, matched rules, AI assessments, earlier reviews and subsequent human labels |
| Rule | Examples, state changes, rejection, retirement and replacement |
| Supplemental alert | [Code review or runtime evidence](adapt.md), independent checks, missed detections, false alarms, unresolved events, approval and suspension |
| Vulnerability response | Service, package, deployed artifact, exposure, advisory, detector evidence, [virtual patch](virtual-patching.md), [update and recovery](response.md) |
| Training | Reproducible exercise ancestry, retests, learner generations and evaluation fingerprints in a separate synthetic partition |

An update and a temporary patch for the same deployment and advisory case share an incident. A missing required code review stops the source-based workflow. Runtime-only plans rely on explicitly mapped observations and independent review. A human label does not grant deployment authority.

## What Defender can recall

SQLite remains local. Keep each customer in a separate home with its own account, credentials and database. Request evaluation runs independently of graph queries and remote databases.

- Defender considers other clients with the same policy revision, surface and rule IDs. It checks human labels against retained events from the last 90 days. Changed and missing events are excluded.
- Only counts of earlier confirmed incidents and normal cases from up to eight other principals are added to the existing model input. Recall requires no new provider or model call. [Existing data sharing settings](safety.md) govern the incident being investigated.
- A recommendation still needs its usual checks and approvals. Stored version, model profile and input/output fingerprints help detect changes. They cannot reconstruct omitted text or internal model state.
- In `config.json`, set `knowledge.recall` to `false` to omit prior human counts. Set `knowledge.enabled` to `false` to disable indexing, lookup and transfer. Existing records remain. Restart the relevant workers after changes.

**Protection coverage** shows verified operations and the latest proof for each listed asset. An observed asset has observation only. Expired evidence can no longer establish coverage. Without an independent inventory, coverage is unknown. See [inventory](inventory.md) and `immunity onboard coverage --gaps`.

## Exchange and withdrawal

Sharing is off by default. Use a separate channel inside one trusted administrative fleet. This channel runs independently of [ordinary Fleet sync](fleet.md), which can carry raw events and policies.

1. Configure [supplemental alerts](adapt.md) with separate local training and validation data on both sites.
2. Generate a unique channel ID for each service with `python -c "import secrets; print(secrets.token_hex(32))"`. Merge the appropriate section below into each site's `config.json`. Replace the local service names and `CHANNEL_ID`.

Publisher

```json
{"knowledge":{"publish":{"reports":"CHANNEL_ID"}}}
```

Subscriber

```json
{"knowledge":{"subscribe":{"regional":"CHANNEL_ID"}}}
```

3. Provision a separate random `IMMUNITY_KNOWLEDGE_TOKEN` of at least 32 characters in the two processes. Keep it distinct from the Fleet secret. All members holding this token share trust. Channel IDs cannot isolate unrelated customers.
4. Run the loopback example in two terminals. For remote connections, configure `--certfile` and `--keyfile` on the publisher and an HTTPS URL with a trusted `--cafile` on the subscriber.

```sh
immunity --home "$HOME/.immunity-site" knowledge serve --listen 127.0.0.1:9293
immunity --home "$HOME/.immunity-region" knowledge pull http://127.0.0.1:9293 --follow
```

Only active, locally approved supplemental rules under 90 days old are eligible. Forwarding received suggestions is prohibited. Each offer contains a channel, receipt fingerprint and a rule expressed in fixed event symbols and time bounds. Logs, commands, prose and authority stay local.

Receiving a suggestion changes no policy. The next `adapt learn` must qualify it locally with separate evidence and a separate human decision. It can only produce supplemental alerts. With `--follow`, refreshes run every 60 seconds. Investigate and restart after connection errors. Removal from a valid snapshot withdraws that receipt and suspends dependent alerts. After at most 300 seconds without renewal the suggestion cannot be used. Withdrawn receipts cannot be reused. Independent policies are unaffected.

## Recovery and optional PostgreSQL

- The first scheduled cleanup indexes up to 256 retained incidents and 500 active or observing rules. Run `knowledge reconcile` to retry. This cannot reconstruct missing historical reviews. An indexing failure suspends recall and publication to PostgreSQL. Repair the cause and reconcile. The last known gap remains visible.
- Reads exclude expired rows. Default maximum retention is 366 days, 180 days for workflow relationships and 90 days for incident reviews and coverage. Cleanup caps nodes at 50,000 and edges at 150,000. Protect these records as sensitive metadata.
- For multi-site reporting install `python -m pip install ".[databases]"` and set `IMMUNITY_KNOWLEDGE_DSN` for a dedicated PostgreSQL database. Run `immunity --home "$HOME/.immunity-site" knowledge mirror --site branch-a` to replace a site's snapshot in one transaction. Use unique site IDs, separate tenant credentials, authenticated connections and a trusted schema. Publication is explicit. A failed transfer leaves the previous snapshot intact. Check `di_sites.captured` and filter for unexpired rows in `di_nodes` and `di_edges`. Plan remote refresh and erasure separately.

The [synthetic check](../benchmarks/knowledge.py) compares disabled, index-only and human-review recall modes. The scripted responses check wiring only. Real-world performance requires independent measurement.
