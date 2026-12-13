# Connect new managed assets by role

To publish routes and check access without product-specific code, use [Envoy gateway enrollment](mesh.md). Kubernetes Service directories use `kind: kubernetes-services` and an administrator-managed role label.

Use [the session listener](stream-access.md) to provision native client sockets and revoke open connections from the same inventory sources.

For Windows, Linux and macOS devices with individual certificates, [native audit collection](host-audit.md) pairs the certificate with the inventory ID using `host-bind`.

See [workload admission and check receipts](managed-gates.md) to add `--guard` to a site and attach product callbacks.

[한국어 운영 가이드](managed-assets.ko.md) · [Catalogs](catalogs.md) · [Site policy](enterprise.md) · [Lab evidence](inventory-labs.md)

A `fleet` catalog joins an authorized directory with a shared audit feed. A new member of a reviewed role inherits its observation profile and can start sending signed facts at the next poll. The directory never selects credentials, commands, destinations, permission grants or model prompts. The separate [`immunity fleet` command](fleet.md) shares web defense across installations.

## Prepare an observation profile

Save a private `directories.json` with the allowed scope. Omit `source` and `group_by` together for metadata alone. Use stable IDs attached by a trusted collector. Unverified client fields cannot establish device identity.

```json
{
  "tenant":"office",
  "catalogs":[{
    "id":"branch","kind":"fleet","zone":"operations",
    "roster":{"kind":"netbox","object":"devices","site_id":12,
              "source":{"origin":"https://assets.example.invalid","key_env":"DI_PRODUCT_NETBOX"}},
    "source":{"file":"audit.jsonl"},"group_by":"/device_id"
  }]
}
```

| Directory | Settings and join identity |
|---|---|
| [NetBox REST](https://netboxlabs.com/docs/netbox/integrations/rest-api/) | Select `devices` or `vms` at one numeric site ID. Join on the string form of the numeric object ID. Use separate catalogs and event streams for the two ID spaces. Only active objects with mapped role slugs qualify. Use a read-only V2 token |
| [ServiceNow Table API](https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html) | `{"kind":"servicenow","assignment_group":"11111111111111111111111111111111","active_statuses":["1"],"source":{"origin":"https://instance.example.invalid","key_env":"DI_PRODUCT_CMDB"}}`. Specify your actual installation statuses. Join on `cmdb_ci.sys_id` and map `sys_class_name`. Requires `X-Total-Count` |
| [Ansible JSON](https://docs.ansible.com/projects/ansible/latest/dev_guide/developing_inventory.html) | `{"kind":"ansible","file":"hosts.json","group":"managed"}`. Supply a trusted static `ansible-inventory --list` export. Joins on host alias. Only descendants of the selected group participate. Overlapping approved roles require review. Host variables are ignored |
| Local JSON array or CSV with headers | `{"kind":"records","file":"assets.json","key":"/id","role":"/class","incarnation":"/created"}`. Include the optional generation field when identifiers can be reused |

Use fixed HTTPS origins and dedicated `DI_PRODUCT_*` bearer grants of at least 32 printable non-space ASCII bytes. Set `roster.source.ca` for a private CA relative to the inventory. Only `127.0.0.1` can use HTTP. Returned URLs are never followed.

```bash
immunity onboard fleet-draft directories.json observe.json
immunity --home OBSERVER onboard connect observe.json
immunity --home OBSERVER onboard connections --history
```

The first command reads the approved directories and writes a new private file beside the input. Review role hints and the generic `service` fallback. No communication keys, policy authority or signatures are granted. Keep the file private because it can contain role names and management origins.

Use an [inventory source](inventory.md) such as an append-only JSONL file, SQLite table, fixed URL or registered product collector. For OTLP JSON files choose `"format":"otlp"` and `"group_by":"service.instance.id"` or `"group_by":"service.name"`. Use a unique ID if names overlap. Keep raw logs separate from reviewed examples.

## Share reviewed examples and deliver evidence

Copy the result to `managed.json`. Review each role under `profiles`. The following fragment opts into a channel for one role. Use domain-specific event names verified by the source owner.

```json
{
  "databases":{"domain":"database","signal":{"channel":"branchdb","map":{"bulk_alert":"database.bulk"}}},
  "workstations":{"domain":"host"}
}
```

- Add `"design":{"training":"reviewed/database.json"}` to the selected profile to share an observation candidate. Each pass runs the designer once per role, then replays the candidate against each member's records in shadow mode. A directory cannot enable a gate or supply training labels. Supply a role-level panel for managed members.
- `signal` supports `format` (default `json`), `map`, `fields`, `milliseconds` and `link_actors`. User and session identities default to separate pseudonyms per member. Only enable `link_actors` when independent sources share a verified canonical account ID. Sessions remain scoped. The collector derives the asset from the directory membership. Map replicas of the same feed to the same trust zone.
- `role_unmapped`, `role_conflict` and `inactive` suppress signing. Unlisted records are rejected. A role or generation change, or a rapid rejoin, discards older evidence. Keep clocks synchronized. Incomplete pages, duplicate IDs or a newly empty directory retain the last roster as `catalog_error`. Remove the catalog from the reviewed configuration to retire the entire group.

```bash
immunity onboard fleet-config managed.json collector.json --site office=branchdb
```

Omit `--site` for central-only delivery. Repeat it to select channels per recipient. Provision independent secrets for the printed environment names. Keep `DI_FLEET_IDENTITY` at the trusted collector and align identity keys with the local actor guard if required. Never send product tokens or private identity keys to the learning worker. Set top-level `"forward":"collector.json"` in `managed.json` after review. Regenerate a fresh collector file for a changed binding.

```bash
immunity --home OBSERVER onboard connect managed.json --interval 10
```

- Copy only the matching `tenant`, `audience` and `sources` into the central receiver configuration. Its input is `OBSERVER/connections/central.jsonl`.
- Use `collector.json`'s `fleet_sites.office` for the site's recipient and source bindings. Set `node` to `office` and supply approved targets, signature pins, health checks and regression probes. Its input is `OBSERVER/connections/site-office.jsonl`.
- Deliver each file over an authorized channel to the corresponding receiver's `spool`. Limit access by recipient. Rotate before 128 MiB after confirming handoff. `emitted` and `site_emitted` count local file writes. Check receiver verification and `delivery_errors` separately.

Follow [independent validation and rollout](enterprise.md) to activate policies. New evidence can then affect installed guards. The directory alone cannot deploy agents, configure firewalls or prove a gate was consulted. Require `--require-gates` to fail coverage checks for members without recent verified activity.

Limit one observer to 4,096 total assets, 64 catalogs and 128 roles per catalog. Standard record snapshots and CSV support 512 rows. File snapshots and individual API responses are bounded at 2 MiB. Split larger environments by administrative scope.

[Local NetBox and Ansible](../benchmarks/results/fleet-netbox.json) use real directory data created for the test and synthetic activity. ServiceNow has [HTTP fixture coverage](../tests/test_fleet_catalogs.py). The [SQLite trial](../benchmarks/results/fleet-gate.json) exercises an existing connection with a signed policy, synthetic cases, simulated approvals and time. The [4,096-member benchmark](../benchmarks/results/managed-assets.json) measures local processing only.
