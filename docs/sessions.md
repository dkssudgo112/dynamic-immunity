# Discover active sessions and respond to one approved login

[한국어 운영 가이드](sessions.ko.md) · [Catalogs](catalogs.md) · [Signed policies](enterprise.md) · [Local results](../benchmarks/results/session-lab.json)

A session directory discovers new logins in an authorized management scope. Each session gets its own approval, even when a user has several. A separate site worker checks the policy, live evidence, affected applications and owner again before acting.

| Kind | Inventory and supported response | Verification |
|---|---|---|
| `keycloak` | Enabled clients matching one realm prefix, with unique sessions. [Remove a single SSO session](https://www.keycloak.org/docs-api/latest/rest-api/index.html) only if **every** linked app is in scope | Local Keycloak 26.8.2. Three live tokens, one approved logout and two unaffected sessions. Offline JWT validation and client-local sessions can outlive this action |
| `azure-sessions` | [List user sessions in one host pool](https://learn.microsoft.com/en-us/rest/api/desktopvirtualization/user-sessions/list-by-host-pool?view=rest-desktopvirtualization-2024-04-03) and [disconnect one](https://learn.microsoft.com/en-us/rest/api/desktopvirtualization/user-sessions/disconnect?view=rest-desktopvirtualization-2024-04-03) without logging off | Recorded API shapes in unit tests. No live Azure tenant tested. `azure-vdi` remains a separate host heartbeat feed |
| `app-iam`, `app-pam`, `app-vdi` | App-owned session directory with a conditional disconnect | SQLite-backed reference service and live HTTP requests. Each host product needs an integration |

## Start with read access

Keep inventory and credentials private. Select only the grants you own. The site and inventory must have the same tenant. The following private `inventory.json` illustrates the fields.

```json
{
  "tenant": "office",
  "catalogs": [
    {"id":"sso","kind":"keycloak","realm":"staff","client_prefix":"office-",
     "source":{"origin":"https://id.example.invalid","client_id":"session-reader","secret_env":"DI_PRODUCT_READER"}},
    {"id":"desktops","kind":"azure-sessions","subscription":"11111111-1111-1111-1111-111111111111",
     "resource_group":"work","pool":"remote",
     "source":{"origin":"https://management.azure.com","key_env":"DI_PRODUCT_AVD_READ"}},
    {"id":"privileged","kind":"app-pam","application":"console",
     "source":{"origin":"https://console.example.invalid","key_env":"DI_PRODUCT_CONSOLE_READ"}}
  ]
}
```

Use fixed HTTPS origins. Plain HTTP is accepted only on `127.0.0.1`. An optional private `source.ca` is relative to the inventory directory. Use dedicated `DI_PRODUCT_*` credentials of at least 32 printable ASCII bytes without spaces. `key_env` names a bearer token. Supply rotated tokens to the worker before expiry. Keycloak can use client credentials with optional `"scope":"kc-admin-api"`. Its lab reader used `view-users` and `view-clients` with the appropriate admin audience. Partition larger realms into manageable scopes. The connector caps selected clients at 128, sessions at 4,096 per directory and responses at 2 MiB.

```bash
immunity --home OBSERVER onboard connect inventory.json
immunity --home OBSERVER onboard connections --history
immunity onboard session-config inventory.json site.json site-sessions.json --zone identity
immunity --home SITE control --config site-sessions.json sessions
```

`catalogs[].session_count` includes disconnected records returned by the product. Per-app counts include only active sessions. The inventory reader never requests an intervention. `session-config` prepares a new observation-only copy beside an [existing site configuration](enterprise.md). It does not extend target permissions, contact products, overwrite existing files or emit secret values. Use `--zone` only for the actual trust zone of those directories. It stages a presence source per directory with a new signing key **name**, requiring an existing `identity_env` and authorized `iam.session`, `vdi.session` or `pam.session` target. Provision independent secrets for these names. Omit the option for counts alone.

## Link evidence to learning

Select a mode for each entry in `session_response.directories`. The default `observe` reports counts. `evidence` signs the pseudonymous `iam.active`, `vdi.active` or `pam.active` fact for the local site. Existing policies can already issue temporary restrictions in this mode. Use the Keycloak user ID, lowercase Azure object ID or stable local subject, and reviewed `sources.<source>.aliases.actor` mappings for identity alignment. Several sessions can share a risk signal. Only a separately approved exact session can be changed.

Use a separate collector configuration for central learning. Set `audience` to `central`, omit `node`, retain the correct `tenant`, `identity_env`, `targets` and `sources`, and use `mode` of `evidence` throughout `session_response.directories` without writers. Use distinct central signing credentials. The central receiver needs the matching source verification keys and maps, never the product grants.

```bash
set -o pipefail
immunity control --config collector.json session-collect sso |
  immunity --home CENTRAL control --config central.json session-ingest sso
immunity --home CENTRAL control --config central.json tick
immunity --home CENTRAL control --config central.json cases
```

Check both exit codes. An empty stream is valid. A bad signature anywhere in the received batch rolls it back. Review cases and label independent normal and incident outcomes. Active sessions alone cannot open a case or justify containment. The 30-second presence refresh never extends the deadline for older risk evidence.

## Approve and check the result

Set an entry to `approval` and add a separate `writer` object such as `{"client_id":"session-responder","secret_env":"DI_PRODUCT_RESPONDER"}` or `{"key_env":"DI_PRODUCT_AVD_WRITE"}`. The worker uses the reader's fixed management origin. The lab used Keycloak's broad `manage-users` role. Review actual permissions and restrict grants before deployment. Do not configure writes on a pilot.

Run the signed fleet policy, independent regression probes and site health checks. Use separate terminals with the same private site home. Restart the worker after changing configuration.

```bash
immunity --home SITE control --config site-sessions.json serve
immunity --home SITE control --config site-sessions.json sessions --interval 5
```

Review requests through [configured channels](channels.md) or on the trusted local host. Keep native IDs in a protected local input such as `{"actor":"native-id","session":"session-ref","application":"office-app"}`. Include `host` for an Azure desktop. Review also accepts just the actor, but match the exact session and impact before approving. Restrict local CLI and home access independently of the reviewer name.

```bash
immunity --home SITE approvals
immunity --home SITE control --config site-sessions.json session-review ID --match-actor < identity.json
immunity --home SITE approvals approve ID --by REVIEWER
immunity --home SITE control --config site-sessions.json session-status
```

Use `approvals deny ID --by REVIEWER` to decline. Defaults are `max_pending` of 8 and `max_per_hour` of 2 attempts per site. Requests expire with their restriction or after 120 seconds, whichever comes first. The worker requires a healthy fleet probe within 30 seconds. Vendor calls can still race with changes made after the last read. Keep observation mode if atomic comparison is essential and unavailable.

`verified` means the login disappeared from the same user's sessions or the same desktop or app session was read back as disconnected. Expiration does not reverse a logout. `unconfirmed` blocks automatic resubmission after a crash, timeout or inconclusive read. While the original approval is retained, use `immunity --home SITE control --config site-sessions.json session-reconcile ID < identity.json` with the actor, session and any desktop host. This is a read-only product operation. `reconciled` records later confirmation of the state, without attributing the change to the original request.

## App-owned sessions

Mount [SessionAPI](../src/dynamic_immunity/control/session_api.py) on the existing internal HTTPS listener. `snapshot()` must return complete records with exactly `ref`, `actor`, `started` and `state`. Use a unique, never-reused 16–128 character alphanumeric, underscore or hyphen reference with no login authority. Use a stable actor ID, a timezone-aware ISO 8601 timestamp and `active` or `disconnected`. Never provide a cookie or login token.

```python
from dynamic_immunity.control.session_api import SessionAPI

management = SessionAPI("app-pam", "console", "DI_PRODUCT_CONSOLE_READ", snapshot,
                        writer_env="DI_PRODUCT_CONSOLE_WRITE",
                        disconnect_if_current=disconnect_if_current)
```

`GET /v1/immunity/pam/console/sessions` uses the reader. `POST /v1/immunity/pam/console/disconnect` requires the separate writer and one exact `If-Match`. The callback must atomically compare all four fields, transition only the matching active row, and return `True` only for one update. Enforce the session state on ordinary requests and retain the disconnected record for readback. Omit both write arguments for read-only operation.

See the [executable reference](../scripts/session_lab.py). Run `PYTHONPATH=src python scripts/session_lab.py` with OpenSSH and optionally append the path to a verified fresh Keycloak 26.8.2 distribution with Java 21 installed. The tests use synthetic accounts, approvals and soak times.
