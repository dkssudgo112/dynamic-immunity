# Object checks and single-credential revocation

[한국어 절차와 구성 예시](object-access.ko.md) · [Enterprise nodes](enterprise.md) · [Access tests](../tests/test_object_access.py) · [Response tests](../tests/test_credential_response.py)

Use a dedicated control node and home. The node checks ownership or an explicit delegation for a particular operation, the authenticated actor, and the active issuance at the same tenant, system and issuer. Existing denials, immutable backups and separate recovery authorization still apply. A pass continues the application's own authorization. Unintegrated paths remain outside this check.

## Choose an integration

Use the site's existing tenant, node, audience, canary, identity environment variable, pinned role keys and targets. Add this example block for a gateway.

```json
{
  "object_access": {
    "mode": "gateway",
    "system": "orders",
    "issuer": "staff",
    "revision": 1,
    "directory": "/srv/orders/issuer.sqlite",
    "actions": {
      "web.request": ["view"],
      "database.read": ["query"],
      "cloud.write": ["edit"],
      "agent.tool": ["retrieve"]
    }
  }
}
```

Include these targets in the site's targets and scope each gateway client key to its own operations. Use one meaning per target and action. The trusted pre-operation hook supplies a context like this one.

```json
{"tenant":"local","system":"orders","actor":"customer-a","credential":"ticket-a","target":"database.read","resource":"order:628","action":"query"}
```

Derive the actor and non-secret issuance reference from an authenticated session. Bind the actual resource type, immutable ID and action to the operation performed. Supply asset or session for scopes that require it. Keep bearer tokens out of this interface. Never accept ownership or identity claims from public headers or model output. Recheck before use and check every object in a batch under a consistent snapshot.

**With application source** set mode to `source` and replace `directory` with `source_sha256`, the reviewed integration file's SHA-256. Pass `authority=Source(module_path, read_issuance, read_grant)` to `control.node.Node`. Import `Source` from `dynamic_immunity.control.object_access` and supply a trusted Path. Call `site.check(context)` in the application's transaction. Require a pass and refuse on error. Read callbacks take the first four and first five columns respectively in the table below. They return dictionaries with all listed fields, using a list for delegates.

Only the separate response worker receives a fourth callback `revoke_if_current(record, deadline, clock)`. Check all fields and the deadline atomically with the issuer write. The next lookup must read fresh state. The source process provides these functions directly. A configuration file cannot load code.

**Without source** use a trusted local product hook or `control.client.permits_object` with `control serve --port` and a scoped signed client. The built-in connector needs an authoritative live SQLite directory. Use one row per lookup and integer Unix seconds. Store delegates as a JSON array. Queries may use views. Revocation needs a writable backing table that the issuer actually consults.

| Relation | Columns in lookup order |
|---|---|
| `di_credentials` | `tenant, system, issuer, ref, actor, issued, expires, state` |
| `di_object_grants` | `tenant, system, target, resource, action, owner, delegates, expires` |

Use a unique reference for each new issuance. Only `active` credentials pass. Missing, stale or ambiguous data vetoes the operation. The control export excludes these targets from ordinary OPA passes. Logs alone or a directory copy cannot enforce or revoke. Other issuer interfaces require an integration.

## Independent validation and approval

Prepare the node offline. Configured targets refuse traffic until enrollment. Use separate principals and private key custody for witness, validation and approval. Keep private inputs and outputs outside source control. Run gateway commands under `immunity --home "$HOME_DI" control --config site.json`. The corresponding SDK calls use `dynamic_immunity.control.credential_response` with `access = site.objects` and an Outbox on the same store for decisions.

1. For enrollment, run `object-validate cases.json "$VALIDATION_KEY"` or `validate_access(access, cases, validation_key)`. The independent evaluator supplies a list of context and expected decision pairs. Include distinct authenticated actors with a pass and a deny for the same real object for each target and action. Invalid credentials and missing objects do not count as correct denials. The initial packet expires in one hour.
2. For revocation, a separate monitor attests a confirmed issuer incident via `credential-witness "$WITNESS_KEY" < finding.json` or `witness(access, evidence, witness_key)`. Include tenant, system, issuer, actor, ref, issued, observed, event and a verdict of `compromised`. A denied object request alone cannot trigger revocation. Save the signed result as alert.json. Run `credential-validate alert.json "$VALIDATION_KEY" < ref.json` or `validate_credential(access, alert, ref, validation_key)`. Use `{"ref":"ticket-a"}` for ref.json. The deadline is the earlier of credential expiry and 15 minutes from observation.
3. Save the validation output as packet.json. Run `object-request packet.json` or `request(access, packet, box)`. The administrator reviews the scope and digest via `immunity --home "$HOME_DI" approvals show "$TICKET"` and records an explicit approval. Countersign via `object-approve packet.json "$TICKET" "$APPROVAL_KEY" --digest "$DIGEST"` or `approve(access, packet, box, ticket, expected_digest, approval_key)`.
4. Run `object-apply signed.json` or `apply(access, signed, box)`. For revocation add `< ref.json` or the keyword `ref`. Route traffic to an enrolled site only after checking normal and denied cases. Use a separately reviewed home for replacement settings and preserve outstanding isolation during cutover.
5. Use `object-check < operation.json` immediately before dispatch. Require both exit code zero and `pass`. Inspect `object-status` for pseudonymous object incidents and issuer receipts. For `executing` or `unconfirmed` use `credential-reconcile "$TICKET" < ref.json` or `reconcile(access, ticket, ref)` for readback only.

The worker isolates the exact issuance before attempting one conditional write. Only a fresh match with state `revoked` confirms success. Ambiguous outcomes stay isolated. Issue replacements through the issuer's own approval process. [Session logout](sessions.md) is a separate action. The local tests cover synthetic business data and disposable issuers.
