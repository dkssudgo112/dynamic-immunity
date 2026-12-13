# Product plugins and authentication

[한국어 운영 가이드](extensions.ko.md) · [Signed deployment](onboarding.md) · [Offline lab](../scripts/extension_lab.py) · [Results](../benchmarks/results/extension-lab.json)

## Reproduce the workflow

From a source checkout with Python 3.10+, run the following commands. The lab needs a POSIX host, Git and OpenSSH with Ed25519 signing.

```bash
python -m pip install -e .
immunity onboard plugins
immunity --home .immunity/demo onboard wizard .immunity/vault --non-interactive --example --plugin sample-vault --register
immunity onboard plugins .immunity/vault/plugin.json
python scripts/extension_lab.py
```

The wizard writes an observation contract, examples and a Python SDK. The lab uses temporary keys and real OpenSSH signatures with a simulated observation clock, reviewer and service health. It verifies a Git receive hook against a real local repository, invokes generated Gerrit and Jenkins callbacks with synthetic host inputs, exercises the signed file policy and sends binary messages over loopback. A separate QEMU job tests the Linux driver and file permission events.

## Manifest, installation and activation

The local registry follows the design of OpenClaw's [manifest registry](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/plugins/manifest-registry.ts) and [activation planner](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/plugins/activation-planner.ts). The implementation and format are independent. The project does not load external OpenClaw packages.

1. Review the supplier, license, permitted use and capability set. `onboard plugins FILE` displays the SHA-256 of canonical JSON. Compare it with a trusted digest obtained independently.
2. `onboard plugin-install FILE REGISTRY --sha256 DIGEST` stores an immutable ID/version. `onboard plugins REGISTRY` checks installed pins. Installation never executes supplier code or activates enforcement. A local checksum alone cannot establish who published a file.
3. Use `--plugin REGISTRY/ID/VERSION/plugin.json --sha256 DIGEST` or a bundled ID with `onboard wizard`. Provide paired request and event records. A new registration defaults to observation. Confirm the approved operation targets and use the resulting pinned `spec.plugin` in the final deployment intent. After `onboard prepare`, follow the [independent approval and pilot procedure](onboarding.md#approve-and-roll-out). A different contract requires a separate deployment identity.
4. For a custom application hook, declare `kind: hook` with an operations object mapping each operation ID to an object containing its target. Generated `before_*` methods are secondary vetoes. The app must authenticate the actor and authorize the action. For binary protocols see the [sample manifest and records](../src/dynamic_immunity/demo/extensions.py).

## Custom binary protocols

`kind: framed` supports a chosen magic prefix, 2- or 4-byte length, little or big endian, per-operation opcodes and ordered fields of types `u8`, `u16`, `u32`, `u64`, `bool`, `text` or `hex`. The [codec](../src/dynamic_immunity/onboarding/wire.py) binds the direction, opcode, nonce, timestamp and payload to the registration digest using HMAC. Maximum frame size is 65,535 bytes. Use separate random keys for collection, dispatch and the local gate. Clock skew must stay within 15 seconds.

For `sample-vault`, instantiate `sdk.product.Product` with an administrator-fixed `tls://host:port` origin and the same key references, gate and authorization callback as an [HTTP client](onboarding.md#generate-a-product-client). Use `collect_changes()` or `call_exportBatch(actor, body)`. The server side supplies an authenticated TLS connection, a durable Dynamic Immunity store and an authorized handler to `VendorBridge.handle_exportBatch(connection, store, key_env, handler)`. It claims each nonce before dispatch. Connect the handler to an approved vendor SDK if the native protocol uses different framing. Plain TCP is limited to IPv4 loopback tests. Never put credentials in application payloads. No arbitrary protocol sniffing or executable plugin installation is performed.

## HTTP parameters and rotating grants

OpenAPI path and query parameters can be declared as scalar strings, integers or booleans. Use the same `{"path":{"team":"a"},"params":{"limit":10},"data":{}}` envelope for examples and calls. Omit `data` for GET. Paths bind single segments only. Static endpoints without parameters keep their original request format. For cursor collection, declare the optional text query field and add `{"cursor":"cursor","next":"next","max_pages":8}` as `spec.integration.pagination`. Use `pull --parameters FILE` for initial inputs. Loops, truncated pages and incomplete batches fail before publication.

Obtain the initial grant through the vendor's official consent flow. Only use credentials for your own authorized product client. The reviewed OpenAPI authorization-code flow must declare the exact refresh endpoint and operation scopes. Provision separate reader and service profiles in fresh private directories outside Git.

```bash
immunity onboard oauth-init spec.json "$HOME/.config/di-grants/reader" \
  --role reader --origin https://ledger.example.org --token-url https://login.example.org/oauth/token \
  --client-id app-reader --refresh-env DI_PRODUCT_REFRESH --secret-env DI_PRODUCT_CLIENT_SECRET
immunity onboard oauth-status "$HOME/.config/di-grants/reader"
immunity onboard pull spec.json private-inbox --origin https://ledger.example.org --oauth "$HOME/.config/di-grants/reader"
```

Use `--secret-env` for HTTP Basic client authentication, omit for public clients. Remove the provisioning variable afterwards. An SDK can take `service_oauth=directory` or `read_oauth=directory` in place of the corresponding key reference. The grant file contains sensitive refresh and access tokens. POSIX requires owner-only permissions and relies on host disk protection for encryption. Windows uses per-user DPAPI. Do not share a token across independent profiles or machines.

Local workers lock the grant, verify its generation, refresh near expiry and replace rotated tokens. A stale 401 cannot expire a newer generation. A GET may retry once. Mutations are never automatically retried. A scope change, uncertain refresh or revoked grant requires operator review and a fresh authorization. [OAuth refresh](https://www.rfc-editor.org/rfc/rfc6749.html#section-6) · [Security guidance](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14) · [Tests](../tests/test_product_oauth.py)

## Native products

Keep the generated module and entry points together in an administrator-controlled directory. Use a trusted Python environment. Set `DI_SITE_PORT` and `DI_SITE_CLIENT` for the signed local gate. Never accept identity or approval variables from an untrusted build or push.

| ID | Integration |
|---|---|
| `git-receive` | The [pre-receive](https://git-scm.com/docs/githooks#pre-receive) hook checks each ref. The authenticating server supplies `DI_GIT_ACTOR`. Keep existing checks in place. |
| `gerrit-review` | Use the [Gerrit Hooks](https://gerrit.googlesource.com/plugins/hooks/+/refs/heads/master/src/main/resources/Documentation/hooks.md) synchronous `ref-update` or `commit-received` interface with server-supplied uploader identity. |
| `jenkins-deploy` | Install `vars/diDeploy.groovy` as a [trusted shared library](https://www.jenkins.io/doc/book/pipeline/shared-libraries/) with a dedicated agent and a `di-site-client` secret. Provide `DI_JENKINS_ACTOR`, `DI_DEPLOY_ENV` and `DI_CHANGE_APPROVED` from trusted job configuration. The callback path is `/opt/dynamic-immunity/hooks/di-jenkins`. |
| `linux-open` | On an authorized Linux host with fanotify permissions, the generated `di-file-gate FILE --tier restricted --trusted-uid UID` guards one existing regular file. It checks the effective UID against the nominated principals. The gate only covers new opens of the marked inode while alive. Native ACLs remain essential. Do not mark essential system files. |

The [optional Linux sensor](../drivers/linux/README.md) is separate from the file gate. It observes module loads and unloads, reports gaps, and can send signed minimal evidence. No kernel module is installed automatically. The driver directory is GPL-2.0-only. The Python distribution excludes it.

## Credentials and terms

Review the applicable provider agreement, account permissions and data handling before enabling a service. Product grants do not provide model access. Automated Claude Code calls use `--bare` and a dedicated `IMMUNITY_CLAUDE_CLI_API_KEY`. Anthropic SDK calls require `ANTHROPIC_API_KEY`. Do not import personal subscription tokens. Use official supported tools under the operator's own account. See [Claude Code policy](https://code.claude.com/docs/en/legal-and-compliance), [Codex automation](https://developers.openai.com/codex/noninteractive/) and [Antigravity terms](https://antigravity.google/terms/).
