# Enroll Apache Guacamole desktops and check direct connections

[한국어](guacamole.ko.md) · [Site setup](managed-gates.md) · [Live VNC trials](../benchmarks/results/desktop-lab.json) · [Harness](../scripts/desktop_lab.py)

Choose **11** in `immunity onboard`. The observer picks up new definitions in an approved PostgreSQL or MySQL JDBC directory. Admission requires a dedicated [Guacamole 1.6.0](https://guacamole.apache.org/releases/1.6.0/) broker and an independent policy site. Desktops need no additional agent or client certificate.

| Metric | Evidence |
|---|---|
| `desktops` | Definitions read from the JDBC directory |
| `desktops_checked` | Desktops with a recent site check, including denied requests |
| `desktops_opened` | Desktops with a recent broker-confirmed opening |
| `systems[].gate` | Checks, denials and policy revision for that desktop |
| `systems[].desktop.openings` | Confirmed openings in the current reporting period for that generation and revision |

## Start with read-only enrollment

Limit the observer account to four columns of `guacamole_connection` in one authorized database. Grant SELECT on `connection_id`, `parent_id`, `protocol` and `connection_name`. PostgreSQL uses the `public` schema. Inject the reader username and password through the named environment variables. The wizard only needs variable names. Select `--driver mysql` for MySQL.

```bash
python -m pip install '.[databases]'
immunity onboard guacamole-config office desks .immunity/vdi-observe \
  --driver postgresql --host db.example.invalid --catalog guacamole_db \
  --ca database-ca.pem --username-env DI_PRODUCT_DESKTOP_USER --key-env DI_PRODUCT_DESKTOP_KEY
```

Place the trusted database CA in the new folder as `database-ca.pem`. The last command runs continuously.

```bash
immunity onboard guacamole-check .immunity/vdi-observe/inventory.json
immunity --home .immunity/observer onboard connect .immunity/vdi-observe/inventory.json --interval 10
```

Compare with the administrator's directory. A partial grant can look like removal. Duplicate IDs, unsupported protocols, failed reads, an unexpectedly empty roster or more than 4,096 entries preserve the last inventory and remove eligibility for that source.

A change to any of the four columns creates a new member. The observer skips connection parameters, credentials and screens. **Changing only the destination behind an unchanged definition is invisible.** Restrict edits separately and issue a new connection identifier for a replacement. The reader recognizes RDP, SSH, VNC, Telnet and Kubernetes. The live screen test covers VNC.

## Pilot admission on a dedicated broker

The extension allows direct connections from one approved JDBC provider. It rejects group connections, sharing, joining existing tunnels and other providers. Use observation only on brokers that require those paths. Retain independent administrator access for recovery.

```bash
immunity onboard guacamole-config office desks .immunity/vdi-guard \
  --driver postgresql --host db.example.invalid --catalog guacamole_db \
  --ca database-ca.pem --username-env DI_PRODUCT_DESKTOP_USER --key-env DI_PRODUCT_DESKTOP_KEY \
  --dedicated-broker --client-cert broker.pem --node office --channel desktops --zone workspace \
  --tls-dir /etc/dynamic-immunity/desktop --endpoint https://gate.example.invalid:9443
```

Use a single public broker certificate from the dedicated CA with one DNS SAN under the site suffix. Central sharing is off by default. Add `--share-sessions` only with authorization to send pseudonymous tunnel openings.

1. Place the database CA and official WAR beside the inventory. Review the tenant, directory, fingerprint, site and channel. Set `REVIEWED_DIGEST` to the printed `digest`. The build needs JDK 11 or later and was tested with JDK 21. It verifies the fixed WAR checksum and compiles the [decorator](../src/dynamic_immunity/onboarding/Admission.java) against the API from that WAR. Keep the JAR private as it contains site settings. Keep the private key separate.

```bash
cd .immunity/vdi-guard
immunity onboard guacamole-check inventory.json
immunity onboard guacamole-build inventory.json guacamole-1.6.0.war immunity.jar \
  --sha256 "$REVIEWED_DIGEST"
immunity onboard fleet-config inventory.json collector.json --site office=desktops --guard office
```

2. Follow [managed site setup](managed-gates.md) for independent keys and add `"forward":"collector.json"` to the inventory root. Include `vdi.connect` in the reviewed `site.json` and signed policy. Run `immunity --home OBSERVER onboard connect inventory.json --interval 10 --require-gates` on the observer. Prepare the site with `fleet-gate-config` and run `fleet-serve`. An independent sensor uses a separate certificate, source, the exact JDBC login and the member key from `guacamole.member_id(connection_id, parent_id, protocol, connection_name)`. Evidence stays scoped to one login and member.
3. Place `client.pem`, owner-only unencrypted PKCS#8 `client.key` and `site-ca.pem` in `--tls-dir` on the POSIX broker. Restrict the directory to administrators and the broker service. Rotate the pinned certificate, JAR and site settings together.
4. Have an administrator install the [extension](https://guacamole.apache.org/doc/gug/guacamole-ext.html) under `GUACAMOLE_HOME/extensions`. The tested [load order](https://guacamole.apache.org/doc/gug/configuring-guacamole.html) is `extension-priority: dynamic-immunity, *`. Restart the web app. Verify the loaded extension, signed check receipts, a permitted display and a denied operation before sending user traffic. A missing or unloaded JAR can leave the original broker operating without the additional check.
5. A broken site connection, expired roster or invalid certificate blocks new connections once the extension is active. To roll back, drain new requests, restore the previous settings, withdraw the JAR, restart the app and verify original permissions. Adding desktops alone needs no web app restart.

## Check admission and learning evidence

The extension wraps the [user context](https://guacamole.apache.org/doc/guacamole-ext/org/apache/guacamole/net/auth/DelegatingUserContext.html) and [connection object](https://guacamole.apache.org/doc/guacamole-ext/org/apache/guacamole/net/auth/DelegatingConnection.html) while preserving the broker's own permissions. The login ID is reversibly encoded and sent to the site over mutual TLS. The site checks fingerprint, deployment, user, roster and policy. On a pass the broker attempts the connection. Before handoff it rechecks the same login, member and revision within 15 seconds or the remaining roster lifetime, whichever is shorter. Failure at this second step closes a tunnel that has already been attempted.

`vdi.new_session` denotes a broker-confirmed tunnel opening. Screen delivery, completed work and incident labels need independent evidence. The extension leaves previously delivered sessions alone. [Session response](sessions.md) requires separate integration and approval. Other gateways and direct RDP or SSH connections are outside this path.

Use `immunity --home OBSERVER onboard connections --history`. When sharing is enabled, `desktop_emitted` counts this poll's durable writes. Check `desktop_pending`, `desktop_delivery_errors` and `guards[].desktop_feedback.lost`. The queue holds up to 4,096 entries per site for five minutes with 128 entries per page. Connect the central reader separately to `connections/central.jsonl`. Opening a tunnel alone supplies no incident label or release approval.

## Repeat the trial

The `remote-desktops` job in [Linux CI](../.github/workflows/ci.yml) lists build dependencies and uses JDK 21 and both local DB servers. In that environment run the following as an unprivileged user from the checkout root.

```bash
python -m pip install '.[databases]'
bash .github/desktop-lab.sh
```

The trial runs Tomcat, Guacamole, both JDBC providers, guacd and a synthetic in-memory VNC screen on loopback. In [three local runs per provider](../benchmarks/results/desktop-lab.json), all 36 permitted connections delivered dimensions and image data. The 18 policy refusals left the display server's connection count unchanged. Network alerts, approvals and the pilot clock are simulated. Timing ends at the HTTP tunnel response. Screen verification follows.
