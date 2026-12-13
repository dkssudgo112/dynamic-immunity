# Backup enrollment and verified file recovery

[한국어 운영 가이드](recovery.ko.md) · [Inventory](inventory.md) · [Enterprise control](enterprise.md) · [Test boundaries](inventory-labs.md)

Track three questions separately. Did a job complete on time? Can the observer read a selected file and match an independent digest? Did an authorized worker actually release the approved bytes to quarantine? A successful sample covers that one file. The site still owns immutable retention, application checks and any production cutover.

## Enroll a Restic repository

Use a dedicated private directory and an operator-installed [Restic binary](https://github.com/restic/restic/releases/tag/v0.20.0). Set `DI_RESTIC_BIN` to its absolute path and `DI_RESTIC_SHA256` to the verified **extracted executable** digest. Protect both the binary and parent directories from replacement. Supply each `DI_PRODUCT_` secret through the service environment, at least 32 bytes. Keep these files, directories and keys outside version control.

For a read-only local mount use `{"repository":"mount/team","password_env":"DI_PRODUCT_BACKUP"}` in `source.json`. Paths are relative to the inventory. For an [HTTPS REST server](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html) use the following structure. Set `DI_PRODUCT_STORE` to a dedicated `user:password` value, independent of the repository secret. Restrict access to reads at the server or gateway. Omit `ca` to use system trust.

```json
{
  "origin": "https://archive.example.invalid:8443",
  "repository": "team/vault",
  "key_env": "DI_PRODUCT_STORE",
  "password_env": "DI_PRODUCT_BACKUP",
  "ca": "storage-ca.pem"
}
```

```bash
umask 077
immunity onboard restic-draft office vault source.json inventory.json --tag managed --max-age 86400
immunity --home observer onboard connect inventory.json
immunity --home observer onboard connections --history
```

Compare the initial `source.id` in the draft with the known repository ID before use. Each poll locates new workloads by tenant, group, repository ID and the hash of hostname and sorted source paths. Changing a path or host creates another member. Previously observed members stay visible when missing. Use a new group after reviewing intentional retirements. The local REST transport opens an ephemeral loopback listener and forwards only GET and HEAD under one HTTPS prefix without following redirects. No cache or repository locks are used. Schedule maintenance separately. Limits include 45 seconds per command, 16 MiB and 16,384 snapshots per list, and 2 GiB per remote repository session.

## Bind verification to known files

Use a reviewed `grants.json`. Supply the host and original paths exactly as recorded in the backup. Each key in `files` is a fixed local output name. Its `path` is the [path inside the snapshot](https://restic.readthedocs.io/en/stable/050_restore.html). The example checks the four bytes `test`. For changing data, obtain size and SHA-256 independently for the selected snapshot. Do not renew expected hashes automatically from the archive being checked.

```json
{
  "ledger": {
    "catalog": "vault", "hostname": "db-a", "paths": ["/srv/orders/marker"],
    "max_age": 172800, "sample": "marker", "interval": 3600,
    "files": {
      "marker": {"path": "/marker", "size": 4,
                 "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}
    }
  }
}
```

```bash
immunity onboard restic-config inventory.json grants.json checked.json
immunity --home observer onboard connect checked.json --interval 300
```

This offline command prepares a new file and prints local asset IDs. Even a declared workload which has never appeared will be reported missing. At most 64 samples per group rotate two at a time, oldest attempts first. Bytes are checked in memory. A new snapshot requires fresh verification. Reuse of a result for identical inputs lasts between 60 seconds and seven days, as configured by `interval`.

| Report | Operator check |
|---|---|
| `catalog_error` | Check credentials, repository pin and listing consistency. Previous members are retained |
| `snapshot_missing`, `snapshot_regressed` | Investigate loss of a workload or rollback of its most recent snapshot. Editing a sample preserves the latest timestamp for the same repository and tag |
| `stale`, `backup_expired` | Check the expected backup window and expiration |
| `sample_pending`, `sample_failed` | Check rotation, independent hashes, file type and read permissions |
| `schedule_paused`, `schedule_missing`, `backup_failed`, `restore_failed` | Inspect the relevant scheduler and recent product job outcomes |

Changes use the [configured outbox](../README.md#people-in-the-loop). `onboard connections --history` includes 256 recent observations and 90 days of daily sums. `backup_attempts` counts actual sample reads. `backup_verified` counts valid sample results per poll, including cached observations. `backup_failed` counts failed samples. `backup_job_failures` and `restore_job_failures` count failed product jobs. A current observation provides no evidence of an active enforcement point.

## Release files to a fresh private directory

Use a separate POSIX site home. Supply an existing [site configuration](enterprise.md) with `tenant`, `node`, matching `audience`, `canary`, five independent Ed25519 public `keys`, `identity_env` and `backup.restore` already in `targets`. Use a non-central, non-canary node. Keep the private signing key off the worker.

```bash
mkdir -m 700 quarantine exchange
immunity onboard restic-config inventory.json grants.json standby.json --restore-site site.json restore.json
immunity --home dr control --config restore.json restore-points ledger
immunity --home dr control --config restore.json restore-request ledger --snapshot "$SNAPSHOT" < actor.json
immunity --home dr control --config restore.json restore-review "$ID"
```

A trusted local caller must authenticate the operator and supply `{"actor":"operator-id"}` on stdin. Restrict CLI access accordingly. `restore-points` lists up to 100 recent full snapshot IDs within the job's `max_age`. If `--snapshot` is omitted, the newest eligible ID is fixed at request time. New backups cannot redirect an approval. Removal of that ID stops the restore.

Check the job, actor reference, scope, snapshot, file hashes and time in the review. Use the request's `id` as `ID`. An authorized person approves via the configured channel or `immunity --home dr approvals approve "$ID" --by "$REVIEWER"`. The request expires within 30 minutes. Export the review again **after** approval.

```bash
immunity --home dr control --config restore.json restore-review "$ID" > review.json
```

On an independent signer, verify the approved review's `digest` out of band. Use a pinned `trust.json` containing `tenant`, `node`, `canary`, `keys` and `targets`. No repository credentials are required there.

```bash
immunity control --config trust.json restore-sign review.json "$RECOVERY_KEY" --digest "$REVIEW_DIGEST" > proof.json
```

Transfer only the signature packet back and publish it by atomic rename to `exchange/$ID.json`. The signature lasts at most 120 seconds. The site worker can already be running. Omit `--interval` for a single pass.

```bash
immunity --home dr control --config restore.json restore-worker --interval 5
# In a separate terminal
immunity --home dr control --config restore.json restore-status
```

A job can release 1–8 regular files totaling at most 256 MiB. All bytes are checked before creating `quarantine/$ID/`. `verified` records successful readback from that directory. An interrupted `claimed` or `failed` request may have left partial output. Inspect the site history and files independently. No automatic retry, live overwrite, file execution or service cutover is performed.

## Observe Velero jobs

Add the relevant entries to `catalogs`. Grant the reader only `list` in the specified namespace on the `velero.io` resources it uses. The first catalog reads `schedules` and `backups`. The second reads `restores`.

```json
[
  {"id":"jobs","kind":"velero","namespace":"velero","max_age":86400,
   "source":{"origin":"https://cluster.example.invalid:6443","key_env":"DI_PRODUCT_DR","ca":"cluster.pem"}},
  {"id":"restore","kind":"velero-restores","namespace":"velero","max_age":604800,
   "source":{"origin":"https://cluster.example.invalid:6443","key_env":"DI_PRODUCT_DR","ca":"cluster.pem"}}
]
```

Each [schedule](https://velero.io/docs/v1.19/api-types/schedule/) is matched to its most recent [backup](https://velero.io/docs/v1.19/api-types/backup/) by `velero.io/schedule-name`. Unrelated manual backups are excluded. Each [restore](https://velero.io/docs/v1.19/api-types/restore/) is tracked separately. Set the observation window according to drill frequency. Hooks and paths in responses are never executed. The [lab](../benchmarks/results/velero-lab.json) used real Kubernetes and Velero 1.19.0 schemas with synthetic job states. It did not restore cluster volumes.
