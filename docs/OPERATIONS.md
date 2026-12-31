# Operating Beacon

For a self-contained installation, start with the [Compose guide](COMPOSE.md).
The instructions below cover source health, configured installs and recovery.

## Service and source health

- `/health/live` checks that the web service responds. `/health/ready`
  checks PostgreSQL. Neither check proves that vendor feeds are current.
- Open **Settings → System status** to review source job status. Check the last complete sync,
  pending work and the source worker log when a feed fails. A failed
  sync does not discard previously imported revisions.
- To monitor Fortinet RSS separately, run
  `python -m tools.check_fortinet_source_freshness` with a read-only role
  for ingestion status. To monitor Cisco, use
  `python -m tools.check_cisco_source_health --scope incremental`
  (or `--scope backfill` during an explicit historical job). Exit 0 means
  fresh, 1 means stale/incomplete, and 2 means the database could not be checked.
- Keep source archives and checkpoints with their database. Retry against
  the same archive after fixing storage or connectivity. Do not disable
  integrity checks or delete checkpoints to make a sync pass.
- After an inventory import, the assessor processes queued work. Pending
  results are not a completed assessment.

## Start a configured installation

These steps run the application directly, without the Compose installer. Use
the [Compose guide](COMPOSE.md) if you want the integrated workers and database.

1. Install the locked dependencies with `make bootstrap` and build the app with
   `make build`.
2. Provision PostgreSQL and apply migrations with `make migrate` using the
   database owner. Switch to a non-owner application role for the server.
   Configure its grants and auth settings as described in [authentication](AUTH.md)
   before starting.
3. Run `make start` in the configured environment. It binds to
   `127.0.0.1:8000` by default; change the port with `make start WEB_PORT=8080`.
   For shared use, terminate trusted HTTPS at the reverse proxy and set
   `BEACON_PUBLIC_ORIGIN` to that exact HTTPS origin.
4. Check `/health/ready` and confirm that the configured Operator can sign in.
   Any tenant assessment worker or vendor feed worker must be run separately.
   Confirm backups and restore before introducing customer inventory.

The start command does not migrate, seed, create local secrets or create
a database. Use `make demo-web` for the separate synthetic evaluation setup.

## Backup and restore drill

Back up the database as well as Compose files and overlays, secret files,
TLS configuration, and volumes that hold source state and integration
settings. CSV is an inventory export, not a restore point for accounts,
audit history, findings or settings. Keep backups encrypted and restrict
access. Put a copy outside the host you may need to recover.

Run `make restore-drill` with Podman for a **synthetic** PostgreSQL check.
It restores into a second database in the same disposable cluster and checks
selected table counts, a synthetic tenant marker, the migration revision,
forced row security and selected immutability triggers. It skips ownership
and privileges. It does not compare every row or prove that application
roles and grants can be rebuilt on a new host. The test data is discarded.
This does not validate restoration of your production configuration,
secrets or volumes.

Before relying on deployed backups, restore a protected copy on an isolated
instance with the compatible application revision. Confirm readiness, local
Operator access and expected records without sending mail or running live
integrations. Record how long recovery took and how much data could be lost.
Set backup frequency, retention and restore targets based on that result.

## Before a shared deployment

Verify the exact application build, trusted HTTPS and the configured bootstrap
Operator login. Confirm PostgreSQL is not published and test only approved
source and integration egress (see the [firewall matrix](NETWORK.md)). Test the effective application grants and restricted roles using
synthetic records. Confirm backup frequency, encrypted retention and that a restore
works on the intended host before introducing customer inventory.

Before account migrations, keep a verified pre-migration backup and record
the running application version. Do not delete managed accounts or roll back
their schema in place to recover access. Rehearse recovery on an isolated
copy, with a plan for writes since the backup.

### Online application backup

On the matching prebuilt Compose release, complete the local Operator's initial
password change before backing up. Local and managed Microsoft Operators use **Settings →
Maintenance → Create backup**. Choose a unique, randomly generated passphrase
(16–256 characters), store it separately and download once within ten minutes.
Only the initiating Operator can retrieve or discard the package. Cancellation,
expiry, an interrupted download or a worker restart requires a new backup.
Audit events record start, download and cancellation **requests**, including
attempts that subsequently fail. Keep the encrypted file off-host and test it.

* **Database only** includes a PostgreSQL 17 custom dump of the entire application
  database, schema, ACLs, workspace data, accounts, password hashes, permissions,
  settings, subscriptions, findings, workflow and audit history. Both formats
  carry the workspace, bootstrap Operator and evaluator IDs.
* **Full Beacon** adds the server certificate and private key, and any stored
  SMTP, Entra sign-in, Entra Graph, Cisco Checker credentials and enable flag.
  Treat both packages as confidential. There is no configuration-only restore.
  A file copy would omit database-backed settings and their account bindings.
* Keep host and Docker backups separately. Supply external secrets, overrides,
  network and proxy settings independently. Service passwords, the session key
  and bootstrap change key are generated afresh. Feed archives, cache volumes,
  catalogs, job signals and heartbeats are excluded. Refresh sources after approval.

The internal backup service reads fixed files before and after the dump and fails
if they differ. Avoid integration edits, schema changes and certificate rotation
during backup. Files and SQL do not share an atomic snapshot. Normal reads and
writes continue during [pg_dump](https://www.postgresql.org/docs/17/app-pgdump.html).
Allow for CPU, memory and database I/O. One job runs at a time, with a five-minute
dump deadline, three-second lock wait, 64 MiB compressed dump and 1 MiB per file.
A larger installation needs a separately tested database backup. The worker uses
two connections and SELECT on Beacon's public tables and sequences, with BYPASSRLS
for all workspaces. Use a dedicated Beacon cluster. Web shares only the worker
socket for this operation. Protect that socket as privileged access. Keep request
body logging disabled at proxies. Use HTTPS and a trusted Operator workstation.

Format 1 authenticates the package with AES-256-GCM and a fresh 96-bit nonce.
The cryptography library derives the key with scrypt (N=131072, r=8, p=1,
16 random salt bytes). The encrypted manifest records SHA-256 per entry, time,
mode, schema and PostgreSQL major version. The worker holds one result in memory.
The source-build Compose and test-only hybrid login overlay lack this supported
path. Legacy configuration-backed Operators require the documented database
credential cutover first. Keep a verified independent recovery copy.

#### Recover on an isolated host

Schedule a cutover separately. Only restore trusted backups. PostgreSQL warns
that [pg_restore](https://www.postgresql.org/docs/17/app-pgrestore.html) can
execute code supplied by the source. Use the same image and prebuilt Compose
release, schema 0107_beacon_namespace and PostgreSQL 17. On a fresh host with
outbound traffic blocked, use an unused project name, no shared volumes, no
external credentials and loopback binding. Keep the source intact. Start only
the new database and its initializer. Place the encrypted file in a private
directory readable by container root. Use a private interactive terminal.

```sh
export COMPOSE_PROJECT_NAME=beacon-drill-new
docker compose up -d --wait db
docker compose --profile host-admin run --rm --no-deps \
  -v "$PWD/beacon-full.backup:/input.backup:ro" recover
```

For database only, substitute the downloaded filename. Type `RESTORE NEW` and
enter the passphrase at the hidden prompt. On any failure keep services stopped
and use another fresh project. Never repair a partial restore in place.
The helper refuses an occupied application database or existing application
roles, restores with no-login roles in a single pg_restore transaction, then
rebinds identifiers and grants login with new service passwords after quarantine.
Sessions, reset challenges, outstanding invitations and mail jobs are cleared
or invalidated. Subscriptions, Graph delivery and contacts are disabled.
Local account passwords persist. Review accounts and rotate credentials before
admitting traffic. Reconcile changes made after the snapshot.

Protected files remain under the root-only review directories in the
`recovery_review` volume. They are **not activated**. Keep the volume private
and protect or dispose of it after review. By default setup generates new TLS.
For a reviewed matching certificate, have the host administrator install both
`tls/server.crt` and `tls/server.key` into the empty target TLS volume before
setup, owned by 10001 with mode 0600. Reconfigure integrations using Settings
with rotated credentials and verify the Entra registration before enabling it.
Do not copy an old enabled flag into a running worker. The optional release notice state is also held for review;
checks remain off in a fresh recovered installation until explicitly enabled.
For a reviewed state file, the host administrator can restore
`release-notices/state.json` to the empty `release_notices` volume before web
startup, owned by 10001 with mode 0600. Set `BEACON_RELEASE_CHECK_ENABLED=0`
for offline recovery; database-only recovery does not contain this file.

Run the initializer again to distribute the recovered installation IDs, then start only setup and web.

```sh
docker compose run --rm --no-deps initialize
docker compose run --rm --no-deps setup
docker compose up -d --no-deps web
```

Use the original local Operator password. Verify workspace and role isolation,
inventory, decisions, audit history, certificate and delivery suppression.
Keep SMTP, recovery mail, Graph, Checker, evaluator and feed services stopped
until the review is complete. Confirm no old mail is eligible before enabling
delivery. Enable subscriptions deliberately and verify fresh data before cutover.

#### Namespace migration from v0.1.1

The current release uses canonical Beacon database identifiers, runtime paths,
credential projections, request headers and browser keys. It requires a one-time
out-of-place migration. The old `stable` image remains pinned to v0.1.1; the
new Compose file uses `stable-v2`. Do not reuse the original database volume
with the new image.

If you use an earlier version, first upgrade to v0.1.1 using its release files
and verify the installation. The migration mode accepts only schema
`0106_login_protection`.

On the original v0.1.1 installation, take a **full encrypted application backup**
using Settings. Verify that the backup is available. While reviewing the original
Compose configuration, record the database name. On the old host this read-only
command prints the database name, not a credential:

```sh
docker compose exec -T db printenv POSTGRES_DB
```

Record the value as `SOURCE_DB`. Keep the old image, Compose files, data and
verified backup intact. Quiesce writes before taking the final backup so that
no later changes are lost during cutover. Use a fresh project name, the new
release's Compose file, no old volume mounts, and a private loopback port.
Start only the database and initializer. Substitute the recorded database name
and actual full-backup path:

```sh
export COMPOSE_PROJECT_NAME=beacon-migrated
docker compose up -d --wait db
docker compose --profile host-admin run --rm --no-deps \
  -v "$PWD/beacon-full.backup:/input.backup:ro" recover \
  python -m tools.recover_online --source-namespace "$SOURCE_DB"
```

Use the hidden passphrase prompt. This explicit mode accepts the previous
`0106_login_protection` backup, translates schema metadata only, preserves
row data without textual replacement, and requires the canonical database
identifiers before marking schema `0107_beacon_namespace`. A failure requires
a new target; never resume a partially restored database.

Re-run the initializer and setup, then start only web as in the recovery guide
above. Local passwords and customer, device, finding and audit records are
preserved. Existing sessions and pending authentication/notification jobs are
invalidated for safe recovery. Subscriptions are disabled until reviewed.
Full backup configuration files are quarantined for review, not activated.
Reconfigure integrations, rotate credentials, verify delivery and re-enable
subscriptions deliberately before cutover. Browser display preferences can
reset; sign in again. Integrations using application-specific headers need the
new Beacon header names.

Before switching traffic, verify local and Microsoft sign-in as applicable,
data counts, permissions, workflow and backup recovery. Retain the original
installation as the rollback target; if you accept writes on the new target,
reconcile those writes before rollback.

### Encrypted full-installation recovery (Compose)

The legacy host-level cold backup is separate and requires downtime.
Keep using it for verified host recovery until an application restore drill
meets your recovery requirements.

Download `backup_installation.py` from the exact matching release (or use
`tools/backup_installation.py` from the matching source checkout). The host
requires Python 3, Docker with Compose v2 and GnuPG. Keep the same Compose files,
project name, optional `--env-file` and `-f` overlays used by the running stack.
Run from the deployment directory; choose a different, protected filename each
time. For a manual cold backup run the following command.

```sh
python3 backup_installation.py backup beacon-backup.tar.gpg
```

The cold backup command stops the running services, checks that no running container still mounts
an installation volume, copies every initialized named volume in the project, and records absent optional-profile volumes.
It copies the explicitly selected Compose files, `.env` and regular read-only bind
files, and restarts the previously running services. PostgreSQL must be fully
stopped. GnuPG prompts for an encryption passphrase on the host. Store the
passphrase separately and retain an encrypted copy and the exact immutable
application and database images off-host. Plaintext staging files temporarily
exist under `TMPDIR` with mode 0700; set `TMPDIR` to protected encrypted host
storage with enough capacity. Deleted staging files are not guaranteed securely
erased from SSDs or snapshots. The operation requires a maintenance window and
exclusive control of the Compose deployment; do not start other containers,
rotate credentials, edit Compose files or upgrade during a snapshot.

This is a PostgreSQL [cold file-system backup](https://www.postgresql.org/docs/17/backup-file.html), not an online or
portable database dump. It preserves the entire cluster (all tables, database
roles, grants, migrations and WAL), TLS, secret/configuration volumes and source
state without guessing which tables are important. Exact image IDs, volume
inventory and SHA-256 file checksums are recorded. It requires the same images,
platform/architecture, PostgreSQL version and compatible volume layout; external
volumes, bind-mounted directories, tablespaces and arbitrary symlinks are not
supported. Optional profile volumes absent at backup time are recorded and left absent on restore. They initialize normally if those services are deliberately enabled later. This does not recover optional volumes deleted before the snapshot. Missing default-service or running-service volumes cause backup to fail. Use the existing `pg_dump` procedure and PostgreSQL migration guidance
for recovery across PostgreSQL major versions. Neither method is point-in-time
recovery. The RPO is the time of the stopped snapshot, and RTO must be measured
by a rehearsal; a successful archive alone does not establish either guarantee.

#### Verify and recover into a new project

Only use a backup created by a trusted host administrator. GPG verifies the
encrypted payload and the helper checks each archived member and its checksum,
rejecting symlinks, special files, path traversal and unexpected entries. This
is not an arbitrary uploaded backup format or proof that an archive is safe to
execute. Restoring customer data reintroduces sensitive secrets and potentially
older credentials; require access controls on the new host before recovery.

```sh
python3 backup_installation.py verify beacon-backup.tar.gpg
python3 backup_installation.py recover-config beacon-backup.tar.gpg --destination ./recovered-private-config
```

Review the protected recovered files. The numbered `config/` files correspond
to the original Compose file order and the private `.env` if present (the helper
removes its leading dot in the archive). The `binds/` files are named after
service and mount index; restore any required bind files to private paths and
update the new Compose configuration explicitly. Do not copy secrets into Git.
Use a new directory/project, distinct local HTTPS address/port and **no external
network egress** during the recovery drill (apply a host firewall policy that
blocks integration traffic, including mail). Do not point the original project
at these files or vice versa. A new restore project cannot already have containers
or volumes; the helper refuses any in-place restore or reuse of the source name.
Use original exact images locally, not whatever `stable` refers to today. Keep
original files and the existing deployment intact as the rollback point.

```sh
python3 backup_installation.py --project beacon-recovery -f compose.yaml \
  restore beacon-backup.tar.gpg --confirm-new-project beacon-recovery
```

Nothing is started automatically. If copying fails, do not start the incomplete
project. Review and remove only its newly created volumes manually or pick
another new project name. The source remains untouched. Restore is host-only;
there is deliberately no in-browser destructive restore action.

Use the matching release backup helper for cold restore. It places a durable
credential quarantine marker on the TLS volume before copying PostgreSQL data
and marks it ready only after the restore finishes. Setup revokes all restored
API tokens in a committed database transaction before clearing the marker;
interrupted or invalid quarantine blocks bearer authentication and issuance.
Do not remove the marker manually. Existing accounts, API grants and audit
history are retained, but integrations must issue fresh tokens. Earlier images
without bearer authentication remain supported. An experimental token-enabled
image without the quarantine is refused; do not use a previous helper, direct
volume copy or downgrade to bypass this recovery boundary.

Before starting the restored web/worker services, start only the restored
database and invalidate restored web sessions and outstanding recovery proofs.
For schema `0107_beacon_namespace`, the following transaction invalidates
sessions and outstanding recovery/enrollment mail requests on the **new** project
only. Confirm the new name and host before running; use your exact Compose options.

```sh
docker compose -p beacon-recovery up -d --no-deps db
docker compose -p beacon-recovery exec -T db psql -U beacon_owner -d beacon -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
DELETE FROM auth_sessions;
DELETE FROM report_mail_jobs;
DELETE FROM global_advisory_tokens;
UPDATE global_advisory_contacts SET enabled=false,verified_at=NULL,verification_status='CANCELLED',
  generation=gen_random_uuid(),consent_version=gen_random_uuid(),verification_job=NULL;
UPDATE global_advisory_jobs SET status='CANCELLED',completed_at=clock_timestamp() WHERE status IN ('PENDING','RUNNING');
UPDATE global_advisory_invites SET status='CANCELLED' WHERE status IN ('PENDING','RUNNING');
DELETE FROM local_reset_intake;
DELETE FROM bootstrap_reset_intake;
UPDATE notification_outbox SET status='FAILED' WHERE status IN ('PENDING','RUNNING');
DELETE FROM local_recovery_challenges;
DELETE FROM bootstrap_recovery_challenges;
DELETE FROM local_enrollment_mail_jobs;
DELETE FROM local_reset_mail_jobs;
DELETE FROM bootstrap_enrollment_mail_job;
DELETE FROM bootstrap_reset_mail_job;
DELETE FROM account_security_notices;
DELETE FROM smtp_test_outbox;
UPDATE account_invitations SET status='CANCELLED',digest=NULL,lease_until=NULL
  WHERE status<>'REDEEMED';
-- Prevent replay from this restored copy; preserve historical delivery results.
DELETE FROM api_tokens;
UPDATE api_token_intake SET rate_count=0,rate_minute=date_trunc('minute',clock_timestamp());
UPDATE assignment_notice_preferences SET enabled=false,verified_at=NULL WHERE enabled;
UPDATE assignment_notices SET mail_status=CASE WHEN mail_status='RUNNING' THEN 'UNCERTAIN' ELSE 'CANCELLED' END,lease_until=NULL WHERE mail_status IN ('PENDING','RUNNING');
UPDATE personal_advisory_subscriptions SET enabled=false WHERE enabled;
DELETE FROM personal_advisory_tokens;
SELECT public.invalidate_entra_mail(NULL);
UPDATE personal_advisory_jobs SET status='CANCELLED',completed_at=clock_timestamp(),lease_until=NULL
  WHERE status='PENDING';
UPDATE personal_advisory_jobs SET status='UNCERTAIN',completed_at=clock_timestamp(),lease_until=NULL
  WHERE status='RUNNING';
UPDATE finding_alert_subscriptions SET enabled=false WHERE enabled;
UPDATE external_notification_contacts SET enabled=false,verified_at=NULL,
  verification_status='CANCELLED',verification_job=NULL,verification_lease_until=NULL;
DELETE FROM external_notification_tokens;
UPDATE finding_alert_jobs SET status='CANCELLED',completed_at=clock_timestamp(),lease_until=NULL
  WHERE status='PENDING';
UPDATE finding_alert_jobs SET status='UNCERTAIN',completed_at=clock_timestamp(),lease_until=NULL
  WHERE status='RUNNING';
COMMIT;
SQL
```

Do not allow previously queued mail to send during testing. The snapshot
may contain valid-at-the-time sessions, links and queued deliveries. The
transaction disables outbound priority alert subscriptions only in the restored
project, cancels pending priority digests, and marks interrupted in-flight
digests uncertain: the original instance may have delivered them since the
snapshot. External contacts must reconfirm their address after restoration;
all old verification and unsubscribe links are invalidated. The source installation remains unchanged. Re-enable the desired
subscriptions deliberately in Settings → Notifications after validation/cutover; never
replay those historical queued messages. After
starting the isolated full stack, verify readiness, Operator sign-in, user roles,
representative inventory/findings/history, migration revision, TLS and source
configuration. Re-enter/rotate externally revoked or changed credentials rather
than using obsolete ones. Keep the old deployment and a verified pre-cutover
backup until the new instance is accepted; return traffic to the old instance if
validation fails. Re-enable integrations deliberately after addressing any
queued notifications and changes since the snapshot. Record recovery time and
observed data loss. Maintenance shows online backup status. Verify cold backups separately.

An earlier cold-backup rehearsal with a disposable offline Compose installation restored
24 initialized volumes (two optional profile volumes were absent), an encrypted
archive of about 50 MiB, and synthetic account, inventory, and remediation data.
The backup command took 20.61 seconds including shutdown, copy, restart and
archive encryption; the restore command took 9.99 seconds to verify and copy
volumes, before database startup, session invalidation and application checks.
These are phase measurements, not general RTO guarantees. The rehearsal
confirmed the synthetic records present at the stopped snapshot, role grants,
protected configuration, and the original TLS certificate; writes after the
snapshot are not recovered. Measure your own end-to-end recovery time and data
loss with representative installation size, disk and host performance.

### One-time advisory report mail

A report sender can select a verified existing recipient or type a valid email address.
Review the exact address, report type, data scope, language and content before selecting Send.
A manually addressed report sends once; it is not an advisory subscription.
The internal report can include every customer in the sender's authorized reporting scope.
Use Customer information for external recipients who should not see the internal report.

Beacon stores an expiring server-generated mail preview and queues that exact content on
confirmation. If the recipient or report changes, regenerate the preview. The SMTP worker
checks the scoped sender session, current source revision and selected contact/address again.
Do not retry a message whose delivery outcome is uncertain; the receiving relay may already
have accepted it. Successful status indicates acceptance by the configured SMTP relay,
not confirmation of inbox delivery. Report jobs restored from backups are discarded rather
than resent. The mail body and address are removed from terminal and expired jobs; audit
retains event identifiers and outcome, not message content or a recipient address.

### SMTP configuration audit

An Operator's effective SMTP relay change is recorded in the configured
installation workspace (legacy OIDC without a configured workspace uses the
server-bound session workspace). Unchanged saves produce no audit event.
The same operation ID links a durable, actor-attributed **SMTP settings change
requested** event to **SMTP settings changed** or **SMTP settings change failed**.
Neither event contains the relay host, sender, credential or any setting value.
The records are visible to global Operators only.

Beacon first persists the request audit, then atomically replaces the settings
file under a private cross-process writer lock, then records the outcome. A
database failure before intent persistence prevents configuration changes. If
a crash or database failure interrupts the final outcome, the request remains
visible, the API does not claim success, and the Operator should reload the
settings and inspect the actual state. The file and PostgreSQL are not a
single transaction. No existing audit records may be dropped by downgrade.
