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
