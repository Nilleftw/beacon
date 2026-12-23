# Optional Cisco Software Checker setup

This is an opt-in setup for authenticated first-fixed enrichment for eligible
ASA and FTD findings. Public advisory ingestion is a separate workflow.
Without a configured checker, Beacon uses the evidence it has and leaves
unconfirmed fix versions unconfirmed.

## Docker Compose

Use a matching Compose file and image containing the Checker commands. For a
source installation rebuild the web image as in [Compose](COMPOSE.md). For
a prebuilt installation, first use a compatible published image and matching
Compose file; a source feature is not automatically released in the image.

The matching quickstart and source stacks mount the required Checker control
volume. Older images or Compose files can lack this support.
The default stack and the public Cisco CSAF service need no Cisco credentials.
Both Checker services start automatically on a normal installation.
The offline overlay excludes them unless the `checker` profile is selected.

1. Approve the two [optional outbound destinations](NETWORK.md#optional-integrations).
2. As an Operator, open **Settings → Sources → Cisco Software Checker**,
   expand the details and choose **Configure Cisco API credentials**.
   Enter the client ID and secret and save. This does not turn on lookups.
   The worker reads the credentials locally every ten seconds. Allow another
   refresh for the switch to become available. Reading the credentials does
   not prove Cisco accepts them.
3. Turn on **Authenticated Cisco lookups**. Only pending eligible findings
   trigger API calls. **Idle** means the planner found no pending lookups.
   Check the last successful lookup for evidence of actual API access.
   Turning the switch off stops new lookups. A running request may finish.
   The saved choice, including previous explicit opt-in, survives upgrades.
4. If **Unavailable** persists, check for the offline overlay or a missing
   worker with `docker compose ps checker-plan checker`. A missing heartbeat
   or one at least two minutes old cannot authorize enabling lookups.
   If a fresh assessment never arrives, check the planner and database.

The write-only form never returns either credential. Protect the private
credentials volume and its backups. The outbound worker mounts it read-only
and the planner cannot access it. Browser settings take precedence over an
optional host file. For file-based provisioning, use a protected JSON array
of client ID and secret outside the checkout, readable by container UID 10001
(mode 0400). Set only its absolute path in `BEACON_CISCO_CHECKER_FILE`. An
explicit missing path prevents startup. Never put credentials in logs or Git.

To rotate the file, replace it securely and run
`docker compose up -d --force-recreate --no-deps checker` to refresh the bind
mount. Where available, switch off **Authenticated Cisco lookups** to stop new lookups without
interrupting public Cisco advisory sync. An in-progress request can finish.
Turn off lookups before removing a credential file and its configured path. Cached evidence remains valid until expiry.

The database-only planner uses the existing evaluator principal, its authorized
customers and read-only transactions. It publishes at most eight deduplicated
scopes per minute to a private volume. The outbound worker has **no database
credentials or database network**. It reads only the scoped plan and secret
file, rejects plans aged 150 seconds or more, and writes the private cache.
Web reads the cache read-only. Only the enable flag is shared through a separate
control volume, mounted read-only in both workers. The planner never receives
credentials. The authorized web configuration endpoint accepts replacement
secrets when explicitly configured but does not return their values; the
outbound worker reads the private credentials. No additional database grants
are needed.
Only OS family, reviewed hardware alias, normalized release and advisory ID
are used for the lookup. No customer, asset identity or address is sent.

The worker starts at most one 45-second pass per five minutes, with at most
eight lookups spaced at least one second apart. An error stops the pass.
Backoff doubles from five minutes up to six hours, honoring longer numeric
Retry-After values up to one day. The lock, pass checkpoint, retry deadline,
last lookup and exact results persist across restarts. Confirmed results expire
after 24 hours and unconfirmed results after one hour. Revisions, platforms
and installed releases remain separate. First fixed enriches an affected
finding only. A change to Fixed requires independent assessment evidence.

## Optional Linux systemd user service (non-Compose)

1. Install Beacon under a dedicated, unprivileged user. The example unit
   assumes the checkout is at `~/beacon` with its project-local `.venv`.
   Adjust the unit locally if your installation uses a different path.
2. Use an API application from your organization. From the checkout, as the
   Beacon service user, run:

   ```sh
   .venv/bin/python -I tools/provision_cisco_checker.py
   ```

   Enter the client ID and client secret at the hidden prompts. This stores
   an encrypted systemd credential bound to the host/user, outside the
   checkout. Provisioning does not contact Cisco or enable the timer. Run the
   same command to rotate the credential. Never put these values in Git, a
   database, a frontend build, command arguments, or log output.
3. Put the existing restricted evaluation worker settings in the service
   user's `~/.config/fortiwatch/worker.env` with mode 0600. The checker uses
   the same restricted PostgreSQL role and evaluation principal; it does not
   need administrator credentials. The file supplies `BEACON_ENV=production`,
   `BEACON_ENABLE_PRODUCTION_WORKER=1`, `BEACON_DATABASE_URL`,
   `BEACON_WORKER_TENANT_ID`, and `BEACON_WORKER_PRINCIPAL_ID`.
   Only use `BEACON_WORKER_ALL_AUTHORIZED_CUSTOMERS=1` if that is already
   the intended scope. Do not put the Cisco client ID or secret in this file.
4. Install the sample units as that service user. Enable the timer only after
   approving outbound lookups:

   ```sh
   install -d -m 700 ~/.config/systemd/user
   install -m 644 systemd/beacon-cisco-checker.{service,timer} ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user enable --now beacon-cisco-checker.timer
   systemctl --user list-timers beacon-cisco-checker.timer
   ```

   Eligible requests use a vendor firmware version, hardware alias and
   advisory identifier. They do not send customer names, device names,
   or IP addresses. The API and worker share a private local cache.

Disable with `systemctl --user disable --now beacon-cisco-checker.timer`
and `systemctl --user stop beacon-cisco-checker.service`. Public-source
ingestion remains active.
