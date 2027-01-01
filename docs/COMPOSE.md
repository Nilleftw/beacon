# Beacon with Docker Compose

For inbound and outbound rules, see the [firewall matrix](NETWORK.md). For an
upgrade, follow the [migration guide](RELEASING.md#existing-installations) first.

This stack is for an isolated, single-server installation. It binds HTTPS to
127.0.0.1 by default, optionally to one private LAN address, and never publishes
PostgreSQL. No reverse proxy is included. The separate `compose.test.yaml` and
`compose.source.yaml` are for integration tests and local source tooling.

## Where Beacon stores data

The installation directory holds `compose.yaml` and any optional overlays or
protected `.env`. Docker-managed named volumes hold the PostgreSQL database (`pgdata`),
generated installation credentials and service configuration, TLS keys,
source archives, catalogs and integration settings. To locate them, run
`docker compose ls` and use the actual project name in the filter below.

```sh
docker info --format '{{.DockerRootDir}}'
docker volume ls --filter "label=com.docker.compose.project=<project>"
docker volume inspect "<volume>"
```

Use the reported mountpoint on the Docker host for identification only.
Keep the same project name on upgrade. Never edit volume contents manually
or use a copy of the active PostgreSQL directory as a backup.
**Do not run `docker compose down -v`** on an installation you want to keep.
Follow [backup and restore](#upgrades-and-backups) for the full installation.

## Vendor modules

Select the vendors relevant to the installation in Settings → Sources → Vendors. The existing Fortinet, Cisco and Microsoft source configuration is preserved on upgrade. Microsoft, Palo Alto Networks, Ubiquiti, Juniper, HPE Aruba, MikroTik and Netgate are off by default. Upgrades keep Microsoft off if its former automatic-sync preference was off. For a fresh install, set `BEACON_INITIAL_VENDOR_MODULES=none` or a comma-separated selection in the protected .env before the first Compose Up. Existing saved selections are not overwritten. The shared CVE archive is downloaded and verified automatically only when an archive-backed module is enabled. See [Vendor modules](VENDOR_MODULES.md) for incremental Git transfer, cache storage, coverage limits and pause behavior.

## Session duration policy

Use **Settings → Security → Session duration** to set the session idle and maximum
limits without a restart; the defaults remain 30 minutes idle and 8 hours maximum.
The saved policy applies to local sessions and managed Entra renewal sessions.
The optional existing deployment input `BEACON_LOCAL_SESSION_MINUTES` (15–480
whole minutes) remains an absolute ceiling. Leave it unset to use the saved
policy, including after upgrade. Setting it explicitly clips both effective
limits as needed; the UI identifies the ceiling when it constrains the saved or
proposed policy. Recreate the web service
after changing this deployment input. A tighter cap shortens existing sessions;
a looser cap only affects fresh authentication.

See [session limits](AUTH.md#session-limits-for-local-accounts) for bounds,
activity, identity-provider restrictions, and audit/recovery behavior.

## Prebuilt Docker install

Download [compose.yaml](https://github.com/Nilleftw/beacon/releases/latest/download/compose.yaml)
from the latest release, or use `deploy/compose` from the corresponding source tag.
The full `beacon-compose.zip` from the [release page](https://github.com/Nilleftw/beacon/releases/latest)
contains the optional overlays and a sample `.env`. Run commands in the
directory containing `compose.yaml` with Docker Engine and Compose v2 on an
amd64 Linux host. No host Python, Node.js or build is needed. Match the directory
to the image revision when evaluating a particular release. A newer checkout
can contain controls or services not supported by an older `:stable-v2` image.
A local pilot can also have its own overrides; those are not shipped here.

1. The public image `ghcr.io/nilleftw/beacon-app:stable-v2` can be pulled anonymously.
   No GitHub account, registry login or personal access token is required.
2. No `.env` file is required for a default installation. For LAN access, create
   a protected `.env` containing `BEACON_BIND_ADDRESS=192.168.1.10` (replace with
   the actual server address). Optionally extract `.env.example` from the full
   release bundle and run `umask 077; cp -n .env.example .env; chmod 600 .env`.
   Keep any existing `.env` on upgrade. Leave `BEACON_INITIAL_OPERATOR_PASSWORD`
   blank or omit it.
3. From this same directory, run `docker compose up -d`, or point
   Compose Manager Plus **Indirect Path** here (rather than pasting a copy)
   and use **Compose Up**. See Updates below for later releases.
4. Once setup completes, use a private interactive terminal on the Docker
   host in that directory. Run `docker compose --profile host-admin run --rm --no-deps initial-password`.
   The generated password expires after one hour. If it expires before setup
   finishes, rerun the same command on the host to issue a fresh password.
   On the Docker host open `https://127.0.0.1:19444` with the defaults.
   For a LAN installation use the configured private address instead of
   loopback and the actual `BEACON_HTTPS_PORT`, for example
   `https://192.168.1.10:19444`. Verify the certificate and sign in as
   `operator`. You must choose and confirm a different password
   of at least 16 characters before you receive a session. Save it securely
   and test local access before enabling Microsoft sign-in.
5. For later changes, sign in locally and use **Account → Change password**.
   Enter your current password and confirm the new one. The browser receives
   a fresh session. Other local sessions for that Operator are revoked.

The helper is restricted to the `host-admin` profile and uses the `none`
logging driver. Target only that service as shown above. Do not enable the
profile for normal startup or redirect output. A blank Beacon password setting
takes precedence over a legacy value. Remove the old setting when migrating.

The command requires the running database and records each successful read
in `bootstrap_password_reads` before displaying anything. It works only until
the first password change. Keep terminal recording off. The generated password
is derived from a private installation key and an independent database secret.
The first successful change deletes the database secret in the same transaction.
Protect Docker access, volumes and backups together. Never share their contents.
If setup is still running, wait for web readiness and retry the command.

For an installer-supplied password (16–1024 characters), choose a unique
password that passes Beacon's [offline password screening](AUTH.md#local-password-screening).
Use a private Bash terminal before the first Compose Up. This avoids saving it in shell history
or `.env`. Docker administrators can inspect the initial container environment.

```bash
read -rsp 'Initial Operator password: ' BEACON_INITIAL_OPERATOR_PASSWORD
echo
export BEACON_INITIAL_OPERATOR_PASSWORD
docker compose up -d
unset BEACON_INITIAL_OPERATOR_PASSWORD
docker compose up -d
```

A supplied password works directly and has no retrieval command. Subsequent
starts ignore this setting. Existing configuration-backed installations keep
their password and require the [offline cutover](AUTH.md#protected-bootstrap-operator-cutover-prerequisite)
before self-service changes. Keep the matching image, Compose files, named
volumes and database together. Never delete volumes to reset a password.

The app does not wait for advisory imports to finish. The table describes the online stacks at this source revision. Optional integrations
require their specific configuration or profiles. See
[public sources](#public-sources-and-offline-installs) for coverage and how to
run offline.

| Capability | Prebuilt quickstart | Source build |
| --- | --- | --- |
| Recent Fortinet PSIRT, Cisco CSAF, CISA KEV, FortiOS catalog and lifecycle jobs | On by default | On by default |
| Fortinet historical PSIRT | On by default | On by default |
| CISA KEV GUI toggle | Available | Available |
| Optional Cisco Software Checker | GUI opt-in | GUI opt-in |
| Optional Microsoft Entra sign-in | Available with a matching image | Available |
| SMTP test delivery and local password recovery | GUI tests and self-service recovery | GUI tests and self-service recovery |
| Microsoft MSRC and Windows build catalog | Opt-in automatic sync (manual via API) | Opt-in automatic sync (manual via API) |
| Microsoft advisory email authorization | Separate opt-in Graph worker | Worker absent |
| Online backups and isolated recovery | Operator backup and host recovery | Services absent |

### Updates

For installations through v0.1.1, follow the
[namespace migration procedure](OPERATIONS.md#namespace-migration-from-v011).
Do not use the image-only steps below across that boundary.

For compatible releases in the new channel, follow the
[existing installation procedure](RELEASING.md#existing-installations).
Use the image-only steps below only when the release keeps the same stack definition.

The prebuilt stack uses the `:stable-v2` tag. When publishing is enabled and CI passes on `main`,
the publishing workflow builds and verifies the exact revision before advancing
`:stable-v2`. Check the recorded digest after promotion, especially if a publish
run fails. This tag is not production approval and publishing does not update
running containers. Back up the data and configuration before updating. From the existing stack directory run:

    docker compose pull
    docker compose up -d

In Compose Manager Plus, use **Compose Pull**, then **Compose Up** for the
same stack. No Git pull or YAML edit is needed for ordinary image updates.
If a release changes services, volumes or configuration, use the matching
Compose files from that revision. For optional services or new mounts, recreate the
configuration and service containers with the matching files. The initializer
adds missing dedicated mail database credentials; it does not rotate existing
credentials or change the Operator password. An Indirect Path can point to the checked-out
`deploy/compose` directory; editing a separate checkout does not change a
plugin-managed copy. Remove any older image-digest override when switching
to `:stable-v2`. Keep the existing project name and named volumes. Do not run
`down -v`. **Settings → System status** reports the running web build.

For controlled deployments, use the immutable digest recorded in the
publishing workflow instead of stable. Roll back only with a compatible
database backup and image; never assume a database migration is reversible.
The offline override still disables network feed services; pre-stage the
required images before starting an installation without registry access.

### Isolated Entra test

The optional `compose.entra.yaml` overlay keeps the local sign-in form for
the installation’s bootstrap Operator and adds **Sign in with Microsoft**
below it on the same HTTPS origin. Without the overlay, the normal local
account rules apply.
For a first test, use a **new directory, project name, port, and database
volume**. Do not add the overlay to a working stack. The overlay grants
only Viewer access to a single explicit Entra user Object ID at first
database initialization. It does not interpret Entra app roles or groups.

1. Copy the files in `deploy/compose` to the new directory. Use a current image
   with Entra overlay support. Make a separate `.env` from the template;
   complete local password setup as described above after starting the overlay.
   Store the permanent Operator password securely for emergencies. Enabling Entra does not reset it. Update both
   the image and the overlay together so the web service receives the
   designated Viewer ID.
2. Follow the [Entra registration guide](AUTH.md#optional-microsoft-entra-sign-in).
   Use a trusted HTTPS test origin. If using a reverse proxy, keep the
   upstream private and use the exact browser-facing origin and
   `/auth/callback` for the Web redirect URI.
3. Set the following values in the test stack's `.env`. These are examples,
   not deployment credentials:

       BEACON_ENTRA_PUBLIC_ORIGIN=https://beacon-sso.example.test
       BEACON_ENTRA_TENANT_ID=<directory-tenant-id>
       BEACON_ENTRA_CLIENT_ID=<application-client-id>
       BEACON_ENTRA_TEST_VIEWER_ID=<user-object-id>
       BEACON_ENTRA_SECRET_FILE=./secrets/entra-client-secret

   Provide the client secret **Value** as the only line in that file. Keep
   the containing directory restricted to the installer, outside the Git
   checkout when possible. The file must be readable by the web container
   (UID 10001); Compose mounts it read-only only in that service. Do not put
   the secret value in the environment file or shell history. Keep that
   private directory out of backups that are not protected.
4. Start the new project with the base and optional overlays. The offline
   overlay disables advisory sources for the test but the web service
   still needs HTTPS egress to Microsoft Entra.

       docker compose -p beacon-entra-test -f compose.yaml -f compose.offline.yaml -f compose.entra.yaml up -d

   Open the test HTTPS origin and select **Sign in with Microsoft**. Verify
   the test user has Viewer access and the app session ends on logout.
   With source-built Compose, use the matching `compose.entra.yaml` and
   `compose.offline.yaml` in the repository root on a separately configured
   source build.

## Fortinet historical advisories

Each online stack starts `fortinet-history` independently of the
current Fortinet RSS worker. Set `BEACON_FORTINET_HISTORY_ENABLED=0` in the
installation environment to disable only the historical job. The offline
override also disables it. Choose the window under **Settings → Sources → Advisory history**: one, two or three (default) calendar years, including the current year. Set `BEACON_ADVISORY_HISTORY_YEARS` before first setup to choose the initial default. Subsequent changes are applied live. Existing advisory evidence is not removed.

Fortinet's catalog discovery does not supply a verified date per entry. The
worker fetches vendor documents before filtering, never guesses age from
advisory IDs, processes up to 20 items or pages per pass with request pacing
and backoff, and keeps its checkpoint and archive in the source volume. A
completed catalog is refreshed weekly. The bounded history status is not a
claim that the current RSS feed is healthy or that unlisted devices are safe.

## Build from source

On a Linux host with Docker Engine and Docker Compose v2, clone the repository
into a private directory on the server, then run:

    ./deploy/start.sh

The installer asks for a strong Operator password, builds the image, generates
a protected, gitignored `.env` and starts the stack. It never writes the plaintext
password to disk. Keep `.env` protected and backed up; the installer reuses it on
later runs. Access to the Docker daemon also gives access to deployment secrets.
The first startup creates an empty workspace, not demo or customer inventory.

Open **https://127.0.0.1:8443** locally and sign in as `operator`. Use the normal
Compose commands from the same checkout after installation:

    docker compose ps -a
    docker compose up -d

### Private LAN host

On the host, first check that Docker is enabled and
`docker compose version` works. If it does not, install a Compose v2 provider
before starting. Clone into private persistent storage (not a public SMB
share). In the checkout run, **replacing the example with the server's IP**:

    ./deploy/start.sh --lan 192.168.1.10

Open the HTTPS URL printed by the installer from a device on the same network.
There is no router port forwarding to set up; do not expose this test install
to the internet. Add `--port 19443` on first install if 8443 is occupied.
The address is used by both HTTPS and login, and is fixed at first setup;
re-running with a different address does not silently rotate the certificate
or replace the existing installation.

By default both modes use a self-signed certificate. For a trusted CA-issued
certificate see [Trusted HTTPS certificates](#trusted-https-certificates).
Verify the bootstrap certificate before trusting it; export
the public certificate (not the key) if you need to check it on another device:

    docker compose exec -T web cat /run/beacon/tls/server.crt > beacon-local.crt

No host Python, Node.js, pilot account or Cisco credentials are needed.

## Trusted HTTPS certificates

Beacon can serve a CA-issued certificate directly, without a separate reverse
proxy. The native listener remains on unprivileged TCP 8443 inside the
container; map host port 443 (when the engine/host permits it) or a port
1024–65535 on the existing private bind address. The DNS name must resolve to
that address for clients. Do not expose an internal installation to the
internet simply to obtain a certificate.

Use the `compose.tls.yaml` overlay from the **same release** as your base
Compose file. Prebuilt installations use the files from `deploy/compose/`;
source installations use the matching files at the repository root. Keep the
usual Compose project, volumes, `.env`, credentials and offline overlay (if
used). The default without the TLS overlay is the existing self-signed
bootstrap certificate. An invalid managed certificate never silently falls
back to it.

### Provision a managed certificate

Obtain a server certificate for the exact DNS name (or IPv4 SAN) you use to
access Beacon, signed by your public or enterprise CA. Prepare a dedicated
host directory for each immutable certificate generation. Copy regular files
(non-symlinks) from your certificate manager; do not bind an entire certificate
manager directory. Required files:

- Leaf-first PEM full chain (`fullchain.pem`), followed by every required
  intermediate in issuer order, without unrelated certificates.
- Matching unencrypted PEM private key (`server.key`). Use RSA ≥2048 bits,
  ECDSA P-256/P-384/P-521, or Ed25519/Ed448 when supported by the installed TLS
  stack. Restrict key access to the host administrator and the container's
  service user (UID/GID 10001; account for container ID mapping). For example,
  on a rootful Linux deployment a host-admin-owned `0640` key with group 10001
  allows only the intended group to read. A `0600` key owned by the mapped
  service UID also works. Do not relax permissions to world-readable.
- For a private enterprise CA, its trust-anchor PEM bundle (`ca.pem`). This
  is not the CA's private key. Use the additional matching `compose.tls-ca.yaml`
  overlay; clients must separately trust that CA through their normal trust
  store. For public CAs, omit the extra overlay and use the image's system
  trust store.

For a fresh source build, run `./deploy/start.sh --configure-only --lan` with
your private LAN IPv4 address and `--port 443` first (or choose an allowed high
port); this builds the image and creates the protected deployment credentials
without starting services. Add only the TLS-related settings to that generated
`.env` and keep its bind/port settings. For a fresh prebuilt install, use the
normal protected `.env` procedure. In either case, configure these host-specific
values (example only):

```dotenv
BEACON_BIND_ADDRESS=192.168.1.10
BEACON_HTTPS_PORT=443
BEACON_PUBLIC_ORIGIN=https://beacon.example.test
BEACON_TLS_CHAIN_FILE=/srv/beacon/tls/generation-1/fullchain.pem
BEACON_TLS_KEY_FILE=/srv/beacon/tls/generation-1/server.key
# Optional, with compose.tls-ca.yaml only:
BEACON_TLS_CA_FILE=/srv/beacon/tls/generation-1/ca.pem
```

Use a bare lowercase HTTPS origin, with a non-default host port if required
(e.g. `https://beacon.example.test:19444`). Port 443 is canonical without an
explicit port. The origin controls local login, secure session/origin checks,
recovery/invitation URLs and the Entra redirect URI; update Entra's registered
redirect URI when changing it. The bind address is not required in the DNS
certificate. A host that disallows low-numbered ports (e.g. rootless engine)
must use an allowed high port or an already approved host-port arrangement;
Beacon does not require privileged container access or change host policy.

Before first installation or renewal, validate staged files with the same
image and Compose configuration. Include the optional CA overlay/offline
overlay on every command when required:

```sh
docker compose -f compose.yaml -f compose.tls.yaml run --rm --no-deps \
  --entrypoint python web -m tools.compose_service tls-validate
```

This command checks the exact SAN, validity, leaf/key match, certificate usage,
ordered chain and verified CA trust, along with TLS engine compatibility. It
prints **only public certificate metadata** and the SHA-256 fingerprint, not
key material. A failure leaves the existing listener and credentials untouched.
There is no network CA acquisition or insecure verification mode. For a first
startup or an upgrade, use the normal installation/upgrade command with the
same overlays after validation. The setup and web services validate again;
only those two services receive the narrow read-only PEM mounts.

After startup, verify the real serving certificate from a client with normal
CA validation, then sign in and open **Settings → HTTPS certificate**. The
view reports the native listener's active certificate and renewal warning;
it does not claim that a remote reverse proxy or every user's device trusts it.

### Renew, activate and roll back

Renewals are host-controlled, not automatic. Keep the existing working
certificate generation and a protected prior `.env` copy. Prepare the replacement
pair (and private CA bundle if needed) in a new directory. Temporarily override
`BEACON_TLS_CHAIN_FILE`, `BEACON_TLS_KEY_FILE` and, if used, `BEACON_TLS_CA_FILE`
with the candidate paths for the validation command above. Compare its public
fingerprint/validity with the intended issued certificate. Do not overwrite or
swap files under a running bind mount.

When validation passes, atomically replace the protected `.env` with the new
paths. Recreate only the web service with the same Compose project and overlays:

```sh
docker compose -f compose.yaml -f compose.tls.yaml up -d --no-deps --force-recreate web
```

This is a controlled brief reconnect, not a hot reload. The native launcher
copies only the exact validated PEM bytes into private container tmpfs for
this process, and its health check connects over loopback using the configured
DNS/IP identity and correct CA trust; it verifies the actual serving leaf.
Check the new fingerprint from a trusted client and the Operator view. If the
new listener does not become healthy or cannot be trusted, restore the previous
`.env` paths and repeat the same recreate command. The old working files remain
available to a host administrator even if the GUI is unreachable. The existing
bootstrap certificate is also retained in its own volume; using it requires an
explicit host-managed return to the default configuration, not an automatic
fallback after failure. The web application cannot write to the mounted files,
issue arbitrary host commands or activate a new key. CSR generation and GUI
certificate activation are not implemented in this deployment-managed workflow.

### Back up managed TLS

For a complete installation backup, use the encrypted host backup described in
[Operations](OPERATIONS.md#encrypted-full-installation-recovery-compose), passing
all matching Compose overlays (`-f` for each one). The host backup includes
regular read-only bind files and verifies their checksums during restore. Keep
certificate generations, backup passphrases and `.env` protected locally and
recover the exact bind files before restoring the installation. Test restore in
an isolated project. The online application backup preserves the separate
bootstrap certificate in its TLS volume, but **does not contain external
host-managed PEM files**; it is not sufficient by itself to recover managed TLS.
Never paste keys into a support log, public demo, API response or unencrypted
backup. Existing reverse-proxy deployments remain supported: keep the proxy's
external origin configured and make it validate the native upstream HTTPS
certificate without insecure certificate bypass.

## Post-quantum-ready TLS

Beacon's direct HTTPS transport uses Python's OpenSSL TLS stack. In the
published v0.1.0 image and the locally tested next release candidate, OpenSSL
3.5.10 negotiated the hybrid TLS 1.3 group `X25519MLKEM768` (X25519 and
NIST ML-KEM-768) by default with a compatible OpenSSL client. The
installation's ECDSA P-256 certificate remains the default. Classical X25519
also worked when explicitly selected.

A synthetic ML-DSA-65 server certificate was accepted by Beacon's TLS
initialization and used for a verified HTTPS round trip with the same client.
This verifies the certificate and TLS library capability, not universal
browser support or automatic PQ certificate issuance. Existing certificate
requirements, including the configured IP identities, still apply.

When a reverse proxy terminates HTTPS, its certificate, TLS policy and
client capabilities determine the external connection. The proxy-to-Beacon
TLS connection is separate. Hybrid key exchange protects against
harvest-now-decrypt-later risks when negotiated; it does not make an ECDSA
certificate post-quantum-resistant.

This is verified interoperability, not a claim of FIPS validation or
formal post-quantum compliance. See [OpenSSL TLS group configuration](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
for negotiation details.

## Public sources and offline installs

Both online stacks start Fortinet PSIRT RSS, Cisco CSAF, CISA KEV, FortiOS
firmware metadata and Fortinet lifecycle refresh automatically. No Cisco
credentials are needed for these jobs. Fortinet lifecycle uses public hardware
and firmware RSS feeds. The Cisco source worker also downloads the public ASA
compatibility guide; this is not a full Cisco lifecycle feed. Fortinet PSIRT
provides assessment evidence, not proof of a supported upgrade path.

Cisco CSAF checks up to 20 documents every 30 minutes, newest Cisco change
timestamp first. Its default history window is the current UTC calendar year
and two previous years. Choose one, two or three calendar years in **Settings → Sources → Advisory history**. Failed documents retry behind unattempted ones. Changing
the window does not delete imported advisories or reset progress. Both stacks
also run [Fortinet historical advisories](#fortinet-historical-advisories).

To start without public feeds, Checker, mail delivery or Graph sync, copy the `compose.offline.yaml` **from the same
directory as your stack's base file** to `compose.override.yaml` before first
start. If an override already exists, keep it and include both override files
explicitly in every Compose command. Stop running jobs before switching:

```sh
docker compose stop fortinet fortinet-history cisco msrc kev fortios-catalog fortinet-lifecycle cvelist vendor-catalog checker checker-plan smtp recovery-mail
# Matching prebuilt stack only
docker compose stop entra-sync
```

Bring up the remaining services with the matching offline override so the
web container is recreated if its environment changes. There is no separate
release-notice service to stop; the offline web environment disables this check.
The override keeps previously imported data and named volumes. Do not opt in to
its `enable-public-advisories` profile when staying offline. It is not a network
deny rule. It also forces optional Beacon release checking off. The check is off by default
otherwise and can be enabled by an Operator under Settings → System status;
`BEACON_RELEASE_CHECK_ENABLED=0` enforces offline behavior without changing the saved choice.
Pre-stage any required registry and build dependencies. The offline overlay also excludes
Checker and SMTP diagnostics unless you explicitly select `checker` or
`smtp`. Remove any inherited profile selections, including `recovery` and `entra-sync`, for
a fully offline start. Explicitly targeting a service can also start it.

## Optional SMTP relay

In a normal installation, open [Settings → SMTP](ADMIN_GUIDE.md#4-configure-smtp-email-delivery)
as an Operator. The diagnostic worker starts automatically. Saving settings
does not send a message. Choose **Send test email** to test a relay.
Password recovery uses the enabled GUI relay by default.
Reports are previewed or exported manually. Enabled subscriptions, assignment
reminders and account events can generate mail without a test request.

For host-managed settings or recovery delivery, use the protected `.env`.
Choose exactly one TLS mode: `starttls` (defaults to TCP 587) requires STARTTLS
before any authentication or message data is sent; `implicit` (defaults to TCP
465) starts TLS immediately. The relay certificate must be valid and trusted
by the container for the configured FQDN or IP. There is no plaintext or
insecure certificate mode.

    BEACON_SMTP_ENABLED=1
    BEACON_SMTP_HOST=smtp.example.test
    BEACON_SMTP_PORT=587
    BEACON_SMTP_TLS=starttls
    BEACON_SMTP_FROM=beacon@example.test

If the relay requires credentials, set `BEACON_SMTP_USERNAME` and set
`BEACON_SMTP_PASSWORD_FILE` to an absolute path on the host. Store only the
relay password or SMTP token in the file, with an optional final newline.
Restrict file access to the deployment account and mapped container UID
10001; it must not be in the checkout, shared storage, or the image. For a
relay that authorizes by source network, leave both variables unset.

The prebuilt initializer creates missing dedicated database credentials in
protected volumes without rotating existing credentials. No mail database
password belongs in the prebuilt stack's `.env`. A new source installation
generates `BEACON_SMTP_DB_PASSWORD`. In an existing source installation, generate a
new URL-safe value of at least 32 characters into the protected `.env` if
the variable is absent. Do not copy an existing application, ingestion,
owner or relay credential.

After changing deployment settings, recreate the stack with the existing project and overlays.

The worker can reach the relay and the private database network. Its database
role processes diagnostics, notification deliveries and verification mail. It receives neither owner nor
application credentials and has no incoming port. Only the host operator
can use the following command. Use the same project options and overlays for all
commands.

Run one deliberate test and enter an inbox you control at the protected
prompt. The fixed message contains no report or customer data:

    docker compose run --rm --no-deps smtp enqueue

Check configuration and aggregate counts without contacting the relay:

    docker compose run --rm --no-deps smtp status

`configured` does not mean the relay was reached; `accepted` means the relay
accepted the message, not that it reached the inbox. Only explicit SMTP
temporary rejections can be retried, up to three attempts. Lost final replies
and lost in-flight work are marked uncertain, never replayed. Terminal rows
clear their recipient, but PostgreSQL backups and write-ahead logs can retain
earlier values. Protect them as installation data. Output does not expose
recipient addresses, credentials, relay responses or message content. Stop
the worker with `docker compose stop smtp`; this pauses diagnostics and notifications.
The separate `recovery-mail` worker can still send account mail.

Allow only the configured relay's TCP port and DNS resolution from this
optional service. No incoming port is required. See the [network
matrix](NETWORK.md) and [issue #4](https://github.com/Nilleftw/beacon/issues/4).

## Upgrades and backups

The [encrypted full-installation recovery helper](OPERATIONS.md#encrypted-full-installation-recovery-compose)
is a separate host tool that requires downtime. For routine backups on a matching prebuilt stack, use
[Settings → Maintenance](OPERATIONS.md#online-application-backup) without
stopping services. Recovery requires a separate empty project. Plan a
maintenance window for an upgrade or recovery cutover.

Use the same Compose project and preserve the complete installation. Back up
the protected `.env`, Compose files and overlays, database, TLS, source and
configuration volumes, and any separate secret files. Include prebuilt
initialization volumes and optional SMTP, Entra or Checker settings when
present. Follow the [restore drill](OPERATIONS.md#backup-and-restore-drill).
For a separate raw PostgreSQL dump outside the encrypted Maintenance workflow, run:

    umask 077
    docker compose exec -T db \
      pg_dump -U beacon_owner -Fc beacon > beacon.dump

The dump contains potentially sensitive data; store it encrypted with
restricted access. This dump alone does not include global database roles,
Docker volumes containing TLS or source state, or the .env secrets. The
Compose setup recreates equivalent application roles only on a fresh install;
a restore into a different PostgreSQL cluster needs the same role names and
grants provisioned separately. Validate recovery on an isolated project before
depending on it. Do not run down --volumes on an installation you want to keep.

To upgrade a source build, stop application and source services as a maintenance step, build
the new image with docker compose build web, then
recreate the stack with docker compose up -d --force-recreate
(using the same overrides as before). Check the setup result and
web readiness before resuming use. The installer does not reset existing
credentials. Do not regenerate .env for an existing database.

The Docker CI drill checks the real install, login, writes, evaluation, a
database restart and restore with synthetic inputs. It does not configure
site-specific TLS, public access, monitoring or backup retention.

## Optional local account recovery

Both matching stacks support local-account recovery. In a normal prebuilt
installation, simply enable SMTP in Settings and test delivery. The recovery
worker starts with Compose, remains idle until a GUI relay is enabled, and
uses a read-only mount of the same relay configuration. Users can then
verify a recovery email under Account and request a reset from the login page.
Saving settings does not enqueue a test. Starting workers can process eligible queued mail.

Reset links use the trusted deployment HTTPS address (configured proxy origin,
otherwise the canonical `BEACON_PUBLIC_ORIGIN`, or the bind address and HTTPS port). Set `BEACON_LOCAL_RECOVERY_ORIGIN`
explicitly if a different allowed origin is required. Enroll and verify from
that address. No request-derived hostname is used to construct reset links.

`BEACON_LOCAL_RECOVERY_ENABLED=auto` is the default. Set it to `0` to disable
recovery or `1` for the separately configured host-managed SMTP relay. The
latter preserves a separate trust boundary for deployments where Operators
must not control the recovery delivery transport. An Operator who controls a
GUI relay is trusted with mail delivery; a relay administrator can see messages.
In offline Compose mode, start the `recovery` profile explicitly if needed.

The separate cleanup service has no SMTP credentials or internet access.
Prebuilt installations generate both restricted recovery database credentials
on first boot or upgrade. New source installations must use the generated
credentials; existing source installs without them need separate URL-safe
`BEACON_RECOVERY_MAIL_DB_PASSWORD` and `BEACON_RECOVERY_CLEANUP_DB_PASSWORD`
values. Older configuration-backed Operator accounts require the documented
[offline cutover](AUTH.md#protected-bootstrap-operator-cutover-prerequisite);
fresh prebuilt Operator accounts already use the protected database credential.
Always use the matching image and Compose files.

## Optional sources in Beacon

**Settings → Sources** shows source status and any controls wired by the
running stack. Operators can change available controls; other users can see
status. Pausing an optional source keeps imported data and does not change
advisory sync or installed firmware.

Both matching stacks wire controls for CISA KEV and Cisco Software Checker.
The Checker workers start automatically in normal installations. Authenticated
lookups remain off until enabled in [Checker settings](CISCO_CHECKER.md).
A previous image or Compose file can lack these controls.

Both online Compose stacks start CISA KEV by default. To provision a
custom stack with CISA KEV initially paused, set `BEACON_KEV_SYNC_DEFAULT=0` on
the KEV worker before its first start. The saved setting then takes precedence.
Web and the KEV worker must mount the same dedicated writable directory (mode
0700, UID and GID 10001) and set `BEACON_KEV_SYNC_DIR` to that mount path. The
Compose offline profile keeps the worker stopped and the GUI control unavailable.
Existing deployments without the control volume continue with their existing
KEV schedule, if the service is running.

## Additional firmware catalogs

Under **Settings → Sources → Vendors**, Operators select products once
for both advisory imports and available verified firmware or software release
catalogs. FortiManager, FortiAnalyzer, FortiClient EMS, FortiAuthenticator,
FortiSwitchOS, FortiAP, FortiAP-W2, Cisco ISE, Cisco ASA and Cisco FTD have
[documented release metadata](fortios-release-catalog.md). Catalog sources
start automatically for selected products of enabled vendors; previously
individually disabled catalogs follow the product and vendor selection after
upgrade. Offline deployment gates still apply. Fortinet
refreshes use the public Fortinet Documentation Library over HTTPS on TCP 443,
with no credentials, inventory transfer or firmware image downloads. Cisco ASA
reads exact published versions and model compatibility from `www.cisco.com:443`
and does not use or require Cisco Software Checker. FTD is currently a reference
catalog of confirmed 7.6 builds for Firepower 1000 only, not a device-picker source. In a compatible image, the
existing `fortios-catalog` service owns the product schedulers, with separate
state and snapshots per product beneath its `fortios_sync` volume. Turning off
a product stops scheduling it and retains verified releases.

Family-level release notes prove the version and build only. Firmware entries
require explicit model support before they become model-scoped device form
options. None of these catalogs changes installed firmware or affects PSIRT
imports, lifecycle results or vulnerability decisions.


## Local sign-in behind a reverse proxy

Set the optional variable below in the same `.env` file as the Compose stack and
apply it with `docker compose up -d web`:

```dotenv
BEACON_LOCAL_PROXY_ORIGIN=https://beacon.example.com
```

Use the exact HTTPS origin the browser opens. Do not include a path, wildcard,
or trailing slash. This adds one origin for local sign-in and preserves the
direct address configured by the stack. It does not expose a port, provide a
certificate, or configure the reverse proxy. Keep HTTPS between the proxy and
Beacon and have the proxy trust the Beacon upstream certificate. For Entra ID,
use the public origin and redirect URI in the Entra configuration instead.

## Browser-managed SMTP diagnostics

On matching online installations, Operators can open
**Settings → SMTP**, save relay settings, and send a fixed test
message to an email address they choose. Save never sends mail. Until an
Operator saves an override, the worker uses deployment configuration
as described above. Only STARTTLS and implicit TLS are supported.
If the relay, port, encryption mode or username changes, re-enter its credential.

The diagnostic worker checks its private queue and updates a heartbeat
every ten seconds. If it is missing or 45 seconds old, test submission is
unavailable. Check the offline overlay, worker status and queue credentials.
The heartbeat reveals no relay credentials and does not test the relay.
Relay acceptance does not prove inbox delivery. After an uncertain attempt,
check the inbox before sending another message. Access to the private
`smtp_settings` volume, including backups, must be restricted as it holds
relay credentials. The recovery worker uses this override in `auto` mode.
An explicitly host-managed recovery relay stays separate.

### NetBox integration (deferred)

NetBox is not available in the v0.1.6 interface; keep it disabled until live acceptance. The retained implementation requires the deployment administrator to set the exact private HTTPS `BEACON_NETBOX_ALLOWED_ORIGIN`; no connection is enabled by default. For a private PKI, include the matching `compose.netbox-ca.yaml` overlay and set `BEACON_NETBOX_CA_FILE` to the host CA bundle. Standard offline overrides always disable this integration. See [NetBox integration](NETBOX.md) for permissions, supported versions and the deliberate exclusion of integration credentials from recovery archives.
