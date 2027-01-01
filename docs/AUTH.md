# Authentication and access

Local accounts are the default. Compose creates the first Operator. Microsoft
Entra is optional. Keep a working local Operator account and verify that it
can sign in without Microsoft before relying on SSO.

Use [Compose](COMPOSE.md) for a normal installation. The manual server settings
below are for deployments that configure the database and application directly.

## Selected local mode

1. Set `BEACON_ENV=production`, `BEACON_AUTH_MODE=local` and
   `BEACON_ENABLE_PRODUCTION_API=1`. Set `BEACON_DATABASE_URL` to the
   non-owner application role and `BEACON_PUBLIC_ORIGIN` to the exact
   external HTTPS origin. Apply current migrations with the database owner.
2. Configure `BEACON_SESSION_KEY` (random, 32+ characters),
   `BEACON_LOCAL_USERNAME`, `BEACON_LOCAL_PASSWORD_HASH`,
   `BEACON_LOCAL_PRINCIPAL_ID` and `BEACON_LOCAL_CUSTOMER_TENANT_ID`
   (fixed UUIDs). Keep this configuration in a secret store, not source or
   shell history.
3. Generate the hash interactively with
   `.venv/bin/python -m tools.hash_local_password --username operator` (at least 16 characters).
   Replace `operator` with the actual configured account name if different.
   A PostgreSQL administrator must grant the configured principal access to
   the intended workspace in `principal_grants`. The client cannot choose a
   different workspace to grant itself access.
4. Give the app role `SELECT, INSERT, UPDATE` on `local_login_rate_windows` and
   `local_login_attempts`, plus `SELECT, UPDATE` on `local_login_policy`, in
   addition to the required session, legacy recovery and tenant-data privileges. Verify that
   the production database guard passes before starting the server.

Open the configured HTTPS origin and sign in with the local account. To test
locally using only synthetic data, see [Try it locally](../CONTRIBUTING.md#try-the-local-synthetic-demo).
A configuration-backed Operator does not get local self-service recovery
until the [explicit credential cutover](#protected-bootstrap-operator-cutover-prerequisite).
If configured credentials are compromised, rotate the password hash and
`BEACON_SESSION_KEY` to invalidate existing cookies.

### Local sign-in throttling

Beacon shares short sign-in budgets across its web workers for each
username and source pair, each source, and the installation as a whole.
A saturated source may
temporarily prevent legitimate sign-ins from the same source. Requests
that reach password verification are also limited concurrently, with
separate capacity for signed-in password changes.

Beacon uses the connection peer, not the client-supplied forwarding
headers. Deployments behind a reverse proxy share a budget for that
proxy's connections. Use network controls and request rate limits at the
proxy for internet-facing deployments; do not enable untrusted proxy
header processing on the Beacon listener.

Operators configure **Settings > Security** once for the installation.
Use whole numbers. Changes are audited and affect future failures. They
do not release a current lock or clear a failure count.

| Setting | Default | Range |
| --- | --- | --- |
| Failed attempts | 5 | 3 to 10 |
| Initial lockout | 60 seconds | 30 to 300 seconds |
| Maximum lockout | 15 minutes | 1 to 60 minutes, at least the initial wait |

A local password has one consecutive failure count across networks, including
current-password checks for changes and recovery email enrollment. At the
threshold, the first wait begins. Each further failure after the wait doubles
it, up to the maximum. Rejections during a wait do not extend it. Successful
authentication clears the count. The 100th failure disables that password
until replacement, even for the emergency Operator. An attacker can still
cause denial of access by retrying after each wait. Keep a recovery route
available and limit untrusted traffic upstream. Entra authentication, refresh
and existing session deadlines are independent of this policy.

### Recover a disabled local password

Use **Forgot password?** with a previously verified address. Requesting a
link leaves protection in place. Redeem the proof and choose a new password.
For a managed account without a verified address, another Operator can issue
a temporary password in **Users & roles**. Renaming or unblocking an account
does not release its disabled password.

For an active database-backed initial Operator at 100 failures, a trusted
host administrator can replace the password even without SMTP. Verify the
installation and caller, restrict incoming traffic, and use a private terminal
in the matching prebuilt Compose directory with the database running.

```sh
docker compose --profile host-admin run --rm --no-deps initial-password python -m tools.recover_operator
```

Enter a new unique password twice. The helper requires the installation's
owner credentials and matching active binding. It revokes local sessions,
pending setup material and recovery proofs, records a recovery event and
does not issue a session or change roles. Sign in normally. The standard
initial-password command alone only retrieves or renews pending setup material.
For a manually deployed database-backed Operator, use the matching helper
with the owner installation manifest mounted read-only at
`/bootstrap/installation.json` and the database reachable as `db`.

For a configuration-backed credential, stop all web workers, rotate the
configured hash and session key as described above, and confirm the old
configuration cannot restart. Only then have the database owner run the
following in psql with the exact configured username. Never clear attempts
to reuse a disabled password. Record the maintenance and restart with the
new configuration.

```sql
\prompt 'Replaced local username: ' replaced_name
UPDATE public.local_login_attempts SET failures=0, locked_until=NULL
WHERE username=:'replaced_name' AND failures>=100;
```

Schema `0106_login_protection` seeds the policy and keeps existing attempt
rows. Use a verified pre-upgrade backup for rollback. Online recovery requires
the matching schema and retains lockouts. See the [backup guide](OPERATIONS.md).
The [OWASP authentication guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
and [NIST rate limiting guidance](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#rate-limiting)
inform the design. This control alone does not establish compliance.

### Session limits for local accounts

In **Settings → Security → Session duration**, an Operator can configure the
installation-wide idle timeout (5–60 whole minutes) and maximum duration
(15–1,440 whole minutes). Idle must not exceed the maximum. Defaults remain
**30 minutes idle / 8 hours maximum**. Reset to defaults stages those values;
save applies them without restarting the web service. Neither limit can be disabled.

The server enforces both deadlines using PostgreSQL time. A fresh authentication
captures both effective limits. Tightening takes effect for existing sessions
at commit, using their last accepted activity and original authentication time;
it may immediately sign out older sessions, including the Operator. Relaxing either
limit never extends an existing session: sign in again to receive the new limits.
A legacy fixed session stays fixed. Policy values and audit history are stored
in the database and retained by supported backups. Recovered browser sessions
are invalidated under the established recovery procedure.

An explicit deployment setting `BEACON_LOCAL_SESSION_MINUTES` remains a
hard maximum of 15–480 minutes, even if the configured GUI maximum is higher.
The GUI shows the saved policy in the editable fields and identifies the
deployment ceiling when it constrains the saved or proposed values.
Leave it unset (or empty in Compose) to use the saved GUI policy. A lower
deployment limit is enforced before serving requests after web restart; removing
or increasing the cap cannot extend existing sessions.

The Carbon web app reports trusted pointer presses, non-repeating key presses
and wheel input while visible, at most once every five seconds per tab.
Multiple tabs share one server-side deadline; the server coalesces repeated
activity within five seconds. Reading, background refreshes, focus changes and
failed API requests do not renew sessions. A visible tab checks session status
every 30 seconds and on return. The activity endpoint requires the same authenticated
session, exact Origin, valid CSRF and an empty JSON object. The client supplies
no principal, duration or clock. An authenticated client can simulate activity,
so this is not proof of human presence; maximum expiry is always enforced.
The session cookies have the existing secure attributes and never authorize
access past the server deadline. API bearer token expiry and revocation are independent.

Managed Entra sessions with a verified renewal credential use the same local
idle/absolute policy. Existing 30-minute role freshness, revocation checks,
provider token expiry and Conditional Access remain independent limits; an explicit
activity may renew authorization, never the maximum duration. Without verified
renewal credentials, static/legacy Entra sessions retain their existing fixed
30-minute ceiling and shorter provider or Beacon limits. Beacon cannot extend
the identity provider's own session or override reauthentication requirements.

These bounds are informed by [NIST SP 800-63B-4 session management](https://pages.nist.gov/800-63-4/sp800-63b/session/)
and [AAL2 reauthentication recommendations](https://pages.nist.gov/800-63-4/sp800-63b/aal/);
this control alone does not establish NIST compliance.

## Additional local operators

Keep the existing primary operator and optional read-only observer. To add
operators, configure `BEACON_LOCAL_OPERATORS_JSON` as a JSON array in the
same protected server configuration as the existing credentials. No migration
or shared password is required.

Each entry has exactly four fields: `username` (an email-shaped login is
allowed), `password_hash` (generate a new one with the interactive hash tool),
`principal_id` (a new, stable UUID), and `customer_tenant_id` (the default
workspace UUID). Use a separate password and grant the principal access through
the existing scoped customer or MSP grants. The entry itself grants no customer
access. Give the new operator only the grants they need; Team is a display filter,
not a grant. The pilot-only CSV provisioning exception remains separate.

After reloading the service, removing an entry denies its existing sessions on
subsequent requests. Do not reuse removed principals. This is administrator
provisioning, not self-service registration or an account management screen.

## Optional Microsoft Entra sign-in

With matching Compose files and an image that supports browser-managed SSO,
you can keep local accounts and enable Microsoft sign-in through **Settings →
Single sign-on**. An Operator can set up and test a draft before enabling
it. If an installation uses the Entra overlay, that configuration takes
precedence and the browser setup is read-only.

### Configure Single sign-on in Beacon

1. Open Beacon at its trusted HTTPS origin and sign in with a local Operator.
   If a reverse proxy is configured, use its configured public origin, not
   an alternate LAN address. Copy the **Redirect URI** from Single sign-on.
2. Follow the [app registration instructions](#1-register-the-application):
   register a single-tenant **Web** app using that exact callback. Require
   user assignment in the Enterprise application and assign the intended
   users. App registration and assignment remain in Microsoft Entra.
3. In the app registration, choose **App roles** and create roles with
   allowed member type **Users/Groups** and exact values `Beacon.Viewer`,
   `Beacon.Technician` and `Beacon.Operator`. Assign users (or licensed groups)
   to the appropriate role in **Enterprise applications → Users and groups**.
   Direct user assignments work with Entra ID Free; group-based assignments
   require P1/P2. Assign app roles, not directory administrator roles. If Entra
   reports that a user already has a role, sign out of Beacon and sign in again
   to obtain a fresh token.
   For recognizable full names in Beacon, open the app registration's **Token configuration**,
   select **Add optional claim**, select **ID**, and add `given_name` and `family_name`.
   If prompted, turn on Microsoft Graph’s OpenID Connect `profile` permission.
   [Microsoft optional claims](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference)
   are display-only; no directory-wide Graph access is required. Sign out and sign in again
   to refresh the profile. Without a verified name, Beacon displays the account handle
   rather than inventing a name. Users & roles displays the role from the most recent
   successful sign-in (not live Entra permissions). Comments are local metadata.

   Microsoft provides the signed ID-token `roles` claim; Beacon does not require
   delegated Graph permissions or database-owner provisioning for this flow.
   If multiple recognized roles are assigned, the highest role wins. Users with
   no recognized role are denied, even if they belong to the directory.
   Existing GUI-managed Entra installations must configure these roles before
   upgrading; local sign-in stays available. Session roles are not permanent
   database grants; managed sign-in renews them from freshly verified Microsoft
   ID tokens during active use, with a hard maximum role age of 30 minutes. `Beacon.Operator` has the same application
   administration rights as a local Operator, including local user management
   and SSO configuration. Password changes and recovery for Microsoft identities
   remain in Microsoft. Keep a working local Operator for emergency access.
4. Save the tenant ID, application ID, and client-secret **Value** as a
   draft. Use **Test Microsoft sign-in** with the explicitly authorized
   identity and return to check the result. A test does not sign the local
   Operator out or grant access. Enable only after the saved draft passes.
5. For rotation, save and test a replacement before enabling it. An
   unsuccessful draft leaves the active configuration unchanged. Enabling
   an updated credential or disabling Microsoft sign-in ends existing
   GUI-configured Entra sessions, without ending local sessions. A local
   Operator can disable Microsoft sign-in even if Microsoft is unavailable.

### Managed Microsoft session renewal

The confidential Web application requests `openid profile offline_access` at
ordinary Microsoft sign-in. `offline_access` is the standard OpenID Connect
scope that permits renewal without asking the user to enter credentials at each
30-minute boundary; it does not add Microsoft Graph API permissions. Tenant
consent and Conditional Access still apply. If consent is refused or Microsoft
returns no refresh token, use **Sign in without renewal** after a failed renewal
sign-in or the ordinary fixed session. The legacy host-managed integration is
unchanged. Existing managed sessions are not extended automatically: sign in
again to acquire a renewal credential.

Renewable sessions use the configured idle and maximum duration (30 minutes and
8 hours by default). At about 20 minutes since the last
verified ID token, a trusted, visible pointer/key/wheel event requests fresh
Microsoft authentication evidence. Read-only/background polls never renew. The
server will not authorize any API request using role evidence older than 30
minutes, nor beyond the token expiration, idle or absolute deadline. An OAuth
refresh access token alone is insufficient: Beacon requires a fresh signed ID
token from the same tenant, application and identity, with continuous subject,
object ID, timestamps and nonce when present. Role changes rotate local session
and CSRF cookies; ordinary renewals preserve the current view. An explicit role
removal ends that identity's sessions; Microsoft interaction/revocation errors
end the affected session. A transient provider outage does not end otherwise
valid role evidence early. Once role evidence expires, **Continue session**
can revalidate only while idle and absolute deadlines are still live; missing
or invalid evidence never grants access. Microsoft may require interactive
sign-in under tenant policy, MFA or consent. No refresh is possible after the
idle or maximum deadline. Settings activation changes revoke sessions immediately.

The refresh credential is stored only as authenticated AES-GCM ciphertext in its
server-side session row, using a domain-separated HKDF key from the installation
session secret, bound to the session, tenant, application, identity and activation.
Refresh requests are single-flight per session, rate-bounded, performed outside
transaction locks and cannot revive logged-out sessions. Returned replacement
refresh tokens replace the prior ciphertext; no refresh or access token is sent
to the browser or logged. The metadata cleanup service erases expired session
rows in bounded batches. Logout and activation changes delete these rows; never
copy them into a restored installation. Database dumps can include session rows. The
[online recovery helper](OPERATIONS.md#recover-on-an-isolated-host) clears
sessions and uses a new session secret. A cold snapshot can contain both
sessions and the original secret. Run the [cold restore transaction](OPERATIONS.md#verify-and-recover-into-a-new-project)
before serving traffic. Protect the backup as authentication material.

References: [Microsoft OIDC scopes](https://learn.microsoft.com/en-us/entra/identity-platform/scopes-oidc),
[refresh tokens](https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens),
[OIDC Core §12.2](https://openid.net/specs/openid-connect-core-1_0-errata2.html#RefreshTokenResponse),
[Microsoft session revocation](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access).

The private `entra_settings` volume holds the write-only credentials and the
active/draft state. Restrict its backups as credentials. Keep the prebuilt backup worker’s read-only mount. Do not share it with
unrelated services or delete the volume to work around an active tenant pin. Back up
the volume before a change and restore it only while the web service is
stopped; invalidate prior browser sessions when restoring authentication
state. Use one web replica with access to the private volume. Configure
proxies to exclude callback query strings from their access logs.

For an isolated installation-managed Entra test, use the
[optional Compose overlay](COMPOSE.md#isolated-entra-test).

### Legacy host-managed test user provisioning

Only installations explicitly configured with the legacy host-managed overlay
use this procedure; browser-managed sign-in uses app roles instead. For a
private evaluation, the host administrator can give one specific Entra
user Viewer access to Beacon's default workspace. Run from the existing
Compose project directory. Verify the identity in **Entra ID → Users** and
use that user's Object ID (not the app registration ID). This example does
not change an existing grant or grant MSP-wide access.

```sh
WORKSPACE_ID=$(docker compose exec -T web python -c   'import json; print(json.load(open("/run/beacon/config/service.json"))["BEACON_RUNTIME_TENANT_ID"])')
ENTRA_USER_ID='<user-object-id>'

docker compose exec -T db psql -U beacon_owner -d beacon   -v ON_ERROR_STOP=1 -v workspace="$WORKSPACE_ID" -v identity="$ENTRA_USER_ID" <<'SQL'
INSERT INTO principal_grants (tenant_id, principal_id, role)
VALUES (:'workspace'::uuid, :'identity'::uuid, 'viewer')
ON CONFLICT (tenant_id, principal_id) DO NOTHING;
SELECT role FROM principal_grants
WHERE tenant_id = :'workspace'::uuid AND principal_id = :'identity'::uuid;
SQL
```

If the role already exists, review it before proceeding; do not overwrite
an existing grant blindly. Sign in through the host-managed overlay with that user. A Viewer
can only access the authorized workspace; grants for additional customers
and elevated roles must be deliberately provisioned by an administrator.
Keep the local Operator for administration. This host-side procedure is not
automatic role mapping and does not expose the database port.

### Emergency access with the Compose overlay

Use the local sign-in form and enter the existing bootstrap credentials
(`operator` by default). This works without contacting Microsoft, including
when discovery fails. The application still needs its normal configuration,
HTTPS and PostgreSQL. Log out before switching sign-in methods.

The overlay passes `BEACON_ENTRA_TEST_VIEWER_ID` to setup and web. The web service
pins that Object ID to the configured directory and Viewer workspace. It
also uses the installation’s `BEACON_OPERATOR_ID`, name and password hash. Both
the global and workspace Operator grants must still exist. Managed accounts,
additional configured operators and observers cannot sign in locally with
the overlay. Account management is unavailable in this mode. No fallback
account is created and missing grants are never repaired at login.

For an isolated outage drill, block Microsoft egress for the disposable web
service, open the sign-in page and verify local login, activity and logout.
Check the login and logout audit events. Restore connectivity and verify
the designated Viewer can sign in and cannot perform writes.

### 1. Register the application

1. In the intended Entra tenant, create an [app registration](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app).
   Choose **Single tenant only** (accounts in this organizational directory).
2. Under **Authentication**, add the **Web** platform. Register the exact
   external HTTPS origin plus `/auth/callback`. For example, if the origin
   is `https://beacon.example.test`, register
   `https://beacon.example.test/auth/callback`. Include the port if the
   browser URL uses a non-standard port. See [redirect URI requirements](https://learn.microsoft.com/en-us/entra/identity-platform/reply-url).
3. Copy the **Application (client) ID** and **Directory (tenant) ID**. Use
   [Certificates & secrets](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials)
   to create a short-lived client secret. Store the **Value**, not the Secret
   ID, in the deployment's secret manager. Do not paste it in chat, place it
   in source control, or put it on a command line.
4. Sign-in uses `openid profile`. No additional Microsoft Graph permission
   is needed just to sign in. Restrict access to the intended test users.

### 2. Configure the Beacon server

For manual OIDC deployments, not the **Single sign-on** screen or overlay:

Apply the current database migrations and use a non-owner application role
that passes the production database guard. Build the web frontend and serve
`beacon.web_app:create_app` under trusted HTTPS. Set these server-side
environment variables through the deployment configuration:

| Setting | Value |
| --- | --- |
| `BEACON_ENV` | `production` |
| `BEACON_AUTH_MODE` | `oidc` |
| `BEACON_ENABLE_PRODUCTION_API` | `1` |
| `BEACON_DATABASE_URL` | PostgreSQL connection for the non-owner application role |
| `BEACON_PUBLIC_ORIGIN` | The exact HTTPS origin the browser uses, without a trailing slash or path; localhost is not supported |
| `BEACON_ENTRA_TENANT_ID` | Directory (tenant) ID |
| `BEACON_ENTRA_CLIENT_ID` | Application (client) ID |
| `BEACON_ENTRA_CLIENT_SECRET` | Secret **Value**, injected securely |
| `BEACON_SESSION_KEY` | Separate randomly generated secret of at least 32 characters |

Do not enable development auth. Avoid logging callback query strings, which
contain short-lived authorization codes. Use a certificate trusted by the
client browser; a lab-only certificate is not a production trust setup.

### 3. Grant access and verify

- Find the test user's **Object ID** under **Entra ID → Users**. This is the
  user identity, not the app registration or enterprise application's Object
  ID. An authorized Beacon administrator must map that user ID to the
  intended workspace in `principal_grants`. Start with `viewer`. A successful
  Entra sign-in does not itself grant any workspace access. Automatic app-role
  or group mapping is not part of this test configuration.
- In the Compose overlay, open the test origin and choose **Sign in with
  Microsoft**. The server pins the workspace, so the browser does not need
  to send a workspace ID. For a manual deployment without a default workspace,
  use `/auth/login?customer_tenant_id=<Beacon workspace UUID>`. The UUID
  is the Beacon workspace, not the Entra directory.
- Confirm that the authorized account returns to Beacon with the intended
  access. Verify an ungranted identity is denied and **Log out** ends the
  Beacon session. The Microsoft browser session may remain signed in.
- Remove temporary test credentials and shut down the isolated test instance
  when finished. Do not treat successful lab sign-in as approval to switch a
  production installation. See [issue #8](https://github.com/Nilleftw/beacon/issues/8)
  for remaining authorization and production deployment work.

## Entra security requirements

- Use a tenant-specific v2.0 discovery document and compare the ID token issuer exactly with its issuer. Validate audience, signature, expiry, state and nonce. Microsoft documents the tenant-specific metadata and issuer formats: [OIDC protocol](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc), [token validation](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens).
- Use authorization code with PKCE S256 and a server-side session, secure HttpOnly SameSite cookie and CSRF protection for writes. Microsoft documents authorization code and nonce requirements: [authorization code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow). Authlib documents Starlette/FastAPI integration and PKCE S256: [Authlib web clients](https://docs.authlib.org/en/stable/oauth2/client/web/index.html).
- Prefer app roles when the tenant can configure them. If groups are used, a token may omit the groups claim on overage. Do not grant access from absent or incomplete groups, and do not follow a token-provided claim-source URL: [Microsoft group overage](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference), [app roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps).
- The Entra v2 `preferred_username` from a verified ID token is optional display data in the authenticated, server-side session. `/auth/session` returns it after validating the customer grant. The display value expires with the session. Sign in again to receive it in a session created before migration `0025_entra_session_username`. [Microsoft ID token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference)

A live single-tenant lab verified sign-in with a Viewer grant and Beacon logout. Synthetic HTTP and PostgreSQL tests also cover grant denial, OAuth state replay rejection and CSRF-protected logout. Live denial for an ungranted identity and production deployment verification remain outstanding.

## Unblock or remove a local account

An Operator can unblock a blocked managed local account in **Settings →
Users & roles**. This permits a fresh sign-in and preserves any existing
one-time-password deadline. No previous session or pending password
recovery link becomes valid again.

Removing a managed local account is permanent. Confirm the exact
username. Its password and recovery material are discarded, local
sessions end, and the account disappears from the management list.
The original username and identity remain reserved so existing notes
and audit events keep the right attribution. Neither change affects
Entra accounts or the protected configured accounts. An Operator cannot
block or remove their own account.

The migration can roll back before the first removal. After a removal it
refuses rollback to code that cannot enforce the tombstone. Keep a
verified backup before enabling account management on the new revision.

## Verified local password recovery: release gates

Recovery delivery is inactive until a relay is configured. Both Compose variants
support recovery with a matching image. The default `auto` mode uses an explicitly
enabled GUI relay and the installation’s configured HTTPS origin. Older prebuilt
versions may lack the recovery services and dedicated secret volumes. It applies to eligible managed local
accounts. Entra identities use Microsoft for credential recovery. A
configuration-backed bootstrap Operator is not eligible until the offline
cutover below has been performed.

### Managed account boundary

An Operator cannot obtain a password or reset link for an existing account
with a verified recovery email. Without a verified address, the existing audited
one-time password fallback remains available. The bootstrap Operator emergency
recovery procedure is separate. New local accounts can receive a
[secure email invitation](account-invitations.md) or an initial one-time setup
password. An invitation leaves the account inaccessible until the recipient
sets a password and verifies the intended mailbox.

Recovery addresses are separate from usernames. An authenticated managed
local account with its current permanent password can start enrollment.
The address remains unverified until the same authenticated identity
confirms possession of an issued link. Only a verified address is eligible
for the signed-out reset request. One live challenge of each purpose is
allowed per account and credential version, and challenge lifetime is 15
minutes. A password change invalidates outstanding challenges. Switching the
verified address invalidates previous reset challenges.

Random single-use links are derived only from a configured HTTPS origin. A
link's token is in the fragment, not a server request path. The database
stores the token digest and expiry, never the clear link. Redemption locks
the managed account before consuming the challenge, rotates the password,
and revokes only local sessions for that identity in one transaction. It
does not sign in the user or modify privileges or a blocked account. Audit
events contain identifiers and action names only, never email or tokens.

### Delivery and HTTP must ship together

The staged reset-mail worker mints its link just before sending from an
expiry-bounded, typed job. Each queue entry stores only the account identity,
credential/address revision and queue state; it contains no address, token,
subject or body. The narrow claim/finish functions are revoked from PUBLIC,
and the worker role needs no direct access to account, address, queue, or
session tables. A duplicate request does not replace active work. A verified
address change before claim cancels the queued send; a change after claim
invalidates the link even if SMTP is already in progress. This worker never
replays a recovery message after a lost reply, expired lease or explicit
rejection. A later request is a separate user action, not an automatic retry.

The separate enrollment job is bound to the initiating managed local session.
It requires the current password and an active local session both when queued
and again before the worker mints its link. Confirmation uses the mailed,
account-bound proof and does not require the original session. A later proposal invalidates an earlier link without
changing the existing verified address until the new proof succeeds. The
private enrollment job holds the unverified address only while pending
(two-minute validity) and clears it on claim or cancellation. The active
challenge holds that proposed address until confirmation, supersession, or
expiry (15 minutes). Expired proposals/challenges are cleared in bounded
worker maintenance. Database backups and WAL may retain older values.

The delivery worker uses a dedicated execute-only role and
requires active SMTP configuration and the canonical HTTPS origin. In auto mode
its relay is the GUI-configured relay. The Operator managing this relay is trusted
with mail delivery; use the explicit host-managed mode to separate that trust. The web service depends on a recent heartbeat from that
origin's worker and returns unavailable if it stops, changes origin, or
lacks the required database grant. The heartbeat is readiness for queued
work, not a guarantee of accepted mail. A separate cleanup process uses
its own execute-only role and internal database network without SMTP
credentials. Do not copy plaintext links into logs, traces, audit events
or the SMTP diagnostic queue.

The signed-out request writes the same short-lived private digest intake
for every admitted request; a separate worker resolves identity later.
A missing, blocked or unverified account receives the same response as
a valid account. Throttling also returns that response. Database-fixed
ten-minute windows limit account, network and installation-wide work
across web processes. The table uses fixed-size pseudonymous buckets;
collisions can share a budget. A reverse proxy's users may share its
network budget. Compose disables forwarding headers, and no caller
can replace its socket IP via a header. Non-Compose launchers must not
enable this feature unless they provide the same socket-peer guarantee.

Enrollment requires a live eligible local session, CSRF and exact configured
origin. Confirmation and password redemption use an account-bound, one-use
proof in a same-origin JSON POST, does not accept a token in the URL or sign the user
in, and never requires a visit to a GET endpoint to change state. Compose
does not log access URLs while the feature is enabled. The frontend removes
the link fragment as soon as it is read, holds the token only in memory,
and uses a no-referrer policy. Do not collect request bodies in proxy/access
logs.

When the matching recovery worker is ready, eligible local users can choose
**Account > Recovery email**, enter their current password, and verify
the address on any device. **Forgot password?** is visible on the local sign-in form and explains when
recovery is unavailable. The Account menu likewise exposes Recovery email for
local users and explains when enrollment is unavailable. The response never reveals
whether a username exists or has a verified address. Open a reset link on any device, set a new password, and then sign in normally. Recovery
does not act as a Microsoft sign-in or password reset.

Active managed local accounts can also change their own password using
**Account > Change password**, without SMTP or email enrollment. This requires
the current password and the existing CSRF-protected local session; other local
sessions are revoked and the current session is rotated.

Operators can suggest an initial recovery email when creating or editing a local
account. The owner must verify it before it can receive reset links. An Operator
cannot replace a verified recovery address. For an account with a verified address,
**Reset password** requests a mailed link without disclosing it. For accounts
without one, this action issues an audited temporary password and revokes existing
local sessions. The user must change it at the next login. An Operator who sees
a temporary password can use it, so distribute it securely and only to the owner.
An outstanding invitation cannot be replaced with a temporary password: resend
or revoke the invitation using its own controls.

### Protected bootstrap Operator cutover prerequisite

Fresh prebuilt installations with migration 0069 create an active database
credential during owner setup. They have no legacy password to migrate.
The initializer stores an inert marker in the web configuration. A separate
web secret authorizes the scoped change function, and PostgreSQL stores its
digest. The app role retains read-only table access. A generated password can
only finish first-login setup. Later changes require the matching live local
session, CSRF token, allowed origin and current password. Both paths audit
the change and invalidate other local sessions and outstanding recovery proofs.
The offline steps below apply to older configuration-backed installations.
Use the matching prebuilt Compose files after cutover to enable self-service.

The designated bootstrap Operator is not a managed account. Older installations
require credential cutover and verified address enrollment for recovery. Cutover is an
owner-operated offline action, not a way to recover an existing
password or to bypass Entra. The web service cannot perform cutover.

- **Preflight offline.** Use the database owner, not the web or mail role.
  Stop all application replicas and verify no old image or alternate
  deployment can still accept traffic. Verify a restorable protected backup
  of the database and canonical auth configuration in a separate offline
  environment. Record that backup reference. The current Operator password
  must match the exact configured hash, and the Operator must still have
  the required grant for the exact configured workspace. Use a distinct
  new password. Do not copy passwords, the usable hash, backup contents
  or config files into diagnostics or support conversations.
- **Prepare, then replace projections.** Preparation writes a durable
  `PENDING` binding to the exact principal, workspace, name and auth mode,
  stores only the new password hash, and revokes that identity's local
  sessions. In this state the new application refuses bootstrap sign-in,
  including if it sees the old configuration or only a partially replaced
  projection. Keep every old process stopped. The trusted host adapter must
  then replace the now-retired configured hash with the inert, valid
  legacy-format marker and enable the database credential flag. For a
  source stack the configured source is the protected Compose `.env`
  `BEACON_OPERATOR_HASH`; for a prebuilt stack it is the protected bootstrap
  installation record and the generated web service projection. The
  separate `BEACON_BOOTSTRAP_DATABASE_CREDENTIAL` flag lives in the stack
  environment. The marker is not a credential and neither the old nor
  the new password matches it. Use the same protected, canonical Compose
  configuration for each phase; don't rewrite those files outside the
  cutover controller.
- **Activate and validate before traffic.** Activation accepts only the
  same binding, verified backup reference, credential-source flag and
  marker. This makes PostgreSQL the only usable password source. A stale
  mode, identity, workspace, flag or hash stops normal bootstrap auth and
  fails the protected startup check. Validate the new password and the
  retired-password rejection after restart. In hybrid mode verify that
  Entra and the designated local fallback keep their separate roles.
  No email worker or web route can edit the binding or Compose files.
- **Failure and restore.** Leave a half-completed cutover offline; do not
  try older images with the original config. The schema downgrade refuses
  once any binding exists, including `PENDING`. With the canonical marker
  an older binary cannot use the retired password. Restoring both the
  pre-cutover database and the old configuration is a separate offline
  restore, not an ordinary rollback; it can recreate the old auth state.
  Before exposing that restore, replace its credential with a new one
  and revoke the affected local sessions. Keep pre-cutover backups and
  historical config exports protected as credentials.

The staged host checks are bounded to one explicitly identified local,
non-Swarm Compose project on a cooperating single-node host. They reject
ambiguity rather than stopping services automatically: they inspect exact
project/file labels, require one stopped web replica and only the database
running, reject published database ports or unknown participants on the
internal database network, and verify `PENDING` and the backup/identity
binding from the observed database container's local socket. They cannot
discover external hosts or prevent a separate privileged administrator
from starting containers during the check. Keep an exclusive maintenance
window; the checks are not a distributed lock.

The trusted host CLI is `python -m tools.bootstrap_cutover`. Invoke it
from the installation's protected host checkout with a local Docker or
Podman context. Run `--help` for the required exact project, directory,
Compose files, layout, mode, backup reference and immutable local image
ID. It never starts or stops product services. You must hold the
maintenance window and stop every non-database service as a distinct
operator action. A filesystem unable to enforce private POSIX
permissions, or a daemon context that cannot read the protected volumes,
is not a supported cutover host. Do not loosen permissions to proceed.

1. With only the database running, take a fresh, protected custom-format
   PostgreSQL archive from this exact installation and retain the full
   installation backup separately. Supply that same archive and backup
   UUID on both phases. The CLI checks its content digest and actually
   restores it inside an isolated, no-network temporary PostgreSQL
   container from the observed database's local image. This checks the
   pre-cutover workspace and Operator, not whether all production role
   grants, replica configuration or other installation files can be
   restored. The disposable verifier does not enable host ports or mount
   installation volumes. Archives outside the documented resource
   bounds fail closed.
2. Run `prepare` with the explicit offline maintenance flag. The locked
   CLI privately prompts for the current and new password in a terminal.
   No credential is an argument, environment setting, or console
   output. A pinned private owner helper receives the inputs over stdin,
   commits the pending binding, and exits. Protected projections are
   replaced atomically one at a time; the durable pending state blocks
   access on interruption. Repeat `prepare` with the same archive,
   backup reference, image, layout and exact project to resume; do not
   silently replace the protected project receipt or original backup.
3. Recreate **only** the web container from the candidate image and
   updated projections, leaving it stopped. Verify the same exact
   Compose project, and run `activate` with the same flags and
   receipt. The CLI checks that the web container actually has a fresh
   identity and the immutable candidate image, verifies its stopped
   projection, then commits the active binding via the trusted owner
   helper. If output is interrupted after the commit, the same
   `activate` inputs verify the already-active result without rotating
   a password again. Keep the project offline until verification.
4. Start the new web service in the maintenance window and verify the
   new password, retired-password denial, and session separation. Apply
   the offline restore rules above if the credential binding cannot be
   validated. Do not start a retired container or restore a retired
   usable config to work around an interruption.

The CLI's per-project lock covers cooperating CLI processes on the
verified single-node daemon. It cannot stop a separate privileged daemon
administrator, alter off-host replicas, or provide a distributed lock.
The cutover must not be used when the scope or ownership is uncertain.
After cutover, the protected Operator remains ineligible until the
configured recovery mode and its dedicated worker heartbeat match the
canonical HTTPS origin. The exact active binding and inert configuration
marker are checked at enrollment and again on delivery and redemption.
Enrollment requires the active local session and its current password;
confirmation requires the mailed, unexpired, account-bound proof, not a browser session.
Signed-out requests use the same neutral response and abuse limits as
managed recovery. A reset changes only that database credential and
revokes only that identity's local sessions. Entra sessions and
configured emergency policy are unchanged. During an Entra outage a
working SMTP relay and access to the already verified mailbox are still
necessary to recover the separately migrated local credential.

## Feature permissions for local accounts

The existing Operator, Technician and Viewer presets retain their hierarchy
and effective privileges. Microsoft Entra application roles and the configured
bootstrap Operator are unchanged. Teams remain responsibility/display filters,
not security boundaries. A local account may instead use one or more custom
roles without a preset. Such a custom-only account has no implicit Viewer
access. Combining a custom role with Viewer preserves the Viewer baseline;
combining roles adds permissions, not restrictions. Previously existing custom
roles retain their legacy implicit Viewer read access on upgrade. This also
applies to the legacy `edit_devices` permission used by older integrations;
new roles use `devices_write` instead.

Use Settings → Users & roles → Create role to select Read and Write. Write
implies Read for that area; firmware and models also require device read for
installed counts and model uses. Report permissions require advisory read;
audit requires Settings read. A role change is enforced on the next request,
including an already signed-in account; transaction-local write checks recheck
assigned roles. Revocation does not require the user to log out. An open page
may still show already-loaded content, but new protected requests are denied.

| Feature | Read | Write / additional capability |
| --- | --- | --- |
| Overview | Dashboard and supporting advisory summaries | None |
| Advisories | Advisory list/details, findings, work history and My work | Status, workflow changes and assignment |
| Customers/sites | Customer/site directory, active counts and related device records | Customer/site create, edit, team assignment, reversible lifecycle |
| Devices | Inventory, linked site/customer labels, model/firmware lookup | Create, edit, firmware/model observation, team assignment, single-customer import |
| Firmware | Catalog and installed device counts (includes device read) | Source changes remain Operator-only |
| Models | Catalog and linked-device use (includes device read) | New model and unlinked-name operations; linked correction/replacement/removal remain Operator-only |
| Settings | Non-secret source, SMTP and system status, Region preferences | User/role/team administration, source configuration, SMTP/SSO configuration and maintenance operations remain Operator-only |
| Audit | Audit history (includes Settings read) | None |
| Reports and export | Explicit additional permission permits advisory report generation/CSV and enables UI report/export controls | No resource mutation |
| Device decommission/restore | Explicit additional permission also includes device read | Reversible per-device decommission/restore; permanent removal remains Operator-only |

Operational context is shared where a permitted screen needs it: advisory and
inventory views can retrieve workspace/site/team labels and the minimal directory
projection without finding impacts; Customers includes its own site-device
records. Overview can retrieve the same advisory-list/aggregate data it shows.
No role can prevent a person from copying data they may legitimately read;
export policy governs Beacon's export/report functions, not copying visible text.
New restricted role endpoints deny by default until the resource/action policy
in `beacon/feature_permissions.py` explicitly lists them. Existing preset
permissions and all tenant/object checks remain in force. Multi-customer import
requires both device and customer write; mixed device batch actions, privileged
administration and linked model corrections remain delegated only to the existing
presets supported by those workflows. Do not assign Operator just to work around
a missing custom capability; review and implement the specific grant instead.

### Programmatic API access

The automation credential-management UI is deferred to v0.1.7. The following describes the retained implementation, not a workflow available in v0.1.6.

Operators can grant or revoke the independent **API access** account flag via
the local account's Actions menu. This is audited and ordinary accounts default
to off; the configured administrator and existing managed Operators retain
access on migration. It neither grants feature Read/Write nor changes ordinary
browser session requests, which remain authenticated and CSRF-protected.
Mature managed local accounts with this capability may create finite,
individually scoped tokens in **Account → API tokens**. The protected configured
bootstrap/emergency identities and Microsoft Entra identities cannot issue
persistent tokens. Use a dedicated managed local account for an automation,
assign only the required feature grants, enable API access, sign in once through
the ordinary browser flow and copy its token. An Operator can inspect metadata
and revoke any managed account's tokens, but cannot create or reveal a token on
its behalf.

Tokens are independent of browser sessions. Every bearer request must match an
explicit route and method, the token's scope and the account's live grants.
See [Programmatic API](API.md) for the endpoint and scope contract. Disabling
API access, blocking/removing an account, password changes or resetting its
password revoke outstanding tokens permanently; reenabling access does not
reactivate old tokens. Role changes limit effective token scopes immediately.
Token material is displayed once, only a SHA-256 digest is stored, and supported
online backup/restore discards token records. Cold host restore quarantines and
revokes restored bearer credentials before serving traffic, so revoked tokens
cannot be resurrected. Issue fresh tokens after recovery.

## Local password screening

New local passwords must contain 16–1024 characters. There are no upper/lower
case, digit, or symbol composition requirements. Beacon checks each complete
candidate against a bundled offline blocklist, including common previously
exposed passwords. Case folding is used only for screening; the original
candidate is passed unchanged to the existing storage and verification hash.
Beacon also rejects exact, predictable variations of its product and role names
(`Beacon`, `operator`, `administrator`, `password`, `changeme`), the
actual account name, and configured origin host labels where available:
case/separator variants, short numeric prefixes/suffixes, repeated terms and
pairs of these terms. It does not reject arbitrary passphrases containing them.

These checks run after authorization or proof of a valid temporary/reset
credential, but before storing a new password or consuming a reset token.
Existing passwords and normal sign-in are unaffected. Generated one-time
credentials use a cryptographically secure random generator, retain their
existing expiry and require replacement. Password rejection keeps a valid reset
proof usable until its normal expiry and returns a specific field-level error.
A missing or corrupt blocklist prevents establishing new passwords; recover an
intact image instead of disabling screening.

### Local blocklist provenance

The list is based on the password-only frequency-ranked SecLists
[`xato-net-10-million-passwords-1000000.txt`](https://github.com/danielmiessler/SecLists/blob/c205c36a445bff37f8e58a9ec829105cd4975c58/Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt)
at commit `c205c36a445bff37f8e58a9ec829105cd4975c58`, SHA-256
`424a3e03a17df0a2bc2b3ca749d81b04e79d59cb7aeec8876a5a3f308d0caf51`.
Mark Burnett released the underlying 2015 research dataset into the public
domain ([original publication](https://medium.com/xato-security/today-i-am-releasing-ten-million-passwords-b6278bbe7495)).
SecLists is MIT-licensed ([license](https://github.com/danielmiessler/SecLists/blob/c205c36a445bff37f8e58a9ec829105cd4975c58/LICENSE));
its copyright and license are reproduced in NOTICE. Beacon includes no
usernames, account associations or plaintext passwords from that dataset.

To reproduce the included set, decode the downloaded list as UTF-8 by LF
separated line, keep nonblank values of 16–1024 Unicode characters, casefold
each full value and compute its SHA-256 UTF-8 digest. Deduplicate and sort the
digests, encode as a JSON list (one two-space-indented quoted digest per line),
and verify count 6,588 and file SHA-256
`78aec225efe64a413312570d42a447e9b142256cbe96d9f99cbc2e41eaa2235d`.
The digest set is not an authentication hash database. Review provenance,
licensing, eligibility count and hash when updating it; do not download raw
password pairs or add any customer or installation passwords.

This addresses the local common-password screening requirements in
[NIST SP 800-63B-4 §3.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/)
and [OWASP ASVS 5.0 §6.2.4](https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x15-V6-Authentication.md).
It does not represent every compromised password or a full ASVS certification.

The [Pwned Passwords range API](https://haveibeenpwned.com/API/v3#PwnedPasswords)
was evaluated. It uses a truncated (20-bit) SHA-1 lookup prefix and padded TLS
responses without sending a full password/hash; the provider still observes
the prefix and request timing. Beacon intentionally does not implement external
screening in this release: the web service has no integration egress and
password establishment/recovery remains offline-capable. No external service
receives password data, request prefixes or account identifiers. Future opt-in
screening would have to preserve that network boundary, send only a single
padded lookup after submit, use bounded timeouts and explicitly report an
unavailable lookup rather than pretending it succeeded. Normal sign-in must
never depend on a remote service.

### Local authentication failure audit

The installation's configured workspace records rejected, valid-format local
sign-in requests (including rate-denied requests) for global Operators only.
The actor is **Not signed in**: attempted usernames, passwords, tokens,
addresses and IPs are not stored. Up to four individual rejection events and
one **Additional sign-in failures** marker are recorded per database minute
across all web workers. The marker is not an exact count. Concurrent attempts
can be coalesced by the nonblocking audit lock; admission limits and the generic
login response are unchanged. Malformed requests and password-change requests
are not included. Failed Microsoft identity-provider authentication is covered
by the IdP's own audit and is not reported as a verified Beacon event.

See [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).
