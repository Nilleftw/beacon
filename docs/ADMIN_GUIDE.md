# Getting started with Beacon

This guide is for the person configuring an installation. For installation,
updates and backups, use the [Docker Compose guide](COMPOSE.md). For daily
technician work, open **Help** in Beacon. The active workspace guide opens
first. General, Network & Security, Servers and About are available in English and Swedish.
Open **Help → About** to identify the installed application version, project repository
and bundled notices. **Copy version information** includes the exact recorded build revision.
This page does not contact GitHub to check for updates.

These instructions describe the current source revision. Check the
[deployment compatibility notes](COMPOSE.md#prebuilt-docker-install)
before enabling optional services on a prebuilt image. Settings shown in the
interface are not proof that the corresponding service is installed.

## 1. First sign-in and source status

1. For a fresh prebuilt install with a generated password, follow the
   [private host retrieval steps](COMPOSE.md#prebuilt-docker-install).
   Open the trusted HTTPS address and sign in as `operator`. Replace a
   generated password before continuing. Keep this account available for emergencies, including
   when Microsoft sign-in is enabled.
2. Open **Settings → System status**. Check the running version, source attempts
   and assessment jobs. Use the Sync history source filter to see recorded attempts for an individual feed. Fortinet and Cisco public advisory sync starts in
   online Compose installations; the initial history may take time. The advisory source table groups feed and history coverage per vendor. Expand a vendor for the recorded coverage window and queue details. A progressing queue shows Syncing, not Degraded. Cisco shares one queue for new and historical documents; Fortinet tracks history separately.
3. Open **Settings → Sources**. In **Vendors**, enable or pause each of the nine supported vendors. Microsoft is off by default. Palo Alto Networks, Juniper, Ubiquiti, MikroTik, HPE Aruba and Netgate default to off. The first four share a verified CVE Git cache and incremental updates; HPE Aruba and Netgate use direct authoritative advisories; pausing retains imported evidence and work. See [module operation and storage](VENDOR_MODULES.md). This page also manages CISA KEV enrichment, the optional
   Cisco Software Checker. Expand each vendor and choose monitored products; available verified catalogs synchronize automatically for selected products of enabled vendors. Products without verified catalogs still have advisory coverage. System status shows source progress and catalog status. See [supported sources](SOURCES.md) and
   [catalog coverage](fortios-release-catalog.md).
4. Create teams under **Settings → Teams**. In **Settings → Users & roles**, open a user's row menu and choose **Assign team**. Microsoft identities appear after their first verified sign-in; their application roles remain managed in Entra ID. Choose **Unassigned** to remove membership. In **Teams**, select the user count to see members.
   To create a local account, use **Create account** and choose the existing one-time password or [Invite by email](account-invitations.md) when SMTP is configured.
   The **Roles** table lists built-in role summaries and the custom roles already available for local-account assignment. Use **Create role** in its toolbar to add a custom role, then **Assign roles** from a local account's row menu. Role editing and deletion are not part of this interface.
   Assign customer responsibility as needed. Devices inherit customer responsibility unless manually overridden. Team membership is responsibility metadata; teams are work filters, not permissions.

## 2. Add customers and devices

For the Servers work area, see the [Windows Server guide](WINDOWS_SERVER.md) for source setup,
CSV fields, supported builds and assessment limits.

Create a customer from **Customers → New customer**, then create a site in
its customer detail page. Devices can be added from that site's Devices view.

For spreadsheet or CMDB imports (configuration management database):

1. Open **Inventory → Import & export → Import devices**, or **Customers →
   Import CSV**. Download the matching template from the import screen.
   Use the **CSV template with Customer ID** for several customers; the
   single-customer template imports into the account's default customer.
   The available templates depend on the account's permissions.
2. Fill the template with the observed device information. Keep customer
   identifiers, site IDs, vendor, software family, model and installed
   firmware distinct. Use a valid customer ID or customer CMDB ID; a name
   is needed for new customers. Do not invent missing firmware or models.
   In **Inventory → Models**, choose **Installed devices → In use** to show
   models with active devices. Device counts and replacement checks still include
   decommissioned devices.
3. Save as UTF-8 CSV using the downloaded headers (directory import also
   accepts supported tab-separated CMDB exports). Up to 500 nonblank rows
   and 1,000,000 bytes. Empty lines are ignored. Choose the file and select **Preview CSV**. Nothing is
   written at the preview stage.
4. Review customer matches, approve proposed new customers/sites and use
   **Edit device fields** when a row needs correction. Confirm the
   normalized values. Existing devices are skipped by default. Select
   **Update existing device** only if you intend to change the model or
   installed firmware of the matching device; its identity, history and
   existing assignments are preserved.
5. Apply the approved changes. In the directory import, rows with errors
   are skipped; review them before importing again. The single-customer
   import requires a valid preview before committing. Check **Inventory →
   Devices** and the assessment jobs in **Settings → System status**.
   A successful import queues evaluation; a pending assessment is not
   evidence that a device is unaffected.

To transfer recorded active device inventory, use **Inventory → Import & export →
Export devices**. This produces the import CSV with raw software fields and
customer/site references, independent of visible columns. The file contains a
source customer ID for customers without a code or CMDB ID; that identifier
is used to group their rows, not as a new CMDB ID. Approve new destinations or
explicitly link them to existing customers. Use filters to export at most 500
devices per file. **Export visible columns** is a human-readable report and
cannot be imported directly. Previously exported report CSVs must be completed
using the current import template; missing product and customer references
cannot safely be reconstructed automatically.

Neither CSV is a full database backup or preserves workflow history, accounts,
team assignments, or decommissioned status.

## 3. Configure Microsoft Entra ID single sign-on (SSO)

The browser configuration requires a compatible deployment with an external
trusted non-loopback HTTPS origin and a writable Entra settings volume. Use the
local Operator for initial setup at the configured origin. Once enabled, a Microsoft
account with `Beacon.Operator` can also manage application settings. If using a reverse proxy, configure the [exact
browser-facing origin](COMPOSE.md#local-sign-in-behind-a-reverse-proxy) first.
See the [authentication guide](AUTH.md#configure-single-sign-on-in-beacon)
for deployment requirements, identity grants and setup details.

1. Open **Settings → Single sign-on** and copy the **Redirect URI**.
2. In [Microsoft Entra](https://entra.microsoft.com/), register a Web app
   for accounts in your organization's directory only (single tenant).
   Paste the exact redirect URI in the app's Authentication settings.
3. Copy the Directory (tenant) ID and Application (client) ID. Create a
   client secret and copy its **Value**, not the Secret ID.
4. Require user assignment in the Enterprise application. Create and assign
   the [Beacon application roles](AUTH.md#configure-single-sign-on-in-beacon)
   in Microsoft Entra. Assign your administrator `Beacon.Operator` and use
   `Beacon.Viewer` for read-only accounts; users without a recognized
   application role are denied. No SQL or CLI access is required.
5. Enter the IDs and secret in Beacon and select **Save draft**. Select
   **Test Microsoft sign-in**, complete the sign-in in the new tab, then
   return and choose **Check test result**. Enable only when the draft passes,
   by turning on **Microsoft sign-in** (or selecting **Apply tested draft** if it is already active).
6. Confirm authorized and unauthorized users have the intended access, then
   verify local sign-in still works. Do not disable your emergency local
   Operator account.

If the setup screen is unavailable, the deployment may need configuration
or a compatible image; do not bypass the authorization or trusted-origin
requirements. Do not put secret values in Git, chat or screenshots.

### Protect local passwords

Open **Settings > Security** as an Operator. By default five failures start
a 60-second wait. Each further failure doubles it up to 15 minutes. Microsoft
sign-in stays independent. Verify a recovery email before relying on emergency
access. At 100 consecutive failures the password must be replaced. See
[limits and host recovery](AUTH.md#local-sign-in-throttling).

## 4. Configure SMTP email delivery

The SMTP diagnostic worker starts automatically in a normal installation.
If unavailable, check the [deployment and offline settings](COMPOSE.md#optional-smtp-relay).

1. Open **Settings → SMTP** as Operator and set **SMTP delivery** to On.
2. Enter the SMTP server hostname, encryption, port and From address.
   Use STARTTLS (usually port 587) or implicit TLS (usually port 465).
   Use the port specified by your relay and a sender address it accepts.
   The connection must have a valid trusted TLS certificate.
3. If authentication is required, enter the username and password or SMTP
   token provided by the mail service. For token-based providers use the
   SMTP token rather than your account password. Otherwise leave the
   credentials blank.
4. Select **Save SMTP settings**. Saving does not send an email. To verify
   the connection, enter an address you control under **Send a test email**
   and select **Send test email**. Check the receiving inbox; relay
   acceptance is not confirmation of delivery.
5. For a credential rotation, enter the new token and save, then test. Leaving
   the field blank retains the saved credential only when relay server, port,
   encryption and username are unchanged.

The SMTP configuration also enables local-account recovery by default.
Use the configured Beacon HTTPS address to enroll a recovery email. A host
administrator can disable recovery or pin a separate recovery relay.
Users must verify a recovery email while signed in before using Forgot
password. Beacon does not let an Operator set another user’s password or
read their reset link. An Operator who controls the SMTP relay is trusted
with mail delivery; use a host-managed recovery relay if this trust is inappropriate.
See [password recovery setup](COMPOSE.md#optional-local-account-recovery).
Reports are not automatically emailed by enabling the SMTP test worker. The [advisory reports guide](REPORTS.md) explains the internal and customer-facing previews and Excel export.

Optional [vulnerability notifications](vulnerability-notifications.md) are disabled by default.
Configure them per customer under Settings → Notifications → Recipients. Separate external contacts can confirm
consent without a Beacon account and unsubscribe without signing in.
Personal preferences in **Settings → Notifications → My notifications** subscribe to newly
published advisories with confirmed matches; these are distinct from customer
priority alerts. See the [notification guide](vulnerability-notifications.md#personal-advisory-subscriptions)
for verified-email requirements, eligible local and managed Microsoft account types,
and the explicit Beacon offboarding step required for Microsoft advisory mail.

## 5. Operate and maintain the installation

Any signed-in user can open **Settings → Region settings** to choose a
display time zone, date format and 12- or 24-hour clock. Defaults are the
browser's time zone, ISO date order and a 24-hour clock. The settings are
saved in this browser, not to the account, and do not change stored timestamps.
Custom audit date ranges use calendar days in the selected time zone. Vendor calendar
dates do not move to a different day when you change time zone.

Use **Overview**, **Advisories** and **My work** for security work. In **My work**,
**Last change** shows the newest recorded status or assignment event from
**Work history**, not an automated assessment.
Overview and Advisories check for updated assessment counts every minute
while the tab is visible and when you return to it. While you are reading
or working in the table, choose **Show updated results** in the table toolbar
to apply pending changes. On an empty Overview, look beside the message
under **Priority advisories**.
A temporary refresh failure leaves the last successful counts visible.
They may be stale until the next successful check. If access is denied or
your session expires, Beacon clears the counts instead.

Use **Settings → System status** to check background jobs and
**Settings → Audit log** for recorded actions. On a matching prebuilt stack,
Operators can use [Settings → Maintenance](OPERATIONS.md#online-application-backup)
while users continue working. Choose Full Beacon or Database only, store the
passphrase separately and download once within ten minutes. Rehearse recovery
offline in a new project and review credentials before cutover.

Review the [network requirements](NETWORK.md) and verify the exact release
before using customer data. Follow [safe updates](COMPOSE.md#upgrades-and-backups).

If a vendor, product or workflow is missing, see [Contributing](../CONTRIBUTING.md#request-or-add-a-feature).


## Beacon updates

Operators can turn on **Check for new releases** in **Settings → Maintenance → Updates**.
Checks are off by default. When enabled, Beacon checks the official public GitHub
release API at most once per 24 hours using no account credentials, inventory,
installed version or installation identifiers. A newer stable release produces a
dismissible Overview notification with **How to update**. Dismissal is saved for
that account and release; a newer release may notify again. Updates retains
the last verified result and version-specific notes after dismissal. A failed
check does not affect normal use and an expired cached result does not trigger a
new notification. Beacon never downloads or installs an update automatically.

After a recorded upgrade, Operator accounts see a one-time confirmation; releases
explicitly marked as feature or major may show a What's new dialog instead of a
patch banner. The first observed version establishes a baseline; rollbacks are
not described as upgrades. These local confirmations still work offline.

The setting and dismissal state are stored in the private `release_notices`
volume, shared read-only only with the online backup worker. A full application
backup includes its state when present; during recovery it is held for host-admin
review, not automatically activated. Database-only backups do not transfer these
preferences. The current Compose files are required for persistent notices.
The offline overlay or `BEACON_RELEASE_CHECK_ENABLED=0` in the Compose environment
forces the check off without changing the saved preference; a host firewall can
also deny GitHub egress. See [Network requirements](NETWORK.md) and
[Existing installations](RELEASING.md#existing-installations).
