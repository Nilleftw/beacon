# Production firewall requirements

Scope: the prebuilt Docker Compose deployment in `deploy/compose` and the
source-built deployment in `compose.yaml` (`compose.deploy.yaml` is an alias). The development database
configuration in `compose.source.yaml` is not a production deployment. Open
only the flows for services you run. Neither deployment needs network access
to customer equipment for CSV inventory import.

## Inbound and internal traffic

| Source | Destination | Protocol | Required when |
| --- | --- | --- | --- |
| Authorized admin and technician networks or VPN | Beacon host private address | HTTPS TCP 19444 (prebuilt) or 8443 (source-built) by default, configurable via `BEACON_HTTPS_PORT` | Direct browser access. The default bind address is loopback. |
| Authorized user networks | Optional reverse proxy | HTTPS TCP 443 or the approved listener | A proxy is deployed separately; no proxy is part of the stack. |
| Optional reverse proxy | Beacon host private address | HTTPS TCP on the configured Beacon port | A proxy is used. Restrict backend access to the proxy and test authentication and origin handling. |
| `web`, `setup`, `evaluator`, `recovery-cleanup`, `fortinet`, `fortinet-history`, `cisco`, `kev`, `checker-plan`, `smtp`, `msrc`, `recovery-mail`, `cvelist`, `vendor-catalog` and prebuilt `backup`, `entra-sync`, `initial-password` and `recover` (last two host-admin only) | `db` on the internal Compose network | PostgreSQL TCP 5432 | Internal only. Do not publish this port. |

The web container listens on 8443 internally. The prebuilt initializer has
no network. The existing FortiOS catalog, Fortinet lifecycle and Checker API workers have no database network. The shared public vendor catalog uses only the restricted source database role; the CVE List importer has no egress. For a same-host proxy that can reach host loopback, retain the
loopback bind. For a remote proxy, bind one private IPv4 address and allow
only the proxy to reach it. Set [the local proxy origin](COMPOSE.md#local-sign-in-behind-a-reverse-proxy)
to the browser's exact HTTPS origin. Verify the upstream certificate against
the configured IP and trust chain. Setup generates a self-signed certificate
valid for 365 days on first use. Plan renewal before expiry and check the
certificate names before changing the bind address.

Host SSH, platform management and
monitoring interfaces are separate administrator policies. There is no
application requirement for inbound HTTP or direct device-management traffic.
The `database` network is internal and PostgreSQL has no published port in
either deployment. Verify host and upstream firewall rules against the actual
Docker port publication rather than treating a Compose network name as a
firewall policy. See [Networking in Compose](https://docs.docker.com/compose/how-tos/networking/).

## Steady-state egress

| Service | Destination FQDN | Protocol | Purpose |
| --- | --- | --- | --- |
| `fortinet` | `filestore.fortinet.com` | HTTPS TCP 443 | Fortinet PSIRT RSS at `/fortiguard/rss/ir.xml` and CSAF under `/fortiguard/psirt/` |
| `fortinet` | `fortiguard.fortinet.com` | HTTPS TCP 443 | Human-readable advisory summaries under `/psirt/` |
| `fortinet-history` | `fortiguard.fortinet.com` and `filestore.fortinet.com` | HTTPS TCP 443 | Paged PSIRT catalog and advisory pages under `/psirt`; vendor advisory documents under `/fortiguard/psirt/` and CVRF under `/psirt/cvrf/`. Reuses the Fortinet allowlist; independent of the RSS worker. |
| `cisco` | `www.cisco.com` | HTTPS TCP 443 | Public CSAF: `/.well-known/csaf/` including provider metadata, index, change list, JSON and checksum sidecars; ASA compatibility refresh also requests its official upgrade guide on this host |
| `kev` | `raw.githubusercontent.com` | HTTPS TCP 443 | CISA Known Exploited Vulnerabilities JSON at `/cisagov/kev-data/develop/known_exploited_vulnerabilities.json` |
| `fortios-catalog` | `docs.fortinet.com` | HTTPS TCP 443 | FortiOS release metadata and the optional additional Fortinet product catalogs. No image downloads. |
| `fortios-catalog` (optional Cisco ASA/FTD/ISE catalogs) | `www.cisco.com` | HTTPS TCP 443 | Public release and compatibility documentation. This rule applies to the catalog worker in addition to the Cisco advisory worker. |
| `fortinet-lifecycle` | `support.fortinet.com` (`/rss/Hardware.xml`, `/rss/Software.xml`) | HTTPS TCP 443 | Fortinet model and firmware-branch support dates |
| `vendor-catalog` (selected archive modules) | `api.github.com`, `github.com`, `release-assets.githubusercontent.com`, `objects.githubusercontent.com` | HTTPS TCP 443 | Official CVEProject/cvelistV5 release metadata, daily baseline and cumulative hourly deltas. The database-only `cvelist` worker does not need external access. |
| `vendor-catalog` (Palo Alto Networks) | `docs.paloaltonetworks.com`, `www.paloaltonetworks.com` | HTTPS TCP 443 | Public PAN-OS model, release and lifecycle metadata |
| `vendor-catalog` (Ubiquiti) | `www.ui.com`, `ui.com` | HTTPS TCP 443 | Public model and release catalog metadata only |
| `vendor-catalog` (Juniper) | `apps.juniper.net` | HTTPS TCP 443 | Public model and release compatibility matrix |
| `msrc` (optional sync) | `api.msrc.microsoft.com`, `learn.microsoft.com` | HTTPS TCP 443 | Windows Server CVRF advisory revisions and published monthly build/KB catalog; no inbound listening port |
| Docker host and container DNS forwarding | Approved DNS resolvers | UDP and TCP 53 | Name resolution |
| Docker host | Approved time service | UDP 123 for NTP, if used | Host time; containers inherit the host clock |

With local accounts, the web app, evaluator and database do not require
public Internet egress. Both online variants start Fortinet RSS, Cisco CSAF,
CISA KEV, FortiOS catalog, Fortinet lifecycle and Fortinet historical PSIRT
workers by default. The MSRC worker also starts in the online stack, but
automatic synchronization is disabled until an Operator enables it. The two shared archive/catalog workers start but do not access the Internet or index the archive unless an archive-backed vendor module is enabled. The
matching offline overlay keeps all these jobs out of a normal startup on a
fresh install and disables the Microsoft source controls. An offline overlay
is not a network deny rule and does not stop already running services by
itself; see the [Compose operational instructions](COMPOSE.md).

Optional services need separate egress rules even if the public feeds are
offline. Bridge masquerading can make containers appear as the Docker host at
the network firewall. Prefer service-specific restrictions where the host or
egress gateway supports them.

These are HTTPS destinations, not IP allowlists. Do not disable TLS validation
to make a feed work. Use direct egress unless the particular client is confirmed
to support your proxy; the FortiOS release-catalog fetcher intentionally does not
read proxy settings from the environment. If TLS inspection is required,
validate the managed trust chain in the actual image for every enabled source.

## Installation and updates only

| Client | Destination FQDN | Protocol | Use |
| --- | --- | --- | --- |
| Git client, if cloning the repository | `github.com` | HTTPS TCP 443 or SSH TCP 22, according to the selected method | Retrieve install files; not required by running containers |
| Docker engine | `ghcr.io` | HTTPS TCP 443 | Application registry and anonymous token endpoint |
| Docker engine | `pkg-containers.githubusercontent.com` | HTTPS TCP 443 | GitHub Packages layer delivery; verify on a cold pull |
| Docker engine | `registry-1.docker.io`, `auth.docker.io` | HTTPS TCP 443 | PostgreSQL image and registry authentication |
| Docker engine | `production.cloudfront.docker.com` | HTTPS TCP 443 | Observed redirect for a pinned PostgreSQL layer; confirm against the pinned image on release day |

For a **source build**, the builder also pulls Node and Python base images
from Docker Hub and needs HTTPS TCP 443 to `registry.npmjs.org` for pnpm
and web dependencies and `pypi.org` and `files.pythonhosted.org` for uv and
Python packages when using the default registries. Verify any mirrors and
redirects on a clean build. A local build does not require the private app
image from GHCR.

Enable registry egress during installation/updates or pre-stage the exact
images through an approved registry. The prebuilt installation does not need
package build traffic such as npm or PyPI. These routes are based on observed
and documented behavior, not a guarantee of all registry redirects. Record any
additional observed layer host on an isolated cold pull before approving it.

## Optional integrations

Optional Windows Server advisory sync uses HTTPS TCP 443 to `api.msrc.microsoft.com`
and `learn.microsoft.com` from the MSRC source worker only. No Microsoft Graph access
or access to managed Windows hosts is required. See [Windows Server](WINDOWS_SERVER.md).

| Integration | Destinations | Protocol | Notes |
| --- | --- | --- | --- |
| [Cisco Software Checker](CISCO_CHECKER.md) | `id.cisco.com`, `apix.cisco.com` | HTTPS TCP 443 | Optional authenticated firmware fix lookup. Public Cisco CSAF does not need it. |
| [SMTP relay](COMPOSE.md#optional-smtp-relay) | Configured relay only | TCP 587 (mandatory STARTTLS) or TCP 465 (implicit TLS), or the configured port | Optional egress from notification, diagnostic and account mail workers in both matched stacks. No incoming port. Readiness and internal recovery cleanup do not contact the relay. |
| [Microsoft Entra sign-in](AUTH.md#optional-microsoft-entra-sign-in) | `login.microsoftonline.com` | HTTPS TCP 443 | Server-side discovery, signing keys, code exchange and managed session renewal from `web`; the user's browser also needs access to Microsoft sign-in and the configured Beacon callback origin (both browser-managed and isolated overlay modes). No Microsoft Graph request is made by this configuration. |
| [Optional Microsoft advisory authorization](vulnerability-notifications.md#configure-automatic-authorization) | `login.microsoftonline.com`, `graph.microsoft.com` | HTTPS TCP 443 | Isolated `entra-sync` worker, only after an Operator tests or enables the separate read-only Graph configuration. Offline profile disables the worker. |
| CMDB | None for CSV import | None | A future live CMDB adapter must document its approved service hostname and ports independently. |

Both online stacks start `smtp` for diagnostics, notifications and verification
mail, and `recovery-mail` for account recovery, invitations and security notices.
In auto mode the latter uses the relay saved in Settings. A host-managed
recovery relay can differ. The offline overlay excludes both by default. Restrict each
worker to its actual relay and port. The always-on `recovery-cleanup`
service needs only the internal database.

Only the `checker` container needs these Cisco API rules. Allow
direct HTTPS POST to `id.cisco.com/oauth2/default/v1/token` and GET to
`apix.cisco.com/security/advisories/v2/OSType/{asa,ftd}` via approved DNS
and normal certificate validation. Redirects and environment proxies are
disabled. Redact authorization headers, token bodies and query strings in
network logs. The `checker-plan` container needs only internal database access.
Block both API hosts when lookups are off. These paths were checked with
mock responses, without live authentication.

To test Entra sign-in, allow the web service to reach the tenant-scoped
`/.well-known/openid-configuration` under `/v2.0`,
`/discovery/v2.0/keys` and `/oauth2/v2.0/token` paths on the host above.
The browser follows the tenant's `/oauth2/v2.0/authorize` flow and returns to
`<public-origin>/auth/callback` (`BEACON_ENTRA_PUBLIC_ORIGIN` for the isolated
overlay). The callback is a browser navigation,
not an inbound connection from Microsoft servers. Use the same HTTPS origin
(including the port, if non-default) in the app, the reverse proxy and the
registered redirect URI. Use trusted TLS for the user-facing origin, preserve
the correct host and scheme through any approved proxy, and test actual
sign-in without bypassing certificate errors. Browser-side sign-in may need
additional endpoints for the organization's Microsoft sign-in or MFA policies;
those are client network rules, not Beacon server egress. See Microsoft's
[OpenID Connect documentation](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc).
The shipped Entra overlay is for an isolated test. Neither that test nor
this matrix certifies production SSO.

## Release verification

Previous isolated tests verified private image access, the absence of a
published PostgreSQL port, and some live source discovery and import.
The prebuilt CI smoke test uses the offline override; it does not prove
live source sync. Do not treat these results as release evidence for a
different digest or deployment variant.

Before production, on a fresh isolated instance using the exact candidate
digest and a default-deny egress policy:

1. Cold-pull the exact app image and pinned database image, record actual registry
   redirects, then remove install-only rules. Verify the approved HTTPS listener and that
   there is no LAN listener for PostgreSQL.
2. Start the default online stack and record useful evidence for every enabled
   source, including at least one successful import for each advisory worker
   and a successful FortiOS catalog refresh. Record timestamp, image and
   source result, not credentials or customer data. A green run with zero
   attempted documents is not evidence that historical coverage was loaded.
3. Restart the same project and check that progress resumes from its volume.
   From a separate fresh project test the offline override and ensure no
   default feed or catalog worker starts.
4. If deploying optional integrations, verify only their documented egress
   works from the intended services. For Entra, check the browser callback,
   sign-in behind the actual proxy and rejection of an unassigned identity.
5. Confirm a destination absent from the policy is blocked. If anything fails,
   inspect the specific destination and cause; do not open unrestricted egress.

The exact release candidate's combined cold-pull and default-deny verification
is outstanding. The source-built and prebuilt variants are not interchangeable
evidence; record which deployment was exercised.
