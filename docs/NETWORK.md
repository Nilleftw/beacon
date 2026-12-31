# Production firewall requirements

Scope: the prebuilt Docker Compose deployment in `deploy/compose` and the
source-built deployment in `compose.yaml` (`compose.deploy.yaml` is an alias). The development database
configuration in `compose.source.yaml` is not a production deployment. Open
only the flows for services you run. Neither deployment needs network access
to customer equipment for CSV inventory import. The optional NetBox integration
contacts only the exact host-approved NetBox HTTPS origin for explicitly requested
operations; it never contacts the physical devices.

## Inbound and internal traffic

| Source | Destination | Protocol | Required when |
| --- | --- | --- | --- |
| Authorized user networks or VPN | Beacon host private address | HTTPS TCP 19444 (prebuilt) or 8443 (source-built) by default; TCP 443 or 1024–65535 as configured via `BEACON_HTTPS_PORT` | Direct browser access. Default bind is loopback; publish only the selected private address and port. |
| Authorized integration clients | Same Beacon HTTPS listener, or approved reverse proxy | Same configured HTTPS TCP listener as browser access | [Programmatic API](API.md) with scoped bearer tokens; no additional listener or callback port. |
| Authorized user networks | Optional reverse proxy | HTTPS TCP 443 or the approved listener | A proxy is deployed separately; no proxy is part of the stack. |
| Optional reverse proxy | Beacon host private address | HTTPS TCP on the configured Beacon port | A proxy is used. Restrict backend access to the proxy and test authentication and origin handling. |
| `web`, `setup`, `evaluator`, `recovery-cleanup`, `fortinet`, `fortinet-history`, `cisco`, `kev`, `checker-plan`, `smtp`, `msrc`, `recovery-mail`, `cvelist`, `vendor-catalog` and prebuilt `backup`, `entra-sync`, `initial-password` and `recover` (last two host-admin only) | `db` on the internal Compose network | PostgreSQL TCP 5432 | Internal only. Do not publish this port. |

The web container listens on HTTPS TCP 8443 internally even when the host
publishes TCP 443. Do not open both host ports unless separately required by
other approved services. A deployment-managed DNS certificate can use the
canonical `BEACON_PUBLIC_ORIGIN=https://beacon.example.test` with host port 443
and the matching [trusted HTTPS certificate configuration](COMPOSE.md#trusted-https-certificates).
On hosts that disallow low-numbered ports, use an approved high port. Client DNS
must resolve the configured public origin to the actual authorized listener.
The prebuilt initializer has no network. The existing FortiOS catalog, Fortinet lifecycle and Checker API workers have no database network. The shared public vendor catalog uses only the restricted source database role; the CVE List importer has no egress. For a same-host proxy that can reach host loopback, retain the
loopback bind. For a remote proxy, bind one private IPv4 address and allow
only the proxy to reach it. Set [the local proxy origin](COMPOSE.md#local-sign-in-behind-a-reverse-proxy)
to the browser's exact HTTPS origin. Verify the upstream certificate against
the DNS name or IP address configured in the proxy and its trust chain.
Without deployment-managed PEM files, setup generates a self-signed
certificate valid for 365 days on first use. Managed certificate and optional private CA
validation use local, read-only files in setup and web; there is no runtime
ACME, CA enrollment or automatic certificate renewal traffic. Host-managed CA
services and client-side trust/revocation requirements are separate policies.
The optional local CA file is not a blanket change to outbound source trust.
Plan renewal before expiry and check the certificate names and canonical origin
before changing the hostname, bind address or port.

API clients initiate requests to Beacon; issuing a token does not contact a
CMDB, external authentication service or managed devices. The separate optional
Operator-driven NetBox integration uses outbound HTTPS from `web`, not another
listener or an externally initiated callback. Require normal TLS
certificate validation from automation clients and redact bearer credentials
from proxy and network logs. Where a proxy is used, it must forward the
Authorization header unchanged for approved API requests; preserve the exact
HTTPS origin for browser login. API tokens do not grant access beyond their
scopes and the account’s live permissions.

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
| `cisco` | `www.cisco.com` | HTTPS TCP 443 | Public CSAF: `/.well-known/csaf/` including provider metadata, index, change list, JSON and checksum sidecars; selected ASA lifecycle/compatibility refresh also uses official documentation on this host |
| `cisco` | `documentation.meraki.com` | HTTPS TCP 443 | Fixed public Meraki end-of-life hardware listing for selected MX/Z/MR/MS; exact model support dates only, no firmware downloads |
| `kev` | `raw.githubusercontent.com` | HTTPS TCP 443 | CISA Known Exploited Vulnerabilities JSON at `/cisagov/kev-data/develop/known_exploited_vulnerabilities.json` |
| `fortios-catalog` | `docs.fortinet.com` | HTTPS TCP 443 | FortiOS release metadata and selected supported Fortinet product catalogs. No image downloads. |
| `fortios-catalog` (selected Cisco ASA/FTD/ISE/IOS/IOS XE products) | `www.cisco.com` | HTTPS TCP 443 | Public release and compatibility documentation, including reviewed classic IOS 15.2E and Catalyst 9200/9300/9500/9800 IOS XE 17.15 and 17.18 scopes. This rule applies to the catalog worker in addition to the Cisco advisory worker; no software downloads. |
| `fortios-catalog` (selected Meraki MX/Z/MR/MS products) | `documentation.meraki.com` | HTTPS TCP 443 | Fixed public firmware version restrictions and MR release matrix/changelog URLs. No Dashboard API, organisation credentials or firmware downloads. |
| `fortinet-lifecycle` | `support.fortinet.com` (`/rss/Hardware.xml`, `/rss/Software.xml`) | HTTPS TCP 443 | Fortinet model and firmware-branch support dates |
| `vendor-catalog` (enabled archive-backed modules) | `github.com` | HTTPS TCP 443 | Official `CVEProject/cvelistV5.git` HTTPS Git checks and incremental object fetches; redirects disabled. The database-only `cvelist` worker does not need external access. |
| `vendor-catalog` (Palo Alto Networks) | `docs.paloaltonetworks.com`, `www.paloaltonetworks.com` | HTTPS TCP 443 | Public PAN-OS model/compatibility, release and hardware/general software lifecycle metadata |
| `vendor-catalog` (Ubiquiti) | `www.ui.com`, `ui.com` | HTTPS TCP 443 | Public model and release catalog metadata only; hardware Vintage/Legacy source is separate |
| `vendor-catalog` (Ubiquiti hardware) | `help.ui.com` | HTTPS TCP 443 | Fixed public Help Center article JSON (Vintage/Legacy hardware status); no dates inferred |
| `vendor-catalog` (Juniper) | `apps.juniper.net` | HTTPS TCP 443 | Public model and release compatibility matrix |
| `vendor-catalog` (Juniper) | `support.juniper.net` | HTTPS TCP 443 | Fixed official software milestones for selected Junos editions and reviewed hardware series lifecycle pages; no SKU extrapolation |
| `vendor-catalog` (HPE Aruba) | `csaf.arubanetworking.hpe.com` | HTTPS TCP 443 | Official AOS-CX and AOS-Switch CSAF year indexes and bulletin documents; direct vendor sync, no CVE Git download required for this vendor |
| `vendor-catalog` (HPE Aruba) | `arubanetworking.hpe.com` | HTTPS TCP 443 | Exact public AOS-CX consolidated 6300/6400 product and release history pages; selected AOS-CX only |
| `vendor-catalog` (MikroTik) | `mikrotik.com` | HTTPS TCP 443 | Public RouterOS changelog and 12 reviewed hardware model identity pages; no binaries |
| `vendor-catalog` (Netgate) | `docs.netgate.com` | HTTPS TCP 443 | Official pfSense advisory index `/advisories/`, signed bulletin files under `/downloads/`, CE/Plus release history, and reviewed Plus hardware manual index and identity pages; bundled verification key, no keyserver or firmware download |
| `vendor-catalog` (Netgate Plus only) | `www.netgate.com` | HTTPS TCP 443 | Fixed `/support/product-lifecycle` URL for exact Plus hardware retirement dates; no firmware download or customer data |
| `msrc` (optional sync) | `api.msrc.microsoft.com`, `learn.microsoft.com` | HTTPS TCP 443 | Windows Server CVRF advisory revisions and published monthly build/KB catalog; no inbound listening port |
| `web` (optional release check) | `api.github.com` | HTTPS TCP 443 | `GET /repos/Nilleftw/beacon/releases/latest`, at most once per 24 hours. Off by default; no credentials, inventory, installed version, or installation identifiers sent. No redirects, package downloads or telemetry. |
| Docker host and container DNS forwarding | Approved DNS resolvers | UDP and TCP 53 | Name resolution |
| Docker host | Approved time service | UDP 123 for NTP, if used | Host time; containers inherit the host clock |

With local accounts, release checking disabled, and no explicitly configured external
integration requests, the web app, evaluator and database do not require public
Internet egress. The optional NetBox destination is private and is neither
required for default sync nor a reason to grant unrestricted egress to web. Both online variants start the public advisory, catalog and lifecycle worker
containers. The fresh-install default enables Fortinet and Cisco, including
selected supported product catalogs; CISA KEV enrichment also starts by
default. Fortinet historical PSIRT can be disabled by deployment. Microsoft,
Palo Alto Networks, Juniper, Ubiquiti, MikroTik, HPE Aruba and Netgate are
off by default. Operators may change activation and product selection in
Settings → Sources; a deployment can also specify initial modules during first
setup. Existing saved selections remain effective on upgrade. The MSRC worker
remains idle until Microsoft is enabled. The `vendor-catalog` worker shares
public source retrieval but only fetches applicable enabled vendor sources.
Git is required only with at least one of the four archive-backed vendors
(Palo Alto Networks, Juniper, Ubiquiti, MikroTik) enabled. HPE Aruba and Netgate
use direct vendor feeds and do not require Git themselves.

The matching offline overlay keeps public source, catalog and lifecycle
workers out of normal startup, disables source controls and forces optional
release checking off and sets `BEACON_NETBOX_AVAILABLE=0` even if an approved
private origin is configured. It also excludes Checker, SMTP and recovery mail,
and prebuilt Entra Graph synchronization; do not activate those profiles when
staying offline. The web service still has a normal ingress bridge. The overlay
does not disable previously configured interactive Entra sign-in or token
renewal: use local sign-in and disable Entra sign-in before fully offline
operation, or block the Microsoft endpoint under the deployment firewall. A
blocked SSO request may fail; offline does not guarantee external authentication.
Stop any already-running workers, including the shared
`cvelist` and `vendor-catalog` services, before switching. Apply the matching
overlay when bringing the remaining services up so the web process receives
the disabled release-check and NetBox settings. An overlay is not a network deny rule
and does not stop existing containers by itself; see the
[Compose operational instructions](COMPOSE.md#public-sources-and-offline-installs).

Optional services need separate egress rules even if the public feeds are
offline. Bridge masquerading can make containers appear as the Docker host at
the network firewall. Prefer service-specific restrictions where the host or
egress gateway supports them.

These are HTTPS destinations, not IP allowlists. Do not disable TLS validation
to make a feed work. Use direct egress unless the particular client is confirmed
to support your proxy. The Fortinet PSIRT, Cisco CSAF, CISA KEV and ASA
lifecycle/compatibility HTTP readers inherit standard environment proxy settings;
MSRC, the shared public catalog client and Entra OIDC HTTP clients also support
standard environment proxies. The automatic CVE Git fetcher supports approved
HTTPS proxy routing with fixed HTTPS origin, redirects disabled and certificate
verification. Fortinet release/lifecycle clients, direct HPE/Netgate advisory
clients, Cisco authenticated Checker, the Entra Graph authorization worker,
GitHub release checks and the private NetBox client do not consume environment
HTTP proxies. SMTP uses the configured relay directly. If using a proxy, allow
only the proxy's exact address/port from the applicable service and constrain
its HTTPS CONNECT destinations to the same approved host/port list. Do not send
credentials in proxy logs. If TLS inspection is required, validate trust in the
actual image for every enabled source; never disable certificate verification.

Fortinet PSIRT, Cisco CSAF, CISA KEV, Git cache source, GitHub release checks,
direct HPE/Netgate advisory requests, and exact RouterOS, Netgate catalog and
fixed new PAN-OS software lifecycle, Juniper lifecycle and UniFi Vintage/Legacy
and Meraki public firmware article URLs reject redirects. The existing PAN-OS model/release/hardware and Juniper
Feature Explorer / UniFi download catalog fetcher allows a bounded sequence of
up to four HTTPS requests only to its fixed approved catalog host list
(`docs.paloaltonetworks.com`, `www.paloaltonetworks.com`, `apps.juniper.net`,
`www.ui.com`, `ui.com`); UniFi download paths are checked. The fixed new
lifecycle URLs on `support.juniper.net` and the public JSON article endpoint
`https://help.ui.com/api/v2/help_center/en-us/articles/1500001268521.json`
are not general redirect destinations. Ubiquiti article identity is checked before
parsing; an unavailable lifecycle lookup does not block verified release metadata. The transport does not follow arbitrary redirect hosts. The runtime
fetchers do not download linked firmware binaries, follow arbitrary vendor
advisory reference URLs, or retrieve Netgate signing keys from a keyserver.
Browser-opened advisory/release references (e.g. Cisco Security Advisory,
Microsoft Security Update Guide, or CVE.org) are client traffic, not extra
Beacon server egress. Manual/lab utilities such as FIRST EPSS lookup or the
legacy ZIP archive experiment are not part of the production Compose services
and require their own separately reviewed policy if explicitly used.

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
Python packages when using the default registries. The Dockerfile runs
`apt-get update` and installs Debian packages (PostgreSQL client, Git, CA
certificates and GPG verification). Inspect the exact Python base image's
APT source configuration and record its actual repository hosts, schemes
and ports on a clean build; those destinations are not pinned in Beacon's
Dockerfile and an HTTP repository may require TCP 80 **only to that approved
repository**. In the cached Python image inspected during isolated validation,
the Debian trixie and trixie-security sources used HTTP TCP 80 to
`deb.debian.org`. This is a source-build observation, not a runtime rule or
proof of a fresh build of every base image. Do not open general HTTP egress. Verify package mirrors and
redirects on a clean build. A local build does not pull the prebuilt Beacon
app image from GHCR.

Enable registry egress during installation/updates or pre-stage the exact
images through an approved registry. The prebuilt installation does not need
package build traffic such as APT, npm or PyPI. These routes are based on observed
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
| [Optional Microsoft advisory authorization](vulnerability-notifications.md#configure-automatic-authorization) | `login.microsoftonline.com`, `graph.microsoft.com` | HTTPS TCP 443 | Isolated `entra-sync` worker in the matching prebuilt stack, only after an Operator tests or enables the separate read-only Graph configuration. Offline profile disables the worker. |
| [Programmatic API / external CMDB integration](API.md) | None from Beacon | None | External authorized client uses Beacon’s HTTPS listener. CSV import and token creation do not contact a CMDB or device. |
| [NetBox](NETBOX.md), `web` only | Exact host-approved private HTTPS origin in `BEACON_NETBOX_ALLOWED_ORIGIN` | HTTPS TCP 443 or explicitly configured origin port | Optional, disabled unless configured and tested; explicit Operator test, device load, import preview/commit and firmware-only reviewed writeback. No polling, direct device access, new service, callback or broad public/private egress exemption. The offline overlay disables it. |

For NetBox, restrict the web service to the approved NetBox server's exact
address(es) and HTTPS port, not all RFC1918/ULA networks. The application rejects
public, loopback and link-local destinations, any DNS answer set containing an
unapproved address class, redirects and cross-origin pagination. DNS is
resolved for each request and the TLS socket connects to a validated numeric
address with normal certificate hostname verification. A separate read-only
private CA bundle can be mounted through the matching `compose.netbox-ca.yaml`
override. NetBox does not use HTTP environment proxies. The fixed API paths are
GET `/api/status/`, GET `/api/extras/custom-fields/`, GET
`/api/dcim/devices/`, and GET or conditional firmware-only PATCH
`/api/dcim/devices/<id>/`. Use least-privilege read and separate optional write
tokens; do not log Authorization headers. NetBox 4.7.8+ within the verified 4.7
series is required for conditional writes; read-only use does not imply write
permission. There is no outbound request just by opening settings or switching
the integration on. Normal offline mode disables even the private origin.

Both online stacks start `smtp` for diagnostics, notifications and verification
mail, and `recovery-mail` for account recovery, invitations and security notices.
In auto mode the latter uses the relay saved in Settings. A host-managed
recovery relay can differ. The offline overlay excludes both by default. Restrict each
worker to its actual relay and port. The always-on `recovery-cleanup`
service needs only the internal database. The matching prebuilt `backup`
service accesses PostgreSQL on the database network and local mounted volumes;
no public archive endpoint is required. A separate host backup destination is
an administrator policy. NetBox token files are deliberately excluded from
Beacon backups; preserve only the approved recovery procedure for credentials.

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

## Applying a default-deny policy

The tables are the approved destination inputs to your own firewall or egress
gateway; Compose does not install an application firewall. A production
network engineer should apply the policy to the actual service source before
Docker masquerading (or use separately restricted egress gateways/addresses),
rather than granting the entire Docker host unrestricted access. The ordinary
`ingress` and `egress` bridges are not security rules.

- **Inbound:** publish the one chosen HTTPS listener on an approved bind address.
  Restrict the source to authorized user networks or the reverse proxy. Keep
  PostgreSQL on the internal `database` network. Do not publish host management
  interfaces as part of this rule.
- **Internal:** allow PostgreSQL TCP 5432 only between the named database-network
  members. Database-only and no-network services need no external route. Retain
  established return traffic for approved connections.
- **Direct egress:** for each enabled service, authorize only its listed FQDN and
  TCP port. Use the organization's maintained DNS/FQDN firewall objects and
  trusted resolvers; CDN addresses may change. Where FQDN enforcement is
  implemented by resolved IP sets, inspect actual resolution and consider
  shared-CDN address scope. Continue normal TLS hostname verification.
- **Proxy egress:** if a service's client supports a proxy, allow only its
  designated proxy IP/port and require the proxy to deny all CONNECT hosts and
  ports except the service's exact approved list. Keep the service's direct
  outbound Internet route blocked. Proxy-only testing cannot establish working
  sync for clients that explicitly ignore environment proxy settings.
- **DNS/time:** Docker's embedded resolver normally forwards to the host's
  approved configured resolvers; allow only the actual resolver paths and
  required UDP/TCP 53. Do not open arbitrary external DNS. Synchronize host
  time using the organization's separately approved service. TLS validity,
  release schedules and session timestamps depend on correct host time.
- **Installation:** enable the documented registry/package flows only for the
  installer/engine or approved builder, then disable them after pre-staging
  signed/digest-verified images. Runtime workers do not need registry access.
- **Optional flows:** add only the exact relay, SSO/Graph, release-check,
  authenticated Checker or private NetBox rules for integrations actually
  configured. A disabled or paused integration does not justify an allow rule.
  The NetBox host approval and address-class check complement, not replace,
  firewall restriction to the exact approved private server and port.
- **Offline:** stop existing optional/public source workers, recreate the web
  container with the matching offline override, and apply the network deny
  policy. Preserve the existing volumes. Use local accounts and explicitly
  disable or isolate separate Entra sign-in. Test that locally retained evidence,
  inventory and normal local sign-in remain available.

Begin the deny-policy trial in an isolated synthetic project or namespace.
For a proxy-capable test service, a Docker internal bridge with only a narrowly
allowlisted HTTPS CONNECT gateway can demonstrate that the client has no
external route; the gateway alone has egress. Test a real allowed source and a
denied destination, denied port, and direct connection that must fail. This
pattern does not by itself prove a full Beacon installation or the direct-only
workers are operational. For those workers use the firewall/gateway's
service-specific direct rules and record a verified source result under the
same deny policy. In production, review the actual operating-system/Docker
firewall backend and your organization’s security policy with its administrator;
do not infer host firewall enforcement from network naming or disable TLS.

## Release verification

Previous isolated tests verified release-image access, the absence of a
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
   and a successful FortiOS catalog refresh. Separately enable any optional
   modules intended for production, including direct HPE/Netgate evidence,
   Git-backed vendor indexing and selected catalogs; record actual source
   coverage, validation results and retained evidence. Verify optional release
   checking can reach only its documented endpoint when enabled. Record
   timestamp, image and source result, not credentials or customer data. A
   green run with zero attempted documents is not evidence that historical
   coverage was loaded.
3. Restart the same project and check that progress resumes from its volume.
   From a separate fresh project test the offline override and ensure no
   default feed or catalog worker starts.
4. If deploying optional integrations, verify only their documented egress
   works from the intended services. For NetBox, test only a synthetic or
   expressly authorized private origin and verify denial of public, mixed
   private/public DNS, redirect and unapproved destination/port access. Disable
   it and verify no outbound requests, including when the offline overlay is
   active. Its test uses read operations, not a proof of write permission. For Entra, check the browser callback,
   sign-in behind the actual proxy and rejection of an unassigned identity.
   For deployment-managed TLS, validate the actual serving certificate
   from an authorized client. For API tokens, verify requests over that same
   approved listener, rejection of revoked/out-of-scope credentials, and
   absence of any additional published listener.
5. Confirm a destination absent from the policy is blocked. If anything fails,
   inspect the specific destination and cause; do not open unrestricted egress.

### Validation snapshot

The December 29, 2026 validation of source revision `1c4bbe72` covered
24 matching source/prebuilt Compose configuration combinations, including
offline, deployment-managed TLS and private NetBox CA variants. None
published a PostgreSQL port; offline configurations excluded public source
workers. The source contracts passed 104 synthetic tests and four real
PostgreSQL integration tests, including the NetBox disable/offline request
counter and retained source evidence. These are configuration and component
checks, not a packet capture of the whole candidate.

An isolated Docker client with no direct public route and an exact-host
CONNECT gateway reached an approved HTTPS endpoint; an unlisted host,
wrong port, loopback target and direct public IP were denied. Cached
earlier Beacon readers successfully fetched and parsed Fortinet CSAF,
Cisco CSAF and CISA KEV through separate exact-host gateway policies.
These were fetch/parse checks, not candidate database imports.

The pinned PostgreSQL OCI index, Linux/amd64 manifest, configuration and
all 14 compressed layers were retrieved without relying on Docker's local
image cache. All sizes and SHA-256 digests matched (161,126,072 content
bytes); the observed registry redirect was `production.cloudfront.docker.com`.
The published Beacon v0.1.5 manifest and all 18 content descriptors
(120,489,256 bytes) were also verified by size and SHA-256 after one
bounded transfer retry. Only the documented GHCR and GitHub Packages
hosts were used for this image. These are registry content
checks, not evidence that Docker Engine performed a cold pull under an
enforced deployment firewall.

The exact release candidate's combined cold-pull and default-deny verification
is outstanding. The source-built and prebuilt variants are not interchangeable
evidence; record which deployment was exercised.
