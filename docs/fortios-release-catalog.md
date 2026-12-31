# Firmware catalog: FortiOS and additional product sources

The catalog identifies published software releases and documented model compatibility where available. It is not upgrade
guidance, an upgrade path or proof that a device is patched. No credentials,
device access, binaries or inventory writes are involved.

## Inventory

**Inventory → Firmware** groups releases by Vendor, Product, Branch
and Firmware. It starts without imported release records on a fresh database.
Synchronized releases are source-backed; observed installed versions lacking
an exact release match can appear as **Inventory only**. They do not gain
release notes or compatibility evidence from the catalog. Lab examples are not
production catalog evidence. Branch totals count installed devices, while
version totals require a matching recorded version. Lifecycle is shown at
branch/product level; release notes link to the source for exact releases.
Special branches are hidden by default; enable **Show special branches** in the
catalog filter to see them. Hiding them does not alter assessments or inventory.
Under **Devices**,
select a matching build or type the observed version and press Enter.
The edit form saves an unlisted value on Enter. Imported and recorded
versions stay on the device and never become catalog suggestions for others.

Historical product, model and version checks preserve installed lifecycle
badges and short labels such as the ASR1001-X image version. These display
rules cannot populate the catalog, change the stored observation or supply
assessment evidence. Individual device edit supports manual firmware entry when the catalog has
no match. Batch and advisory pickers must only offer verified compatible
catalog choices; use the individual form for unlisted firmware.

## Operation

Run `.venv/bin/python -m beacon.fortios_releases` once from the deployed
checkout as the service user. The example user units in `systemd/` expect
`%h/beacon`. Adjust the working directory and interpreter together
for a different installation. Install both units in the user's systemd unit
directory, reload the manager and enable the timer at deployment time. It
runs at midnight, 06:00, noon and 18:00 local time with up to five minutes
of jitter. No timer is installed by the application.

The API and assessment workers must read the same persistent `data/`
directory as the refresh job. In containers mount the directory, not the
individual file, so atomic replacement is visible. The service account needs
write access only for the refresh. Check the service journal for retained
versions and the count verified on the last run. Run time is capped at 30
minutes by the service. An empty first run leaves manual entry available.
The signed-in app loads `GET /api/fortios-releases` on entry and every six
hours. Reloading the page picks up a completed refresh immediately.

## Evidence and bounds

Start at [FortiGate documentation](https://docs.fortinet.com/product/fortigate).
Follow only numeric FortiGate branch links and exact release-note links for
the same branch. The newest six published branches and up to 32 published
patches per branch are checked, including older trains. These are discovery
limits, not a lifecycle claim. No gaps are filled. A client timeout of 12
seconds, two redirects under the same approved product or release path,
and a 2 MB response limit apply. Off-site redirects, non-HTML responses,
unexpected compression and ambiguous identities fail closed.

The introduction supplies the standard build. Supported model table cells
supply exact identifiers, including suffixes. A special-branch table overrides
the standard mapping for those SKUs. The branch point is never substituted
for the build. See the [Fortinet example](https://docs.fortinet.com/document/fortigate/7.4.13/fortios-release-notes/760203/introduction-and-supported-models).
The snapshot records the official source for each group. Its timestamp is
the refresh time and does not assert that every retained page was reverified.
A lock excludes concurrent writers. Failed pages, missing links and pages that
drop previous mappings retain prior evidence. A complete failure leaves the
file untouched. Review vendor corrections that remove a mapping separately.

## Inventory and assessment

The importer retains the observed firmware with reviewed format normalization;
it must not invent a missing build or substitute a catalog version. The native OS labels FortiGate and FortiOS identify Fortinet.
An observed build can be recorded even when unpublished. A version without
a build is not counted against any published build. Catalog selections save
the observed version and four build digits together. Exact model matching
accepts FG-60F, FortiGate 60F and 60F as the same SKU, preserving suffixes.
The existing reviewed assessment pairs for legacy F/M strings are independent
of selection. A catalog match permits comparison to vendor version-only
evidence. It does not create a fix threshold. Build-qualified fixes stay
unverified until branch-specific fix evidence can be evaluated safely.

## Docker Compose

A normal online Compose install starts `fortios-catalog` automatically
alongside the advisory feeds. The worker starts its first refresh immediately
and repeats every six hours. It receives no database credentials; web and
evaluator read the same dedicated volume without write access. The catalog
worker needs outbound HTTPS (TCP 443) to `docs.fortinet.com` and approved DNS.
Optional Cisco product catalogs also need HTTPS to `www.cisco.com`. No new
incoming connection is required.

In a compatible stack with the shared control directory configured, open **Settings → Sources** to see FortiOS
sync status. Operators can turn the periodic sync off or on and choose **Sync
now** when enabled. The switch is stored across container restarts. Turning it
off clears a queued request, lets any current refresh finish, and preserves
the last verified releases. One request can queue at a time; further refreshes
are limited to one every five minutes. Viewers and Technicians see status but
cannot start or configure a refresh.

For a custom deployment, set `BEACON_FORTIOS_SYNC_DIR=/var/lib/beacon/fortios-sync`
and mount the same dedicated volume at that path in web and the catalog worker.
Both run as UID/GID 10001 and need write access to this mode-0700 control
directory. The evaluator mounts the same directory read-only to verify recorded
FortiMail, FortiProxy, FortiWeb, FortiADC, FortiPAM and FortiDeceptor release/build/model pairs using the retained
product catalogs; it receives no additional credentials or internet access.
Keep the FortiOS release catalog volume read-only in web and the evaluator.
Offline Compose disables public workers and source requests while allowing web
and evaluator to read retained evidence; manual entry remains available.

The standard prebuilt Docker `compose.yaml` starts the catalog worker by default.
Use it with the usual `.env` and run `docker compose up -d`; no additional
file or image setting is needed. When upgrading, keep the same Compose project
and its existing volumes. See the [prebuilt Docker instructions](COMPOSE.md#prebuilt-docker-install).
For an offline installation, the documented `compose.offline.yaml` override
also disables the catalog worker. Manual entry remains available.

## Other product catalogs

The same `fortios-catalog` worker polls verified product sources when
`BEACON_FORTIOS_SYNC_DIR` is mounted. In **Settings → Sources → Vendors**,
expand a vendor and choose monitored products. Available catalogs for selected
products synchronize automatically while that vendor is enabled. No separate
catalog toggle or manual sync action is required. An unavailable status means
the deployment does not run the appropriate source or its state is unavailable.

| Product | Evidence | Important limitation |
| --- | --- | --- |
| FortiSwitchOS | [Official release notes](https://docs.fortinet.com/product/fortiswitch), exact build and supported-model table | Switch software is separate from FortiLink/controller compatibility; no implied upgrade path. |
| FortiAP, FortiAP-W2 | [Official access-point release notes](https://docs.fortinet.com/product/fortiap), exact model lists and explicit special builds | Separate software families; no inferred AP/controller interoperability or model membership. |
| Cisco ISE | [Official release notes](https://www.cisco.com/c/en/us/support/security/identity-services-engine/products-release-notes-list.html), general-availability history for 3.1–3.5 | Published base release/patch and date only; not a model-specific firmware choice, deployment compatibility, or fix threshold. |
| FortiManager, FortiAnalyzer, FortiAuthenticator | Official release notes and explicit supported-model metadata | Retain only documented software/model relationships. |
| FortiClient EMS | Official EMS release notes | Family-only records are not model-specific compatibility evidence. |
| FortiMail | [Official appliance release notes](https://docs.fortinet.com/product/fortimail), exact build and physical model list | Preserves the published build spelling. Hypervisor rows do not identify individual VM license/SKU variants. |
| FortiProxy | [Official release notes](https://docs.fortinet.com/product/fortiproxy), release-specific appliance and VM identifiers | Separate integrated Fortinet products are not appliance compatibility evidence. |
| FortiWeb | [Official release notes](https://docs.fortinet.com/product/fortiweb), exact introduction build and release-specific supported hardware | Hypervisor and cloud rows do not identify individual VM model compatibility. |
| FortiADC | [Official release notes](https://docs.fortinet.com/product/fortiadc), exact introduction build and supported hardware section | Hypervisor and cloud rows are not individual VM models. |
| FortiPAM | [Official release notes](https://docs.fortinet.com/product/fortipam), exact release and hardware table | Commented-out rows are excluded; no VM or cloud license inference. |
| FortiDeceptor | [Official release notes](https://docs.fortinet.com/product/fortideceptor), exact build and explicit FDC/FDR hardware models | Separate model prefixes are preserved; VM and integration rows are excluded. |
| Cisco ASA | [Official ASA compatibility guide](https://www.cisco.com/c/en/us/td/docs/security/asa/compatibility/asamatrx.html) | Explicit supported combinations; not the Cisco Software Checker. |
| [Cisco IOS](CISCO_CLASSIC_IOS_CATALOG.md) | Official classic IOS release notes and exact ordering PIDs | Selected Catalyst 2960-S/X/XR, 3560-X, 3750-X 15.2E releases only; no inferred upgrade path or binaries. |
| [Cisco IOS XE](CISCO_IOSXE_CATALOG.md) | Official Catalyst 9200, 9300, 9500 and 9800 release notes and exact model introduction/support tables | 17.15 and 17.18 for 9200, 9300, 9500 and 9800; no binary availability, upgrade path, AP firmware or unreviewed platform compatibility. |
| Cisco FTD | [Release builds](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/roadmap/device-manager-new-features-by-release.html) and [Firepower 1000 compatibility data](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/compatibility/threat-defense-compatibility.html) | Bounded catalog reference only; not a general FTD build matcher or an automatic firmware suggestion. |

FortiAP-C/-S/-U, classic Cisco IOS outside the documented fixed-switch scope, IOS XE outside the documented Catalyst scope, and Catalyst AP/controller relations are not included in this set of release adapters. The separate [public Meraki catalog](PUBLIC_VENDOR_CATALOG.md#meraki-mx-z-mr-and-ms) provides bounded release observations and exact documented model/version pairs for selected MX/Z/MR identities, not general Dashboard compatibility. [Meraki hardware lifecycle](MERAKI_LIFECYCLE.md) is available separately for exact selected model identities. FortiSwitchOS and FortiAP branch support dates are drawn from the existing public Fortinet lifecycle feed; FortiAP-W2 does not inherit FortiAP branch dates. A reviewed Cisco ISE 3.1–3.3 software end-of-support date and IOS XE 17.9 date are from explicit Cisco EoL notices. Missing dates remain unverified. The advisory source coverage
is different from firmware catalog coverage; see [sources](SOURCES.md).
Do not infer compatibility, a fix, exposure or lifecycle from a catalog listing.
For FortiMail, FortiProxy, FortiWeb, FortiADC, FortiPAM and FortiDeceptor, a build-qualified observation is assessed
as its release only when the exact retained source-backed product, build and
model agree. Catalog evidence is not a vendor fix threshold. Changes in exact
build recognition trigger the existing fingerprint-based reassessment queue.
