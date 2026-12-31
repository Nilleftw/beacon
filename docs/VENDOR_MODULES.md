# Vendor modules

## Scope

The nine supported vendor integrations can be enabled or paused together under **Settings → Sources → Vendors** in standard installations. Existing vulnerability sources remain authoritative:

| Vendor | Advisory source | Catalog and enrichment |
| --- | --- | --- |
| Fortinet | Current and historical Fortinet PSIRT | FortiOS and product release metadata, lifecycle |
| Cisco | Existing Cisco PSIRT incremental and historical workflows | Product firmware metadata, ASA lifecycle, optional Cisco Software Checker |
| Microsoft | MSRC Windows Server updates | Existing Windows Server matching |
| Palo Alto Networks | CVE List CNA evidence | Public PAN-OS models, documented releases, hardware lifecycle and general software milestones |
| Ubiquiti | CVE List CNA evidence | Public UniFi and selected EdgeRouter model/download metadata; exact Vintage/Legacy statuses where published |
| Juniper | CVE List CNA evidence | Public Junos OS and Evolved model/release data, general software milestones and selected exact model dates |
| HPE Aruba | Official HPE Networking CSAF, AOS-CX and AOS-Switch | Verified AOS-CX 6300/6300L/6400 10.13–10.19 release/model subset; AOS-S advisory-only |
| MikroTik | CVE List CNA (exact vendor-corroborated scope) | RouterOS stable/long-term releases and selected exact hardware identities; no verified compatibility matrix or lifecycle dates |
| Netgate | Official signed pfSense CE/Plus advisories | Edition-specific releases and support flags; reviewed Plus model identities and exact hardware lifecycle dates; no verified model/release compatibility |

Generic experimental CVE List identities are **not** presented as fully supported modules in a hybrid deployment. The standalone CVE List lab is unchanged and remains disposable. Its experimental Fortinet/Cisco CVE imports must never be enabled alongside native PSIRT.

Fortinet and Cisco remain enabled by default. On upgrades, Microsoft is enabled only if both its previous module selection and automatic MSRC sync were enabled; Microsoft and the optional public modules are off on fresh installations. Module state is stored in PostgreSQL and included in normal database backups. On a new installation, optionally set `BEACON_INITIAL_VENDOR_MODULES` to a comma-separated list such as `fortinet,cisco,microsoft` or `none`. The optional public vendor identifiers are also accepted: `palo_alto,ubiquiti,juniper,mikrotik,hpe,netgate`. This setting is applied only during initial setup and never overrides saved selections on a restart or upgrade.

General CNA CVSS ratings (including the explicit GENERAL scenario) retain their published score, grade, version, vector when supplied and evidence pointer. A single unambiguous CVSS 4.0 Base + Threat (CVSS-BT) rating is identified as such and never stored as a Base score. If the CNA publishes both versions, Beacon prefers an unambiguous general CVSS 4.0 rating over CVSS 3.1. Conflicting general scores remain unscored. When no general score exists, explicit, non-conflicting CNA CVSS 4.0 scenarios can display the highest published scenario score for advisory triage, with the original scenario and metric kind. This conditional value is not a global base score, a verified device configuration, or a matched severity for notifications and reports. Third-party ADP ratings do not replace CNA evidence. If a CNA title is missing, Beacon derives a display title from affected product and problem type or an English description excerpt and identifies its origin in the details. Recognized Ubiquiti bulletin and release references are linked without replacing the CVE record as matching evidence. See [FIRST CVSS 4.0](https://www.first.org/cvss/v4.0/specification-document).

## Behavior

- An Operator can enable or pause each module; other authenticated roles can view status. Mutating requests use existing CSRF protections; completed state changes are recorded in the installation audit log.
- Pausing prevents new native sync cycles. An already-running native batch may finish. Existing vendor evidence, device models, firmware catalog entries, findings, work history, assignments and individual source preferences remain intact.
- A paused module does not publish new CVE List revisions after pause returns, and its temporary source index is released when the batch stops. Its automatic public catalog refresh is also paused.
- Restarting or enabling a native module resumes the existing source logic, including configured history windows. Selected products with verified catalogs synchronize automatically; enabling a module does not enable the separately authenticated Software Checker or overwrite other source preferences.
- Microsoft manual sync requests are rejected while its module is paused; pending manual requests are retained for reactivation. The Microsoft module selection also controls automatic sync; there is no separate toggle.
- CISA KEV is a shared enrichment feed, not a vendor module. Retained findings can still be assessed and displayed while a vendor's new sync is paused.
- Offline deployments may have workers unavailable because of Compose profiles. A saved enabled selection does not imply network connectivity or an active worker.

The public-only firmware and lifecycle workers, and the optional Cisco Checker, remain outside the database network. The existing web and offline evaluator publish an atomic, bounded projection of the three native on/off flags and a timestamp to a dedicated shared volume. Egress-only readers mount it read-only; it contains no credentials, inventory or customer identifiers. Missing/expired state fails closed. Native PSIRT and MSRC workers read the database directly. No additional worker per manufacturer is introduced.

## Product selection
Expand a vendor under **Settings → Sources → Vendors**. **Select all products** covers
every current product, including hidden search results. **Include future products**
independently opts in to newly supported products and remembers exceptions.
Save at least one selection or pause the vendor. Upgrades preserve explicit lists
as fixed, even when they cover every current product. The default includes future
products. The API accepts a fixed list in `products`, or `products: null` with
an optional nonempty `excluded_products` list for future-inclusive selection.
Reads return the effective current selection and explicit exclusions. Verified catalogs
for selected products follow the current vendor module setting. Saving the selection applies
to new advisory imports and applicable firmware catalogs. An advisory covering
at least one selected product is retained in its entirety; no source evidence,
findings or work history are rewritten or removed. Previously retained advisory
IDs continue to receive revisions, even if a product is no longer selected.
Unknown or incomplete source scopes are retained conservatively, rather than
assuming they do not affect a selected family. The Operator receives warnings
for active inventory in excluded or unrecognized product families. When counts
are complete, products in use appear first. **Include products in use** adds
known active product families to the draft without clearing other selections or
changing the future-product policy. Nothing changes until **Save products**.

Product changes trigger bounded historical backfill and cached archive replay,
not a smaller upstream archive. Cisco and Fortinet may need to retrieve
vendor documents to establish their product scope. Microsoft uses exact MSRC
product IDs and rechecks months affected by the new selection. The MSRC
documents and official shared CVE baseline are not product-specific downloads.
No additional advisory source is substituted for native PSIRT or MSRC.

Product selection is the single configuration for advisory imports and available
firmware, model, lifecycle and software release catalogs. An enabled vendor
synchronizes every selected product with a verified catalog automatically,
including the default All products selection. Native catalog availability is
reported per product. Cisco IOS XE and classic IOS have separate bounded [IOS XE](CISCO_IOSXE_CATALOG.md) and
[classic IOS](CISCO_CLASSIC_IOS_CATALOG.md) catalogs. Microsoft uses
MSRC advisory and Windows build data rather than a firmware catalog.

On upgrade, previous individual native catalog preferences no longer control
sync: a previously disabled catalog starts if its vendor and product are
selected and the source is available. Existing inventory, firmware data,
advisory evidence and remediation history are retained. Pausing a vendor or
excluding a product stops new sync cycles for that scope; an active sync may
finish. Offline and deployment availability gates still apply. Shared vendor
catalog feeds may still download other families, preserving prior verified
records without importing new excluded-family catalog entries. Fortinet lifecycle uses a shared RSS feed only when at least one selected
product has verified lifecycle support. The feed is validated as a whole;
previously verified rows for excluded families are retained unchanged. Cisco
ASA lifecycle is checked only when ASA is selected.

System status separates the per-vendor advisory/import status, retained
records and catalog coverage from the shared archive download. A verified
archive does not imply a complete vendor index. Known parse failures are
visible as partial status.

## HPE Aruba, MikroTik and Netgate

These three modules are opt-in, including when upgrading. Existing selected modules, retained evidence, inventory and work are not modified by introducing them. A prior experimental new-vendor selection is paused on upgrade; enable the supported module deliberately. No individual new service or customer-device access is needed.

- **HPE Aruba AOS-CX and AOS-Switch**: official HTTPS CSAF year indexes and published vendor bulletin revisions are fetched by the same public catalog service. Separate exact AOS-CX and AOS-S status ranges and named affected/fixed builds are evaluated per CVE. Gaps, unknown branches, model-qualified or conflicting scope remain Unknown; an explicit named fixed build is not proof of hardware compatibility. Separate AOS-CX 6300/6300L/6400 exact SKU and release tables are synchronized for selected AOS-CX; AOS-S-only selection does not fetch the catalog. No model lifecycle or upgrade path is asserted. Other Aruba/HPE products (AOS-8/10, AP, ClearPass, etc.) are not supported.
- **MikroTik RouterOS**: shared Git CNA records are indexed only for explicit RouterOS scope. A confirmed match requires the exact affected-scope digest, publisher identity and corroborating MikroTik security URL reviewed in [RouterOS evidence](MIKROTIK_EVIDENCE.md); new/unreviewed or modified scopes remain Unknown. Stable/long-term published versions and selected exact model identities are catalogued separately; no inferred upgrade compatibility or end-of-support date.
- **Netgate pfSense CE and Plus**: official clear-signed advisories are verified against the pinned [Netgate public signing key fingerprint](https://www.netgate.com/security). Raw signed documents are retained by SHA-256. Edition-specific affected bounds and explicitly named corrected releases are separate; correction timestamps alone are not release fixes, nor proof that optional patches are installed. Package-specific or ambiguous scope remains Unknown. The official CE/Plus release history includes current support flags. The Plus catalog also contains reviewed exact Netgate appliance identities with explicit hardware end-of-sale and hardware EOL dates where published. Hardware retirement does not establish the end of software updates, model/release compatibility, or a supported upgrade path. CE remains release-only. The announced future unified edition is excluded.

HPE and Netgate use direct vendor bulletin identities, not duplicate CVE List imports. They check their source index hourly when enabled and reverify all documents daily to detect stale-index corrections. HPE uses the directory file-modification/size hints only to avoid downloading unchanged documents between full verification sweeps. Stable parse failures remain visible as partial without repeated refetch; transient download failures retry sooner. Previously verified evidence is retained when retrieval fails. History/product changes replay new scope; previously retained bulletins remain eligible for corrections. HPE index identity and publisher disagreements appear as partial sync, not as evidence of complete coverage. Disabling either module alone never starts or keeps active the shared Git download. The direct-source worker uses only fixed public HTTPS origins, bounded responses and no credentials. Offline mode prevents the public worker from starting. No keyserver is contacted at runtime.

All nine public vendor modules use the existing local workflow, assignment and device export, internal/customer advisory reports, manual advisory notifications and opt-in recurring advisory email. Existing subscriptions retain their selected vendors; select any additional vendors explicitly. Recurring notifications still require a confirmed current match and verified authorized recipient. Historical baseline, recovery, catch-up, product-selection and revision imports are not new publication alerts. Missing or conditional ratings and unsupported fixes are not promoted to confirmed severity or remediation evidence.

## Automatic Git archive synchronization

The standard source-built and prebuilt Compose configurations include all nine modules. No archive is downloaded until at least one of the four archive-backed modules is enabled. Fortinet, Cisco and Microsoft retain their authoritative native feeds. The existing public catalog worker fetches the shared archive. The database-only importer reads it locally, without egress and without starting one service per vendor.

The official [CVE List V5 repository](https://github.com/CVEProject/cvelistV5) recommends Git for incremental synchronization. Beacon retains a shallow, bare Git cache of the official main branch, without a working tree or full repository history. While an archive-backed vendor is enabled, scheduled checks pin an exact source commit and fetch missing Git objects. An unchanged head needs no new CVE payload. A verified fast-forward uses an exact tree comparison, including changes across midnight; no daily baseline ZIP download is required. Git verifies its objects and Beacon continues using SHA-256 for retained advisory evidence. These checks establish consistency with the official HTTPS source; they are not a claim that upstream commits are cryptographically signed.

A temporary replacement cache is built when the old cache or its continuity cannot be established. In **Settings → System status → Sources**, an Operator can expand **CVE List** and choose **Full re-sync** to queue this recovery explicitly. It can require the full snapshot transfer and temporary disk space. Previously retained advisory evidence and work history remain intact. Enabled archive vendors are re-indexed against the verified replacement, even if it identifies the same upstream commit. A failed transfer never promotes an unverified snapshot. Repeated local importer integrity failures trigger bounded automatic recovery, at most once per 24 hours; a missing or corrupt cache is recovered immediately and manually queued full re-syncs are independent of this cooldown. The application reports transport, integrity, continuity and capacity failures without displaying raw transport diagnostics or credentials.

The December 27–28, 2026 cloud-only feasibility measurement fetched a shallow Git pack of about 357 MiB, then received about 6.04 MiB for a verified one-day fast-forward (7,880 changed CVE IDs). The bare cache occupied about 371 MiB initially and 382 MiB after that update. These are observations, not a transfer or storage guarantee: the upstream grows, large updates or full recovery can require more space, and compaction/replacement may temporarily need both caches. Reserve room for a replacement alongside the current cache, including any legacy ZIP files during upgrade. A first Git snapshot on upgrade is indexed independently; the legacy release metadata does not establish an exact Git cursor. The public cache can be reconstructed and is excluded from online backups.

A new product, vendor or history-window selection re-indexes the verified local cache. Normal updates only process changed records. Rejected or corrected previously retained records are evaluated again, even if outside today's history window or present under a different product scope. Missing or conflicting previously retained records and unreadable record scopes remain explicit coverage gaps, not evidence that a device is safe. Unreadable records are counted once at the shared archive level; catalog retrieval status is distinct from limited model compatibility or lifecycle coverage. Per-vendor cursors, counts, product and history selections persist in PostgreSQL. Existing advisories, findings and work history are not deleted when narrowing the window.

Under **Settings → Sources → Advisory history**, an Operator can choose one, two or three UTC calendar years (default three) for all nine vendors. The setting is applied on subsequent sync cycles, without restarting containers. Set `BEACON_ADVISORY_HISTORY_YEARS` before first setup to choose its initial value. The history window changes local indexing, not the upstream Git repository contents.

Archive status, last verified Git commit, last successful check, indexing status and failures are visible in Sources and System status. Pausing all four archive-backed vendors stops new network checks and imports; saved evidence is retained. The offline overlay prevents both public archive workers from starting by default.

## Reproduce isolated source acceptance

**Acceptance testing only.** Use a fresh project and synthetic or public evidence. With the standard source Compose configuration, no manual ZIP or additional overlay is required:

```sh
export COMPOSE_PROJECT_NAME=beacon-auto-test
export BEACON_IMAGE=beacon:auto-test
export BEACON_INSTALL_ENV_FILE=.env.auto-test
export BEACON_INITIAL_VENDOR_MODULES=none
./deploy/start.sh --configure-only --port 19461
docker compose --env-file .env.auto-test up -d --no-build
```

Open the module table, select native and archive modules independently and inspect state. The same initialization variable can be placed in the protected .env before the first Compose Up. It is ignored for existing installations.

For deterministic, pinned archive testing only, the `compose.vendor-modules.yaml` override still accepts `BEACON_CVE_LIST_ARCHIVE=/absolute/path/cves.zip` and disables automatic downloading. The standalone CVE List lab also remains available for isolated experiments; do not combine it with a production database.

## Verified local candidate results

On the pinned December 28, 2026 archive (454,611 records, two existing parse failures), an isolated PostgreSQL 16.2 hybrid replay imported exactly 837 new advisories: Juniper 471, Palo Alto Networks 227 and Ubiquiti 139. Three pre-existing synthetic native vendor revisions were retained byte-for-byte; no legacy CVE List revisions were imported. The run took 49.78 seconds and increased database size by 4.12 MiB before evaluation of real inventory. With all archive modules paused a missing archive was not opened. These are local process/database measurements, not Docker resource measurements.

The preceding ZIP-backed automatic downloader was exercised against the real December 28 official release API. The first verified download and nested ZIP extraction took 37.8 seconds; a repeat check took 2.03 seconds without downloading either payload again. A separate PostgreSQL replay indexed the 14:00 baseline and delta in 48.17 seconds and retained 837 vendor records. The actual 15:00 refresh reused the baseline, downloaded only the new cumulative delta in 5.86 seconds including cold-cache verification, and indexed only 569 delta records in 0.06 seconds, with no new matching vendor revisions or duplicates. Two known baseline parse failures remained visible. A synthetic changing delta separately verified changed, rejected and newly added records, counts, persisted cursors and native-source isolation.

The v0.1.3 schema (0107) to candidate migration test preserved exact existing rows in inventory, advisories, revision evidence, findings, evaluation history, workflow, grants and audit history. All native modules defaulted enabled and archive modules off. Native sync workers, restricted source roles, real Operator/Viewer authentication and CSRF, public-only projection and module pause/resume were tested separately. The rendered Carbon interface was verified with synthetic test data; the offline pilot was not inspected.

## Docker acceptance

The manual hybrid candidate passed on beacon-dev at c1878ddd: 17 running containers in all three measured configurations, no duplicates, and preserved v0.1.3 upgrade data. The measured idle RAM increased from 936 MiB to 1,173 MiB with all six selected, excluding the shared archive and image layers; native history was not complete. This does not verify the new automatic cache. Test the automatic candidate using a fresh disposable beacon-dev project, not the pilot or release volumes:

- Confirm no extra per-vendor service, correct egress boundaries and no archive indexing with all archive-backed modules off.
- Measure container count, peak and idle RSS, startup time, catalog requests, source archive disk use and PostgreSQL growth.
- Simulate a normal v0.1.3 → candidate upgrade after a verified backup, with only synthetic data: preserve the database, user preferences, existing findings, work and audit history. Confirm the three prior native sources are enabled by default.
- Toggle each module, restart and verify saved state, history, source health, and matching. Verify egress-only catalog workers have no database credentials; CISA KEV and assessment of retained evidence continue independently.
- Verify initial shallow Git fetch and incremental replay across the day boundary, restart without re-downloading unchanged objects, retain old evidence after a failed transfer, verify a full re-sync, wait for a scheduled check while all archive modules are paused, and validate both Compose flavors and offline override. The standalone lab remains manual.

### Legacy ZIP archive Docker acceptance (December 28, 2026; before Git synchronization)

The beacon-dev report for revision `6c4c633bcad1509a8a2f2c2cb1e743fd069a99d5` confirmed live SHA-256-verified
download, incremental processing (569 and 1,191 records), unchanged cache files across restart,
failure recovery, rendered status, and two data-preserving synthetic v0.1.3 upgrades to schema
0115. Cold- and warm-cache pause tests observed zero outbound IPv4 packets over 922 and 912
seconds respectively. A controlled delta changed an evaluated finding from AFFECTED to
NOT_AFFECTED. Both offline overrides passed. The two known baseline parse failures remained
visible; native backfill was incomplete and daily rollover was not exercised.

Source Compose ran 17 containers; prebuilt Compose ran 19, including backup and Entra sync.
Source Compose idle anonymous RAM was 921 MiB with all modules off, 1,015 MiB with Palo Alto
only, and 1,207 MiB with all six. The shared cache occupied 752.51 MiB when active.

The report found one release-blocking defect: prebuilt Compose passed the initial selection
and archive capability to the credential initializer rather than database setup. Both
`none` and `juniper` were ignored. The subsequent correction moves both settings to setup,
matching source Compose. Setup applies the selection before workers start and only on a fresh
database; existing selections remain unchanged. The targeted beacon-dev retest passed at revision `9aed5f4798ea917f03487d79deca2ea30a8dd86a`.
Two fresh projects installed with `none` and `juniper` exactly as requested. Both started
with zero native ingestion runs; the Juniper cache verified the official 16:00 release.
Changing the environment and recreating setup preserved both selections; the UI, API and
PostgreSQL agreed. Juniper indexing was pending at the final observation; the prior full
ingestion acceptance was not repeated. The prior Docker measurements are from the revision
above, not the corrected candidate.
