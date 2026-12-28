# Vendor modules

## Scope

The six supported vendor integrations can be enabled or paused together under **Settings → Sources → Vendor modules** in standard installations. Existing vulnerability sources remain authoritative:

| Vendor | Advisory source | Catalog and enrichment |
| --- | --- | --- |
| Fortinet | Current and historical Fortinet PSIRT | FortiOS and product release metadata, lifecycle |
| Cisco | Existing Cisco PSIRT incremental and historical workflows | Product firmware metadata, ASA lifecycle, optional Cisco Software Checker |
| Microsoft | MSRC Windows Server updates | Existing Windows Server matching |
| Palo Alto Networks | CVE List CNA evidence | Public PAN-OS models, documented releases and lifecycle |
| Ubiquiti | CVE List CNA evidence | Public UniFi model and download metadata |
| Juniper | CVE List CNA evidence | Public Junos OS and Evolved model/release data |

Generic experimental CVE List identities are **not** presented as fully supported modules in a hybrid deployment. The standalone CVE List lab is unchanged and remains disposable. Its experimental Fortinet/Cisco CVE imports must never be enabled alongside native PSIRT.

Fortinet and Cisco remain enabled by default. On upgrades, Microsoft is enabled only if both its previous module selection and automatic MSRC sync were enabled; Microsoft and archive-backed modules are off on fresh installations. Module state is stored in PostgreSQL and included in normal database backups. On a new installation, optionally set `BEACON_INITIAL_VENDOR_MODULES` to a comma-separated list such as `fortinet,cisco,microsoft` or `none`. The three archive-backed vendor identifiers are also accepted: `palo_alto,ubiquiti,juniper`. This setting is applied only during initial setup and never overrides saved selections on a restart or upgrade.

General CNA CVSS ratings (including the explicit GENERAL scenario) retain their published score, grade, version, vector when supplied and evidence pointer. A single unambiguous CVSS 4.0 Base + Threat (CVSS-BT) rating is identified as such and never stored as a Base score. If the CNA publishes both versions, Beacon prefers an unambiguous general CVSS 4.0 rating over CVSS 3.1. Conflicting scores within the preferred version or scenario-only ratings are not promoted to a global score. Third-party ADP ratings do not replace CNA evidence. If a CNA title is missing, Beacon derives a display title from affected product and problem type or an English description excerpt and identifies its origin in the details. Recognized Ubiquiti bulletin and release references are linked without replacing the CVE record as matching evidence. See [FIRST CVSS 4.0](https://www.first.org/cvss/v4.0/specification-document).

## Behavior

- An Operator can enable or pause each module; other authenticated roles can view status. Mutating requests use existing CSRF protections; completed state changes are recorded in the installation audit log.
- Pausing prevents new native sync cycles. An already-running native batch may finish. Existing vendor evidence, device models, firmware catalog entries, findings, work history, assignments and individual source preferences remain intact.
- A paused module does not publish new CVE List revisions after pause returns, and its temporary source index is released when the batch stops. Its automatic public catalog refresh is also paused.
- Restarting or enabling a native module resumes the existing source logic, including configured history windows. A previously disabled optional product catalog or Software Checker stays disabled; enabling a module does not enable authenticated enrichment or overwrite other source preferences.
- Microsoft manual sync requests are rejected while its module is paused; pending manual requests are retained for reactivation. The Microsoft module selection also controls automatic sync; there is no separate toggle.
- CISA KEV is a shared enrichment feed, not a vendor module. Retained findings can still be assessed and displayed while a vendor's new sync is paused.
- Offline deployments may have workers unavailable because of Compose profiles. A saved enabled selection does not imply network connectivity or an active worker.

The public-only firmware and lifecycle workers, and the optional Cisco Checker, remain outside the database network. The existing web and offline evaluator publish an atomic, bounded projection of the three native on/off flags and a timestamp to a dedicated shared volume. Egress-only readers mount it read-only; it contains no credentials, inventory or customer identifiers. Missing/expired state fails closed. Native PSIRT and MSRC workers read the database directly. No additional worker per manufacturer is introduced.

## Product selection
Expand a vendor under **Settings → Sources → Vendor modules** to choose its
supported product families. Existing installations and fresh databases start
with **All products**, so upgrading does not narrow coverage or turn on
previously disabled firmware refresh workers. Saving the selection applies
to new advisory imports and applicable firmware catalogs. An advisory covering
at least one selected product is retained in its entirety; no source evidence,
findings or work history are rewritten or removed. Previously retained advisory
IDs continue to receive revisions, even if a product is no longer selected.
Unknown or incomplete source scopes are retained conservatively, rather than
assuming they do not affect a selected family. The Operator receives warnings
for active inventory in excluded or unrecognized product families.

Product changes trigger bounded historical backfill and cached archive replay,
not a smaller upstream archive. Cisco and Fortinet may need to retrieve
vendor documents to establish their product scope. Microsoft uses exact MSRC
product IDs and rechecks months affected by the new selection. The MSRC
documents and official shared CVE baseline are not product-specific downloads.
No additional advisory source is substituted for native PSIRT or MSRC.

Explicitly saving products starts verified selected firmware catalogs;
individual automatic catalog controls remain in the vendor details. A
deliberately disabled catalog remains disabled. On upgrade, the old enabled
flags are kept until products are explicitly saved. Legacy disabled catalogs
with a previous run are treated conservatively as deliberately stopped; the old
format cannot distinguish an unused default-off catalog from one disabled
before its first run. A newly selected family without a verified catalog
does not gain firmware coverage. Shared vendor catalog feeds may still
download other families, preserving prior verified records without importing
new excluded-family catalog entries. Fortinet lifecycle is a shared feed;
Cisco ASA lifecycle is checked only when ASA is selected.

System status separates the per-vendor advisory/import status, retained
records and catalog coverage from the shared archive download. A verified
archive does not imply a complete vendor index. Known parse failures are
visible as partial status.

## Automatic archive downloads

The standard source-built and prebuilt Compose configurations include all six modules. No archive is downloaded until at least one of the three archive-backed modules is enabled. The native vendor feeds remain authoritative for Fortinet, Cisco and Microsoft. The CVE importer is database-only and has no egress. The existing public catalog worker downloads the shared archive, so this does not add another service beyond the verified two shared workers.

The official [CVE List V5 releases](https://github.com/CVEProject/cvelistV5#releases) provide a daily baseline plus cumulative hourly deltas. Beacon checks release metadata every 15 minutes while selected modules are active. It downloads the baseline once for each new daily baseline digest (including after a missed day) and fetches only the cumulative delta when the baseline is unchanged. This avoids missing the final interval before midnight; relying on only yesterday's last hourly delta would not establish continuity.

Downloads are streamed, limited in size, verified against the SHA-256 and exact sizes published by the official GitHub release API, and stored as a single immutable baseline and latest cumulative delta. Only the expected inner ZIP is extracted when the baseline is nested. Fixed HTTPS destinations and a bounded redirect allowlist are used. A failed transfer, unexpected asset or rollback never replaces the last verified snapshot. The database-only importer reads an atomic manifest under a shared lock; old cache files are pruned only after successful replacement.

The baseline was approximately 752 MiB as the inner ZIP on disk (681 MiB network transfer for the nested archive) on December 28, 2026; the 15:00 delta was under 1 MiB. Plan for **approximately one baseline download per day** with an archive module active, plus the hourly deltas. The retained cache has one baseline and latest delta, but reserve free disk for the old baseline, downloaded outer ZIP and new inner ZIP during a rollover (roughly 2.2 GiB with the measured archive, plus normal application/database space). The size will grow with the CVE List. Do not select archive-backed modules if this transfer is unacceptable. Pausing all three stops checks and downloads; previously verified evidence and cache are retained. The public cache can be reconstructed and is excluded from online backups.

An initial selection or a new baseline is indexed once for the selected vendors. With the same baseline, subsequent cumulative deltas are imported without reopening the baseline. Per-vendor cursors and current source counts are persisted in PostgreSQL. Rejected or corrected previously retained records are evaluated again, even if they precede the current history window. Partial parsing remains visible; new delta success does not erase baseline parsing failures. Under **Settings → Sources → Advisory history**, an Operator can choose one, two or three UTC calendar years (default three) for all six vendors. The setting is persisted in PostgreSQL and applied on subsequent sync cycles, without restarting containers. Set `BEACON_ADVISORY_HISTORY_YEARS` before first setup to choose its initial value. A changed window reindexes the retained archive, not a smaller upstream download. Previously retained evidence, revisions and work history are not deleted when narrowing the window; widening backfills newly eligible records.

Archive status, last verified release timestamp, downloaded state and failures are visible in System status. A failed or stale feed does not assert that devices are safe. The offline overlay prevents both public archive workers from starting by default.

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

The automatic downloader was also exercised against the real December 28 official release API. The first verified download and nested ZIP extraction took 37.8 seconds; a repeat check took 2.03 seconds without downloading either payload again. A separate PostgreSQL replay indexed the 14:00 baseline and delta in 48.17 seconds and retained 837 vendor records. The actual 15:00 refresh reused the baseline, downloaded only the new cumulative delta in 5.86 seconds including cold-cache verification, and indexed only 569 delta records in 0.06 seconds, with no new matching vendor revisions or duplicates. Two known baseline parse failures remained visible. A synthetic changing delta separately verified changed, rejected and newly added records, counts, persisted cursors and native-source isolation.

The v0.1.3 schema (0107) to candidate migration test preserved exact existing rows in inventory, advisories, revision evidence, findings, evaluation history, workflow, grants and audit history. All native modules defaulted enabled and archive modules off. Native sync workers, restricted source roles, real Operator/Viewer authentication and CSRF, public-only projection and module pause/resume were tested separately. The rendered Carbon interface was verified with synthetic test data; the offline pilot was not inspected.

## Docker acceptance

The manual hybrid candidate passed on beacon-dev at c1878ddd: 17 running containers in all three measured configurations, no duplicates, and preserved v0.1.3 upgrade data. The measured idle RAM increased from 936 MiB to 1,173 MiB with all six selected, excluding the shared archive and image layers; native history was not complete. This does not verify the new automatic cache. Test the automatic candidate using a fresh disposable beacon-dev project, not the pilot or release volumes:

- Confirm no extra per-vendor service, correct egress boundaries and no archive indexing with all archive-backed modules off.
- Measure container count, peak and idle RSS, startup time, catalog requests, source archive disk use and PostgreSQL growth.
- Simulate a normal v0.1.3 → candidate upgrade after a verified backup, with only synthetic data: preserve the database, user preferences, existing findings, work and audit history. Confirm the three prior native sources are enabled by default.
- Toggle each module, restart and verify saved state, history, source health, and matching. Verify egress-only catalog workers have no database credentials; CISA KEV and assessment of retained evidence continue independently.
- Verify automatic first download and same-baseline delta replay against official asset sizes and digests, restart without redownloading unchanged files, retain old evidence after a failed transfer, wait for a scheduled check while all archive modules are paused, and validate both Compose flavors and offline override. The standalone lab remains manual.

### Automatic archive Docker acceptance (December 28, 2026)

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
