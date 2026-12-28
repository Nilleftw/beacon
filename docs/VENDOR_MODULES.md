# Vendor modules (development candidate)

## Scope

All six fully implemented vendors can be managed together under **Settings → System status → Vendor modules** when the hybrid candidate is configured. Existing vulnerability sources remain authoritative:

| Vendor | Advisory source | Catalog and enrichment |
| --- | --- | --- |
| Fortinet | Current and historical Fortinet PSIRT | FortiOS and product release metadata, lifecycle |
| Cisco | Existing Cisco PSIRT incremental and historical workflows | Product firmware metadata, ASA lifecycle, optional Cisco Software Checker |
| Microsoft | MSRC Windows Server updates | Existing Windows Server matching |
| Palo Alto Networks | CVE List CNA evidence | Public PAN-OS models, documented releases and lifecycle |
| Ubiquiti | CVE List CNA evidence | Public UniFi model and download metadata |
| Juniper | CVE List CNA evidence | Public Junos OS and Evolved model/release data |

Generic experimental CVE List identities are **not** presented as fully supported modules in a hybrid deployment. The standalone CVE List lab is unchanged and remains disposable. Its experimental Fortinet/Cisco CVE imports must never be enabled alongside native PSIRT.

Existing native modules default to enabled on migration from v0.1.3. New archive-backed modules default to off. Module state is stored in PostgreSQL and included in normal database backups. On a new installation, optionally set `BEACON_INITIAL_VENDOR_MODULES` to a comma-separated list such as `fortinet,cisco,microsoft` or `none`. For the hybrid overlay, the three new vendor identifiers are also accepted: `palo_alto,ubiquiti,juniper`. This setting is applied only during initial setup and never overrides saved selections on a restart or upgrade.

## Behavior

- An Operator can enable or pause each module; other authenticated roles can view status. Mutating requests use existing CSRF protections; completed state changes are recorded in the installation audit log.
- Pausing prevents new native sync cycles. An already-running native batch may finish. Existing vendor evidence, device models, firmware catalog entries, findings, work history, assignments and individual source preferences remain intact.
- A paused module does not publish new CVE List revisions after pause returns, and its temporary source index is released when the batch stops. Its automatic public catalog refresh is also paused.
- Restarting or enabling a native module resumes the existing source logic, including configured history windows. A previously disabled optional product catalog or Software Checker stays disabled; enabling a module does not enable authenticated enrichment or overwrite other source preferences.
- Microsoft manual sync requests are rejected while its module is paused; pending requests and automatic-sync settings are retained for reactivation.
- CISA KEV is a shared enrichment feed, not a vendor module. Retained findings can still be assessed and displayed while a vendor's new sync is paused.
- Offline deployments may have workers unavailable because of Compose profiles. A saved enabled selection does not imply network connectivity or an active worker.

The public-only firmware and lifecycle workers, and the optional Cisco Checker, remain outside the database network. The existing web and offline evaluator publish an atomic, bounded projection of the three native on/off flags and a timestamp to a dedicated shared volume. Egress-only readers mount it read-only; it contains no credentials, inventory or customer identifiers. Missing/expired state fails closed. Native PSIRT and MSRC workers read the database directly. No additional worker per manufacturer is introduced.

## Isolated hybrid candidate

**Not a release, not verified on the live installation.** Use a fresh disposable project and synthetic or public evidence. The hybrid overlay combines the standard native services with the two shared archive/catalog workers. It does not disable native PSIRT or MSRC and excludes the legacy native manufacturers from the archive worker. The importer remains network-isolated.

Use the verified archive preparation instructions in [CVE List experiment](CVE_LIST_EXPERIMENT.md). The root source Compose files support:

```sh
export COMPOSE_PROJECT_NAME=beacon-hybrid-test
export BEACON_IMAGE=beacon:hybrid-test
export BEACON_INSTALL_ENV_FILE=.env.hybrid-test
export COMPOSE_FILE="$PWD/compose.yaml:$PWD/compose.vendor-modules.yaml"
export BEACON_CVE_LIST_ARCHIVE=/absolute/path/cves.zip
export BEACON_INITIAL_VENDOR_MODULES=none
./deploy/start.sh --configure-only --port 19461
docker compose --env-file .env.hybrid-test up -d --no-build
```

Open the module table, select native and archive modules independently and inspect state. If using the normal configuration without this overlay, only the three native modules are provisioned. The archive-backed modules require the retained baseline at present; a production automatic archive acquisition/update path is still outstanding. Do not copy the disposable lab override into an existing installation. The existing image release configuration is unchanged until an explicitly validated release.

## Verified local candidate results

On the pinned December 28, 2026 archive (454,611 records, two existing parse failures), an isolated PostgreSQL 16.2 hybrid replay imported exactly 837 new advisories: Juniper 471, Palo Alto Networks 227 and Ubiquiti 139. Three pre-existing synthetic native vendor revisions were retained byte-for-byte; no legacy CVE List revisions were imported. The run took 49.78 seconds and increased database size by 4.12 MiB before evaluation of real inventory. With all archive modules paused a missing archive was not opened. These are local process/database measurements, not Docker resource measurements.

The v0.1.3 schema (0107) to candidate migration test preserved exact existing rows in inventory, advisories, revision evidence, findings, evaluation history, workflow, grants and audit history. All native modules defaulted enabled and archive modules off. Native sync workers, restricted source roles, real Operator/Viewer authentication and CSRF, public-only projection and module pause/resume were tested separately. The rendered Carbon interface was verified with synthetic test data; the offline pilot was not inspected.

## Remaining Docker acceptance

Run on a disposable beacon-dev project using the exact candidate image, not the pilot and not the current release volumes. Compare all-off, one native and one archive module enabled, and all six enabled:

- Confirm no extra per-vendor service, correct egress boundaries and no archive indexing with all archive-backed modules off.
- Measure container count, peak and idle RSS, startup time, catalog requests, source archive disk use and PostgreSQL growth.
- Simulate a normal v0.1.3 → candidate upgrade after a verified backup, with only synthetic data: preserve the database, user preferences, existing findings, work and audit history. Confirm the three prior native sources are enabled by default.
- Toggle each module, restart and verify saved state, history, source health, and matching. Verify egress-only catalog workers have no database credentials; CISA KEV and assessment of retained evidence continue independently.
- Verify actual Docker source mounts and the standalone lab still work. Complete the production archive acquisition/update design before general release.
