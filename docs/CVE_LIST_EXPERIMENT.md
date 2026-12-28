# CVE List-only experiment

**Experimental, disposable installation only.** This standalone lab is not an upgrade path. Use the [standard vendor modules](VENDOR_MODULES.md) for ordinary installations. It isolates the official [CVE List V5](https://github.com/CVEProject/cvelistV5) CNA record from all existing advisory, KEV, firmware/lifecycle and vendor checker sources. Use synthetic inventory only. Records retain their source link, original bytes and SHA-256 evidence. The CVE List is used under the [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse); the CVE Project maintains the catalog and CNAs supply the records. The dataset itself is not distributed with Beacon.

## Reproduce the coverage experiment

Download the official inner ZIP from the daily baseline release (the outer archive contains `cves.zip`). For the measured baseline on 2026-12-28:

```sh
curl -fL -o baseline.zip 'https://github.com/CVEProject/cvelistV5/releases/download/cve_2026-12-28_0900Z/2026-12-28_all_CVEs_at_midnight.zip.zip'
echo '344971544436aeff2eee1a01fcf6d18f0174c6ff224962a0c291cc0d32490b22  baseline.zip' | sha256sum -c
unzip -p baseline.zip cves.zip > cves.zip
```

With the repository's locked Python environment installed (`uv sync --locked`), scan the archive with no database or network access:

```sh
uv run --no-sync python -m tools.cvelist_lab /absolute/path/cves.zip \
  --inventory tests/fixtures/cvelist-lab/synthetic-inventory.json
```

By default, the experiment considers records published from 2024 onwards, with exact recognized CNA vendor names for Fortinet, Cisco, Juniper, Palo Alto Networks, Ubiquiti, MikroTik, Netgate, HPE, Extreme Networks and Clavister. `--vendors` selects a subset; `--since-year` changes the time window. Counts are based on explicit CNA product identities, not CNA organization names or keywords. Product counts are not a hardware catalog or a promise of complete support.

## Disposable Compose installation

Use a fresh checkout, new project, new volumes and different port. Never point the experiment at existing installation volumes or copy an existing .env. The operator password is entered interactively. The source archive must be readable by the container user; it is mounted read-only and the source worker has only the database network.

```sh
export COMPOSE_PROJECT_NAME=beacon-pan-local
export BEACON_IMAGE=beacon:pan-local
export BEACON_INSTALL_ENV_FILE=.env.cvelist-lab
export BEACON_CVE_LIST_ARCHIVE=/absolute/path/cves.zip
export COMPOSE_FILE="$PWD/compose.yaml:$PWD/compose.offline.yaml:$PWD/compose.cvelist-lab.yaml"
export COMPOSE_PROFILES=
./deploy/start.sh --configure-only --port 19459
docker build --build-arg BEACON_BUILD_REVISION="$(git rev-parse HEAD)" -t "$BEACON_IMAGE" .
docker compose --env-file .env.cvelist-lab up -d --no-build db setup web evaluator cvelist vendor-catalog
docker compose --env-file .env.cvelist-lab logs -f cvelist
```

Open https://127.0.0.1:19459 on the server. Under Settings → System status → Vendor modules, search by vendor and enable each desired source. Fresh databases start with every vendor off. Existing imported CVE List vendors are retained on migration. Only an Operator may change the selections. The worker polls selections every three seconds and opens the retained archive only when an enabled module needs a backfill. It keeps records for the pending vendors only and releases the temporary index after the batch. Pausing keeps history; each CVE database transaction checks the module selection under a row lock before writing. An already-open transaction can finish before the pause returns. Re-enabling replays retained revisions in update order, skipping previously stored or older evidence.

To include deltas, put the applicable official delta ZIP files for this baseline in a dedicated directory in chronological filename order. Export BEACON_CVE_LIST_DELTAS as its absolute path and append `:$PWD/compose.cvelist-deltas.yaml` to COMPOSE_FILE. Recreate the cvelist service after changing the archive set. Only these read-only mounts supply history. The operator must verify provenance and continuity. Missing days require a fresh baseline. There is no live downloader. Use the selector worker for database imports. The standalone command above is for offline measurement.

For Palo Alto, enabling the vendor also starts independent automatic public model, release and lifecycle synchronization; see [Public vendor catalog](PUBLIC_VENDOR_CATALOG.md). The optional catalog worker requires public HTTPS egress. The later UniFi and Junos adapters are documented in the public vendor catalog guide.

Available counts are scoped published CVEs in each module’s last indexed snapshot. Off modules are never indexed proactively; their counts remain unset or are labeled as last indexed. Retained counts include historical records. The default Advisories view is Work remaining and requires an open or unresolved assessment. Choose All to browse the catalog. In the reference fixture Clavister (2), Extreme Networks (10), and HPE (724) have no candidate vendor/product pairs. The selector covers ten recognized vendor identities. It cannot discover arbitrary new names.

## Findings from the initial actual baseline

- 454,611 records inspected; 19,590 rejected, 220,801 outside the publication window, 2 parse failures (CVE-2022-38370 and CVE-2022-38369); 3,248 eligible published CVEs imported into an isolated PostgreSQL database.
- 11 synthetic inventory entries, 1,212 real evaluation jobs completed: 184 affected, 114 not affected, 914 unknown. These are **source-declared** decisions, not a vendor-validated ground truth. Only 19 affected decisions had an explicit source-declared fix.
- Fortinet: 600 CVEs; 599 include solutions. Cisco: 1,013 CVEs; none in this snapshot's selected records have a CNA solutions field. Juniper and Palo Alto have 471 and 227 records, respectively, but their tested version dialects/qualifiers were not resolved. A CVE list is not by itself a firmware compatibility catalog.
- Evidence is deliberately conservative: exact product and installed version, explicit supported range syntax, no unresolved hardware/platform/component qualifiers and no contradictory records. Missing entries never prove safety. An explicit fixed version is not a confirmed compatible upgrade for the device model. CVSS 3.1 is projected when unambiguous; other scoring formats remain to be implemented.

## PAN-OS replay

The revised matcher on the same baseline and 11 synthetic observations gives 230 affected, 116 not affected, 866 unknown, and 35 explicit fixes across 1,212 pairs. Only PAN-OS changed, from 108 unknown to 46 affected, 2 not affected and 60 unknown. The additional 16 declared fixes are maintenance-specific. See [validation and limitations](PANOS_VALIDATION.md). Scenario-specific scores stay in CNA evidence. Only a single unqualified base score can populate the base field. No second PSIRT feed was added.

The multivendor catalog candidate extends the same isolated worker to UniFi and Junos. See [Public vendor catalog](PUBLIC_VENDOR_CATALOG.md) for precise scope, source provenance and remaining matching limitations. It does not change the retained archive acquisition or production PSIRT flow.


## Module footprint measurements

The pinned, SHA-256-verified baseline above contains 454,611 records. The inner archive is approximately 752 MiB. The selector worker is intentionally isolated from egress. This laboratory format still requires the full shared archive on the host for any selected CVE module; selecting fewer vendors does not reduce the upstream archive size.

A local process-only scan on the same baseline (not a container or database benchmark) measured:

| Pending vendor modules | Records read | Relevant records retained in the temporary index | Index time | Peak process RSS | RSS after index release |
| --- | ---: | ---: | ---: | ---: | ---: |
| None | 0 | 0 | 0.00 s | 48 MiB | 48 MiB |
| Palo Alto | 454,611 | 227 | 44.71 s | 427 MiB | 87 MiB |
| Palo Alto, Ubiquiti, Juniper | 454,611 | 837 | 45.83 s | 445 MiB | 109 MiB |

Avoiding a second ZIP central-directory parse reduced the one-module peak from 738 MiB to 427 MiB in this environment. Python allocator retention and filesystem caching can make RSS different from the temporary index allocation. The worker holds no parsed archive between batches. The same image and two isolated worker services serve every vendor module; no additional Compose services are introduced by this change.

Before release, run the same all-off/one-on/all-three comparison with full Compose on a fresh isolated beacon-dev database: measure service count, peak and idle container RSS, startup time, catalog request count and DB growth. Confirm that pausing retains history and is displayed as intentional, not as a failed refresh. Do not conflate the CVE-only lab with the existing PSIRT-backed production installation. The subsequent standard installation implements automatic acquisition separately and avoids downloading the shared archive when no archive-backed module is selected.

For the separate standard six-vendor installation using the existing native PSIRT and MSRC feeds, see [Vendor modules](VENDOR_MODULES.md). Do not combine the standalone lab with a production database.
