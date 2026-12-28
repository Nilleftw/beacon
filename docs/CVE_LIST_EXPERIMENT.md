# CVE List-only experiment

**Experimental, disposable installation only.** This branch is not a release or an upgrade path. It isolates the official [CVE List V5](https://github.com/CVEProject/cvelistV5) CNA record from all existing advisory, KEV, firmware/lifecycle and vendor checker sources. Use synthetic inventory only. Records retain their source link, original bytes and SHA-256 evidence. The CVE List is used under the [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse); the CVE Project maintains the catalog and CNAs supply the records. The dataset itself is not distributed with Beacon.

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

## Disposable Compose installation (Docker validation pending)

Use a fresh checkout, new project, new volumes and different port. Never point the experiment at existing installation volumes or copy an existing .env. The operator password is entered interactively. The source archive must be readable by the container user; it is mounted read-only and the source worker has only the database network.

```sh
export COMPOSE_PROJECT_NAME=beacon-cvelist-lab
export BEACON_IMAGE=beacon:cvelist-lab
export BEACON_INSTALL_ENV_FILE=.env.cvelist-lab
export BEACON_CVE_LIST_ARCHIVE=/absolute/path/cves.zip
export COMPOSE_FILE="$PWD/compose.yaml:$PWD/compose.offline.yaml:$PWD/compose.cvelist-lab.yaml"
export COMPOSE_PROFILES=
./deploy/start.sh --configure-only --port 19446
docker compose --env-file .env.cvelist-lab up -d --no-build db setup web evaluator cvelist
docker compose --env-file .env.cvelist-lab logs -f cvelist
```

The GUI is bound to https://127.0.0.1:19446 on the server. Use a private authorized SSH tunnel if needed. Import synthetic devices through the normal inventory workflow; no customer inventory is required. The source is manually refreshed, not a scheduled live feed. To repeat the baseline or apply an official same-day delta, set `BEACON_CVE_LIST_ARCHIVE` to its absolute inner/archive path and run `docker compose --env-file .env.cvelist-lab run --rm --no-deps cvelist`. Missing days require a fresh baseline; a delta cannot repair an incomplete baseline. Do not mix other advisory workers, integrations or real data into the lab. Reports/notifications/backup portability and full Docker lifecycle are not qualified for this experiment.

## Findings from the initial actual baseline

- 454,611 records inspected; 19,590 rejected, 220,801 outside the publication window, 2 parse failures (CVE-2022-38370 and CVE-2022-38369); 3,248 eligible published CVEs imported into an isolated PostgreSQL database.
- 11 synthetic inventory entries, 1,212 real evaluation jobs completed: 184 affected, 114 not affected, 914 unknown. These are **source-declared** decisions, not a vendor-validated ground truth. Only 19 affected decisions had an explicit source-declared fix.
- Fortinet: 600 CVEs; 599 include solutions. Cisco: 1,013 CVEs; none in this snapshot's selected records have a CNA solutions field. Juniper and Palo Alto have 471 and 227 records, respectively, but their tested version dialects/qualifiers were not resolved. A CVE list is not by itself a firmware compatibility catalog.
- Evidence is deliberately conservative: exact product and installed version, explicit supported range syntax, no unresolved hardware/platform/component qualifiers and no contradictory records. Missing entries never prove safety. An explicit fixed version is not a confirmed compatible upgrade for the device model. CVSS 3.1 is projected when unambiguous; other scoring formats remain to be implemented.

Next: compare matches and fixes against representative official vendor advisories, inventory identities and verified model/firmware catalogs. Discover searchable vendor/product names from the catalog, but distinguish available records from supported matching and supported hardware. Model-specific exposure and upgrade compatibility require verified vendor evidence. Do not fabricate a device catalog from CVE names.
