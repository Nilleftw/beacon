# Public vendor catalog: PAN-OS pilot

This is an experimental, disposable installation layered on the CVE List lab, not a release. The selector now drives a real shared catalog worker rather than a hard-coded five-model/two-version set. The selector's existing retained CVE archive and delta backfill remain unchanged; the catalog worker does not ingest another PSIRT feed.

## Install

Use a fresh isolated project following [CVE List experiment](CVE_LIST_EXPERIMENT.md). The optional catalog worker is included in `compose.cvelist-lab.yaml`:

```sh
docker compose --env-file .env.cvelist-lab up -d --no-build db setup web evaluator cvelist vendor-catalog
```

The catalog worker needs HTTPS egress to the fixed, public Palo Alto documentation hosts. The CVE List worker remains on the internal database network. The new worker uses the existing restricted ingestion role and does not have direct access to assets, tenants, accounts or model identities; a narrowly scoped security-definer routine inserts public model names only, without modifying existing identities, aliases or observations. No device connection, paid subscription, support credentials or firmware binary downloads are involved.

Under Settings → System status → CVE List vendors, enable Palo Alto Networks. The catalog worker checks the selection, fetches the applicable source documents and refreshes daily; a failed refresh retains the last valid snapshot and retries after 15 minutes. A paused vendor is not fetched, and catalog data is retained. The API exposes separate source readiness, model/release counts, compatibility and lifecycle coverage. The model picker and firmware catalog use synchronized data; free-text installed-version entry remains available.

## Public source coverage

- [Compatibility matrix](https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-os-releases-by-model/palo-alto-networks-next-gen-firewalls): exact model rows, explicit model enumerations and minimum firmware per train. The 12.1 header footnote is applied. Unresolved product families and qualifiers are not turned into invented SKUs.
- [Official documentation sitemap](https://docs.paloaltonetworks.com/sitemap.xml): version-specific PAN-OS release-note URLs; these identify documented versions, not availability of a firmware image or an approved upgrade path.
- [Hardware end-of-life table](https://www.paloaltonetworks.com/services/support/end-of-life-announcements/hardware-end-of-life-dates): exact hardware end-of-sale and end-of-life dates, including explicitly enumerated models within a series. A lifecycle-only device without matrix evidence remains recordable, but no compatible version is invented.

On 2026-12-28 these live sources yielded **83 explicit model names, 70 with train compatibility, 648 documented versions, and 36 model lifecycle records**. Nine source groups remain unresolved. All source URLs and SHA-256 digests are retained in the snapshot. Model compatibility is deliberately limited to documented trains and minimum software versions; release-note existence and compatible train do not prove a direct upgrade path. An advisory's first-fixed version remains distinct from upgrade compatibility. PA-220 is never offered a PAN-OS 11.x fix.

## Acceptance

- Selector off does not make vendor network requests. Enable triggers catalog retrieval separately from the retained CVE backfill.
- No duplicate models or destructive merge; public names colliding with previously recorded private aliases are left intact. No customer information is sent to the vendor.
- Release sorting and model selection preserve exact hotfix versions. PA-501's documented minimum 12.1.4-h2 rejects earlier hotfixes; PA-220 has only 10.1/10.2 matrix evidence.
- Failed, malformed or unavailable source retains last-known-good payload, reports failure and retries. Unknown hardware and missing release evidence do not imply safety.
- Resource usage: one additional shared catalog worker, not a new container per manufacturer.

Not yet implemented: dynamic arbitrary vendor discovery, live CVE archive acquisition/continuity verification, additional catalog adapters (Juniper, Ubiquiti, etc.), full product family/SKU expansion, exact firmware-file availability, or verified model-specific upgrade paths. The current lab uses operator-verified archive snapshots. Keep the existing PSIRT-backed production workflow unchanged until matching and catalog coverage are qualified.
