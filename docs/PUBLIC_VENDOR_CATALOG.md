# Public vendor catalog: PAN-OS, UniFi and Junos

This is an experimental, disposable installation layered on the CVE List lab, not a release. The selector now drives a real shared catalog worker rather than a hard-coded five-model/two-version set. The selector retains the CVE archive and delta backfill independently of the catalog worker; the catalog worker does not ingest another PSIRT feed.

## Install

Use a fresh isolated project following [CVE List experiment](CVE_LIST_EXPERIMENT.md). The optional catalog worker is included in `compose.cvelist-lab.yaml`:

```sh
docker compose --env-file .env.cvelist-lab up -d --no-build db setup web evaluator cvelist vendor-catalog
```

The catalog worker needs HTTPS egress to fixed public Palo Alto, Ubiquiti and Juniper documentation/download-list hosts. The CVE List worker remains on the internal database network. The new worker uses the existing restricted ingestion role and does not have direct access to assets, tenants, accounts or model identities; a narrowly scoped security-definer routine inserts public model names only, without modifying existing identities, aliases or observations. No device connection, paid subscription, support credentials or firmware binary downloads are involved.

Under Settings → System status → Vendor modules, enable Palo Alto Networks, Ubiquiti or Juniper. The catalog worker checks the selection, fetches the applicable source documents and refreshes daily (UniFi weekly because its product-specific download listings require more requests); a failed refresh retains the last valid snapshot and retries after 15 minutes. A paused vendor is not fetched, and catalog data is retained. If the operator pauses while a catalog request is in flight, its result is not published and the state is paused rather than failed. The API exposes separate source readiness, model/release counts, compatibility and lifecycle coverage. The model picker and firmware catalog use synchronized data; free-text installed-version entry remains available.

## Public source coverage

### Palo Alto Networks

- [Compatibility matrix](https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-os-releases-by-model/palo-alto-networks-next-gen-firewalls): exact model rows, explicit model enumerations and minimum firmware per train. The 12.1 header footnote is applied. Unresolved product families and qualifiers are not turned into invented SKUs.
- [Official documentation sitemap](https://docs.paloaltonetworks.com/sitemap.xml): version-specific PAN-OS release-note URLs; these identify documented versions, not availability of a firmware image or an approved upgrade path.
- [Hardware end-of-life table](https://www.paloaltonetworks.com/services/support/end-of-life-announcements/hardware-end-of-life-dates): exact hardware end-of-sale and end-of-life dates, including explicitly enumerated models within a series. A lifecycle-only device without matrix evidence remains recordable, but no compatible version is invented.

On 2026-12-28 these live sources yielded **83 explicit model names, 70 with train compatibility, 648 documented versions, and 36 model lifecycle records**. Nine source groups remain unresolved. All source URLs and SHA-256 digests are retained in the snapshot. Model compatibility is deliberately limited to documented trains and minimum software versions; release-note existence and compatible train do not prove a direct upgrade path. An advisory's first-fixed version remains distinct from upgrade compatibility. PA-220 is never offered a PAN-OS 11.x fix.

### Ubiquiti

- [Official UniFi download catalog](https://www.ui.com/download/unifi) publishes searchable exact models and product slugs. Beacon reads the server-rendered JSON metadata, never executes vendor JavaScript or downloads firmware binaries.
- The [product-specific download listing](https://www.ui.com/download/software/udm-pro) establishes each firmware/model pair. Beacon checks the exact product heading, uses the listed enabled firmware rows and keeps publicly listed application versions separate from hardware firmware. Per-model source links and SHA-256 page digests are retained. The bounded worker uses at most four concurrent requests; no guessed product URLs beyond vendor-published slugs.
- Live snapshot on December 28, 2026: 158 hardware model entries (155 with documented releases), 393 product/version entries (147 UniFi OS, 88 AP, 64 switch, 27 gateway, 57 Network Application and 10 OS Server), 2,537 documented hardware model/version pairs. Three models had no verified download-page evidence. A missing page or download does not prove incompatibility. No vendor hardware lifecycle dates are claimed.
- [CVE-2026-47369](https://www.cve.org/CVERecord?id=CVE-2026-47369) and [CVE-2026-55116](https://www.cve.org/CVERecord?id=CVE-2026-55116) document model-specific and family-specific scopes. A UDM-Pro, Express, Cloud Gateway and Network Application are not interchangeable. The matcher uses reviewed exact group memberships and modeled identities, not filename inference. A single explicit simple semver interval beginning at 0 with CNA default unaffected confirms the cutoff; contradictory, qualified or unmatched observations remain Unknown. CVE-2026-77541 confirms the Network Application 10.5.67 floor. Other UniFi products, UISP and unverified aliases are not claimed covered.

### Juniper

- [Feature Explorer product/software/release matrix](https://apps.juniper.net/feature-explorer/product-software-release-info.html) provides explicit hardware-model/release pairs. Junos OS and Junos OS Evolved are separate products. Group labels are not expanded. Exact source EOL flags are shown as vendor labels, not inferred dates or support contracts.
- Live snapshot on December 28, 2026: 119 exact Junos OS models, 601 releases, 10,502 pairs; 31 Junos OS Evolved model entries, 63 releases, 712 pairs. 41 Junos OS model entries carry an EOL flag. 12 ambiguous grouped labels remain unresolved. Model entries can overlap between the distinct OS products. Feature Explorer coverage is not a complete firmware image archive or upgrade path.
- [CVE-2026-102178](https://www.cve.org/CVERecord?id=CVE-2026-102178) supplies explicit service-release/respin thresholds; 23.4R2-S8.12 is affected, 23.4R2-S8.13 is unaffected; 23.4R3 remains Unknown. The comparison preserves maintenance and service-release numbers, only acknowledges explicit default-status on the same maintenance release, and does not infer a future branch fix. Qualified platform CVEs such as [CVE-2025-52981](https://www.cve.org/CVERecord?id=CVE-2025-52981) remain Unknown even if an SRX model appears in inventory, because the CNA description narrows scope beyond its platform field. Comma-separated bounds, unsupported version formats and unresolved model conditions remain Unknown.

## Acceptance

- Selector off does not make vendor network requests. Enable triggers catalog retrieval separately from the retained CVE backfill.
- No duplicate models or destructive merge; public names colliding with previously recorded private aliases are left intact. No customer information is sent to the vendor.
- Release sorting and model selection preserve exact hotfix versions. PA-501's documented minimum 12.1.4-h2 rejects earlier hotfixes; PA-220 has only 10.1/10.2 matrix evidence.
- Failed, malformed or unavailable source retains last-known-good payload, reports failure and retries. Unknown hardware and missing release evidence do not imply safety.
- Resource usage: one additional shared catalog worker, not a new container per manufacturer.

Not yet implemented: dynamic arbitrary vendor discovery, live CVE archive acquisition/continuity verification, complete vendor/product family and SKU expansion, Ubiquiti support dates, Juniper model-specific dated lifecycle evidence, full hardware/feature-qualified Junos matching, exact firmware-file availability, or verified upgrade paths. The current lab uses operator-verified archive snapshots. Keep the existing PSIRT-backed production workflow unchanged until matching and catalog coverage are qualified.
