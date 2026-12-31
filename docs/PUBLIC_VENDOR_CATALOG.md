# Public vendor catalog and lifecycle evidence

The public catalogs are available in the standard nine-module installation; see [Vendor modules](VENDOR_MODULES.md) for automatic archive operation. The original isolated CVE List lab below is retained for reproducing historical experiments. The catalog worker uses public metadata, not another PSIRT feed.

## Reproduce the original catalog lab

Use a fresh isolated project following [CVE List experiment](CVE_LIST_EXPERIMENT.md). The optional catalog worker is included in `compose.cvelist-lab.yaml`:

```sh
docker compose --env-file .env.cvelist-lab up -d --no-build db setup web evaluator cvelist vendor-catalog
```

The catalog worker needs HTTPS egress to fixed public manufacturer documentation and download-list hosts; see [Network requirements](NETWORK.md). The CVE List worker remains on the internal database network. The new worker uses the existing restricted ingestion role and does not have direct access to assets, tenants, accounts or model identities; a narrowly scoped security-definer routine inserts public model names only, without modifying existing identities, aliases or observations. No device connection, paid subscription, support credentials or firmware binary downloads are involved.

Under Settings → Sources → Vendors, enable Palo Alto Networks, Ubiquiti or Juniper. The catalog worker checks the selection, fetches the applicable source documents and refreshes daily (UniFi weekly because its product-specific download listings require more requests); a failed refresh retains the last valid snapshot and retries after 15 minutes. A paused vendor is not fetched, and catalog data is retained. If the operator pauses while a catalog request is in flight, its result is not published and the state is paused rather than failed. The API exposes separate source readiness, model/release counts, compatibility and lifecycle coverage. The model picker and firmware catalog use synchronized data; free-text installed-version entry remains available.

## Public source coverage

### Palo Alto Networks

- [Compatibility matrix](https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-os-releases-by-model/palo-alto-networks-next-gen-firewalls): exact model rows, explicit model enumerations and minimum firmware per train. The 12.1 header footnote is applied. Unresolved product families and qualifiers are not turned into invented SKUs.
- [Official documentation sitemap](https://docs.paloaltonetworks.com/sitemap.xml): version-specific PAN-OS release-note URLs; these identify documented versions, not availability of a firmware image or an approved upgrade path.
- [Hardware end-of-life table](https://www.paloaltonetworks.com/services/support/end-of-life-announcements/hardware-end-of-life-dates): exact hardware end-of-sale and end-of-life dates, including explicitly enumerated models within a series. A lifecycle-only device without matrix evidence remains recordable, but no compatible version is invented.

On 2026-12-28 these live sources yielded **83 explicit model names, 70 with train compatibility, 648 documented versions, and 36 model lifecycle records**. A follow-up on 2026-12-29 verified 649 documented versions, 36 exact Last Supported OS train statements and 24 branch timelines from the [PAN-OS and Panorama software EOL summary](https://www.paloaltonetworks.com/services/support/end-of-life-announcements/end-of-life-summary). Standard and extended support dates are shown separately as the general software timeline, not a device-specific support state. A vendor-designated last supported OS can have extended support until the specific hardware EOL date; contract and model exceptions still require review. Nine source groups remain unresolved. All source URLs and SHA-256 digests are retained in the snapshot. Model compatibility is deliberately limited to documented trains and minimum software versions; release-note existence and compatible train do not prove a direct upgrade path. An advisory's first-fixed version remains distinct from upgrade compatibility. PA-220 is never offered a PAN-OS 11.x fix.

### Ubiquiti

- [Official UniFi download catalog](https://www.ui.com/download/unifi) publishes searchable exact models and product slugs. Beacon reads the server-rendered JSON metadata, never executes vendor JavaScript or downloads firmware binaries.
- The [product-specific download listing](https://www.ui.com/download/software/udm-pro) establishes each firmware/model pair. Beacon checks the exact product heading, uses the listed enabled firmware rows and keeps publicly listed application versions separate from hardware firmware. Per-model source links and SHA-256 page digests are retained. The bounded worker uses at most four concurrent requests; no guessed product URLs beyond vendor-published slugs.
- Live snapshot on December 28, 2026: 158 hardware model entries (155 with documented releases), 393 product/version entries (147 UniFi OS, 88 AP, 64 switch, 27 gateway, 57 Network Application and 10 OS Server), 2,537 documented hardware model/version pairs. Three models had no verified download-page evidence. A missing page or download does not prove incompatibility. The [official UniFi Vintage and Legacy list](https://help.ui.com/hc/en-us/articles/1500001268521-Ubiquiti-s-Vintage-and-Legacy-Products) provides explicit statuses, not dates. On December 29 it matched three existing model identities and explicitly grouped nine otherwise unlisted AP SKUs (12 exact lifecycle records total). Lifecycle-only entries have no documented release compatibility. Legacy means updates have stopped; Vintage still receives critical fixes and security updates. Unknown, grouped or unresolved variants are not assigned a status. No hardware support date is inferred.
- Lifecycle retrieval uses the [documented anonymous Help Center article endpoint](https://developer.zendesk.com/api-reference/help_center/help-center-api/articles/#show-article-by-locale) on `help.ui.com`, verifies the article identity and hashes the received JSON. On December 30, the public API returned 33 exact Legacy/Vintage statuses; a selected Protect camera catalog refresh verified 13 model identities, 20 releases, 107 documented model/version pairs and four exact Vintage camera statuses. If the lifecycle lookup is unavailable, verified release/model data still refreshes; prior exact statuses are retained and explicitly marked as such. Missing lifecycle evidence remains unverified.
- [CVE-2026-47369](https://www.cve.org/CVERecord?id=CVE-2026-47369) and [CVE-2026-55116](https://www.cve.org/CVERecord?id=CVE-2026-55116) document model-specific and family-specific scopes. A UDM-Pro, Express, Cloud Gateway and Network Application are not interchangeable. The matcher uses reviewed exact group memberships and modeled identities, not filename inference. A single explicit simple semver interval beginning at 0 with CNA default unaffected confirms the cutoff; contradictory, qualified or unmatched observations remain Unknown. CVE-2026-77541 confirms the Network Application 10.5.67 floor. Other UniFi products, UISP and unverified aliases are not claimed covered.

### Juniper

- [Feature Explorer product/software/release matrix](https://apps.juniper.net/feature-explorer/product-software-release-info.html) provides explicit hardware-model/release pairs. Junos OS and Junos OS Evolved are separate products. Group labels are not expanded. Exact source EOL flags are shown as vendor labels, not inferred dates or support contracts.
- Live snapshot on December 28, 2026: 119 exact Junos OS models, 601 releases, 10,502 pairs; 31 Junos OS Evolved model entries, 63 releases, 712 pairs. 41 Junos OS model entries carry an EOL flag. 12 ambiguous grouped labels remain unresolved. Model entries can overlap between the distinct OS products. Feature Explorer coverage is not a complete firmware image archive or upgrade path. The December 29 follow-up verified 103 Junos OS and 23 Junos OS Evolved general software timelines from the [Junos OS milestones](https://support.juniper.net/support/eol/software/junos/) and [Junos OS Evolved milestones](https://support.juniper.net/support/eol/software/junosevo/). General engineering/support dates do not resolve model- or SKU-specific exceptions. Exact model hardware dates were verified for MX150, MX204, QFX10002-60C and OCX1100 from the [M/MX Series](https://support.juniper.net/support/eol/product/m_series/), [QFX Series](https://support.juniper.net/support/eol/product/qfx_series/) and [OCX Series](https://support.juniper.net/support/eol/product/ocx_series/) milestone tables. No common EX/SRX/ACX base-model dates were derived from SKU variants; selected bundle names, ambiguous groups and conflicting dates are excluded.
- [CVE-2026-102178](https://www.cve.org/CVERecord?id=CVE-2026-102178) supplies explicit service-release/respin thresholds; 23.4R2-S8.12 is affected, 23.4R2-S8.13 is unaffected; 23.4R3 remains Unknown. The comparison preserves maintenance and service-release numbers, only acknowledges explicit default-status on the same maintenance release, and does not infer a future branch fix. Qualified platform CVEs such as [CVE-2025-52981](https://www.cve.org/CVERecord?id=CVE-2025-52981) remain Unknown even if an SRX model appears in inventory, because the CNA description narrows scope beyond its platform field. Comma-separated bounds, unsupported version formats and unresolved model conditions remain Unknown.

### Netgate pfSense

The public release table at [CE and Plus release history](https://docs.netgate.com/pfsense/en/latest/releases/versions.html)
identifies published edition-specific releases and support flags.
When pfSense Plus is selected, the worker also fetches the
[official appliance manual index](https://docs.netgate.com/pfsense/en/latest/solutions/index.html),
two exact rack-mount model manual pages for the 1537 and 1541 1U appliances,
and the [hardware lifecycle table](https://www.netgate.com/support/product-lifecycle).
On 2026-12-29 the verified sources yielded 79 edition-specific releases,
14 reviewed Plus model identities and seven exact hardware EOL dates.
Neither form factor nor a product family is inferred: for instance the
4200 MAX row is not applied to the generic 4200 model. No CE hardware catalog
is claimed. Hardware end of sale and EOL are distinct from software support:
Netgate explicitly continues supplying software updates for some
retired appliances. This metadata makes no claim that any specific software
release is compatible with a specific device.

### HPE Aruba and older Cisco IOS XE scope

The official HPE Aruba [consolidated AOS-CX 6300/6400 release notes](https://arubanetworking.hpe.com/techdocs/AOS-CX/Consolidated_RNs/6300-6400%20Release%20Notes/aos-cx-10-16-xx/products-supported.html)
provide exact product numbers and minimum firmware versions. The matching
[version history](https://arubanetworking.hpe.com/techdocs/AOS-CX/Consolidated_RNs/6300-6400%20Release%20Notes/aos-cx-10-16-xx/version-history-5.html)
provides dated releases. Beacon pairs these tables separately for 10.13–10.19.
The reviewed December 30 capture yielded 47 exact switch SKUs, 60 released
versions and 1,526 documented pairs. It excludes bundles, accessories,
unreviewed models and releases below the model minimum. Source withdrawal or
truncation of reviewed baseline rows marks refresh failed; the prior snapshot
remains visible until the source can be reviewed. Other AOS-CX platforms,
AOS-Switch firmware, lifecycle and upgrade paths remain unverified. AOS-Switch
advisory matching remains independent. No credentials or private portal access
are used.

The [Cisco IOS XE catalog](CISCO_IOSXE_CATALOG.md) adds only the verified
Catalyst 9500 17.15 and 17.18 platform/version scope. The older Catalyst 9200 17.12
release/image history is available but the reviewed model table lacks
introductory-release evidence. Supervisor-dependent chassis and unsupported
trains remain unverified.

## Acceptance

- Selector off does not make vendor network requests. Enable triggers catalog retrieval separately from the retained CVE backfill.
- No duplicate models or destructive merge; public names colliding with previously recorded private aliases are left intact. No customer information is sent to the vendor.
- Release sorting and model selection preserve exact hotfix versions. PA-501's documented minimum 12.1.4-h2 rejects earlier hotfixes; PA-220 has only 10.1/10.2 matrix evidence.
- Failed, malformed or unavailable source retains last-known-good payload, reports failure and retries. Unknown hardware and missing release evidence do not imply safety.
- Resource usage: one additional shared catalog worker, not a new container per manufacturer.

Not yet implemented: dynamic arbitrary vendor discovery, complete vendor/product family and SKU expansion, Ubiquiti support dates, broader Juniper exact SKU coverage, hardware-specific software support exceptions, full hardware/feature-qualified Junos matching, exact firmware-file availability, or verified upgrade paths. The standalone lab uses operator-verified archive snapshots. The standard installation uses the automatic verified cache and preserves the existing native PSIRT and MSRC feeds.

### Meraki MX, Z, MR and MS

- [Firmware version restrictions](https://documentation.meraki.com/Platform_Management/Product_Information/Compatibility_and_Firmware/Firmware_Upgrades/Product_Firmware_Version_Restrictions), [MR current release matrix](https://documentation.meraki.com/Wireless/Product_Information/Compatibility_and_Firmware/MR_Firmware_Release_Status_and_Nomenclature) and [MR release notes archive](https://documentation.meraki.com/Wireless/Product_Information/Compatibility_and_Firmware/MR_Firmware_Release_Notes) are public. Beacon hashes the exact source document; no Dashboard credentials or firmware downloads.
- Live verification December 30: MX two versions (12.1.2 on MX84; 18.107.13 explicitly running on MX84 and MX100 rather than the configured 18.211.x version); Z one version (18.107.2 on Z4); MR 32 version observations, with exact minimum runnable versions 28.6.1 on MR57 and 28.7.1 on MR28/MR78; MS seven version observations, no exact SKU pairs. The MS table declares series rather than model variants.
- Family-only releases are available for recording observed firmware, not model compatibility or remediation-target selection. Short train values, ambiguous slash groups and configured-but-not-running versions never create model/version pairs. Exact runnable-version evidence does not establish an upgrade path or link to a specific organisation's Dashboard availability. Advisory matching and independent hardware end-of-support evidence remain unchanged.
