# Advisory sources and coverage

Beacon imports public advisories and matches them against recorded
inventory. It does not probe devices or infer exposure from firmware alone.
Which releases and models can be matched depends on the evidence a vendor
publishes. Missing or ambiguous evidence remains unconfirmed.

| Source | What it provides | Important limit |
| --- | --- | --- |
| [Fortinet PSIRT](https://fortiguard.fortinet.com/psirt) | Advisory revisions with products, affected and fixed releases, and published severity and CVSS where available. | A missing score stays blank. Model and configuration qualifications still apply. |
| [Cisco CSAF](https://www.cisco.com/.well-known/csaf/provider-metadata.json) | Public advisory documents without credentials. Reviewed coverage includes Cisco IOS, IOS XE, ASA, FTD, reviewed ISE and AireOS and supported Meraki products. | Not every advisory includes a usable model or fixed-release boundary. Coverage is not a promise of complete history. |
| [Cisco Software Checker](CISCO_CHECKER.md) | Optional release-specific evidence through the authenticated openVuln API. | Requires a Cisco Client ID and Client Secret configured by an authorized Operator. Public Cisco advisories work without it. |
| [Microsoft MSRC](WINDOWS_SERVER.md) | Optional Windows Server CVRF revisions and LTSC release history. | Conventional x64 Server 2019, 2022 and 2025 builds. OS coverage does not establish WinRE coverage. |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | CNA advisory records for the selected Palo Alto Networks, Ubiquiti, Juniper and MikroTik modules, with public vendor model and release catalogs. | Reviewed product/version ranges only; unsupported conditions stay Unknown. Does not replace Fortinet PSIRT, Cisco PSIRT or MSRC. |
| [HPE Networking CSAF](https://csaf.arubanetworking.hpe.com/) | AOS-CX and AOS-Switch published vendor bulletin revisions and exact product statuses. | Gaps and qualified scope Unknown; see the independent AOS-CX release/model catalog. |
| [Netgate signed advisories](https://docs.netgate.com/advisories/) | Edition-specific pfSense CE/Plus security advisories, [release history](https://docs.netgate.com/pfsense/en/latest/releases/versions.html) and reviewed Plus [hardware retirement dates](https://www.netgate.com/support/product-lifecycle). | Verified vendor signatures; only explicit named release fixes; hardware retirement and current version support flags are not software end-of-support dates. |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Lists CVEs known to have been exploited. | A listing is about the CVE, not proof that a particular device is exposed. Not listed means absent from a verified catalog; Unavailable means evidence is missing. Neither implies safety. |

The Fortinet importer accepts the observed CSAF 2.0 and 2.1 advisory profiles. It preserves the original document, uses recognised product-status rules, and reads CVSS 3.1 from CSAF 2.1 metrics. It does not interpret all CSAF 2.1 extensions, infer missing scores, or treat unsupported product rules as proof of non-impact.

See [firmware matching](firmware-fix-matching.md) for how versions are compared.
Model and firmware lifecycle evidence is separate: end of support does not
make an unaffected device vulnerable, and it does not prove that no compatible
fix exists. A matching source record must support either conclusion.

## Product coverage

See the [product coverage audit and outstanding source gaps](PRODUCT_COVERAGE.md) for the independent capability register.

Initial Microsoft MSRC Windows Server support uses the public CVRF API and the official LTSC
monthly release catalog. See [Windows Server](WINDOWS_SERVER.md) for opt-in sync, revision
checks, exact product/build matching and conservative applicability limitations.

The Fortinet parser recognizes FortiOS (FortiGate), FortiProxy, FortiManager
(including Cloud), FortiAnalyzer (including Cloud and BigData), FortiAuthenticator,
FortiMail, FortiPAM, FortiRecorder, FortiVoice, FortiADC, FortiGuest, FortiPortal,
FortiAP families, FortiDeceptor, FortiExtender, FortiSandbox, FortiSwitch,
FortiSwitchManager, FortiWeb and platform-specific FortiClient entries.
FortiClient EMS is a separate inventory family. Recognizing a family is not
proof that every version/build or advisory can be evaluated.

Cisco matching is scoped to reviewed IOS/IOS XE, ASA (Adaptive Security
Appliance), FTD (Firewall Threat Defense), and Meraki MX, Z, MR and MS evidence.
APs, wireless controllers and switches may be in an IOS/IOS XE product tree;
Beacon does not treat an unknown Cisco family as an ASA vulnerability.

### Cisco Identity Services Engine

Use Cisco product `ise` or `Cisco ISE` with an explicit patch such as `3.3 P2`,
`3.3P2`, `3.3 Patch 2`, or `3.3.0 p2`. CSV import retains the original values. A bare
release, build number, hotfix suffix or ISE Passive Identity Connector
does not establish an ISE patch match.

The [reviewed CVE-2025-20131 CSAF](https://www.cisco.com/.well-known/csaf/2025/cisco-sa-ise-file-upload-qksx6c8g.json)
lists ISE at family level. Its Vulnerable Products note covers all configurations.
The Fixed Software table gives first fixes of 3.1 P10, 3.2 P7 and 3.3 P3.
Compare only within those branches. Other branches and changed document
digests require review. The [SAML advisory](https://www.cisco.com/.well-known/csaf/2025/cisco-sa-ise-auth-bypass-mvfkvqau.json)
requires configuration evidence and remains Unknown. These assessments use
public CSAF. The reviewed 2025 [ISE RCE](https://www.cisco.com/.well-known/csaf/2025/cisco-sa-ise-unauth-rce-zad2gnj6.json)
and [multiple vulnerability](https://www.cisco.com/.well-known/csaf/2025/cisco-sa-ise-multi-3vpsxoxo.json)
advisories differentiate configuration-dependent CVEs and published patch fixes;
2026 [XSS](https://www.cisco.com/.well-known/csaf/2026/cisco-sa-ise-xss-9tdh2kx.json)
and [XSS](https://www.cisco.com/.well-known/csaf/2026/cisco-sa-ise-xss-uz9vwrq.json)
reviews also distinguish exact affected patch leaves. Unsupported branches remain Unknown.

[Cisco Software Checker](https://developer.cisco.com/docs/psirt/obtain-advisory-by-software/)
does not list ISE or AireOS. Existing installations may need a historical
rescan to pick up previously skipped documents. The v5 historical and v2
incremental checkpoints automatically revisit previously skipped documents
within normal scan limits, retaining imported revisions and existing history.
Unchanged, unambiguous archived documents are verified again before reuse.

Do not consider a missing finding proof that an unsupported device or
uninterpretable advisory is unaffected. Firmware catalog sync and
advisory assessment are separate capabilities.

### Palo Alto Networks, Juniper and Ubiquiti

These opt-in modules use vendor-supplied CVE List CNA evidence and separate
public vendor catalogs. PAN-OS matching preserves release and maintenance
hotfix boundaries; Junos OS and Junos OS Evolved are distinct; reviewed
UniFi product families and model-specific scopes are not interchangeable.
Unsupported qualifiers, contradictory records and missing model/version evidence
remain Unknown. A declared fix is not proof of hardware compatibility or a
safe upgrade path. See [public vendor catalog](PUBLIC_VENDOR_CATALOG.md) and
[PAN-OS validation](PANOS_VALIDATION.md) for precise limits.

### HPE Aruba, MikroTik and Netgate

AOS-CX uses the official HPE Networking CSAF bulletin rather than duplicating
CVE List authority. The exact vendor-declared `ArubaOS-CX` family alias is
also recognized, with the same strict AOS-CX version rules. For example,
[HPESBNW05062](https://csaf.arubanetworking.hpe.com/2026/hpe_aruba_networking_-_hpesbnw05062.json)
explicitly marks 10.16.1000 affected and 10.16.1010 fixed; unlisted later
builds remain Unknown. Four-component range minimums in
[HPESBNW05059](https://csaf.arubanetworking.hpe.com/2026/hpe_aruba_networking_-_hpesbnw05059.json)
remain unresolved rather than normalized by guesswork. ArubaOS (AOS-8/10)
stays unsupported. AOS-Switch (AOS-S) has its own inventory identity and exact version grammar, based on the separate publisher family in
[HPESBNW05156](https://csaf.arubanetworking.hpe.com/2026/hpe_networking_-_hpesbnw05156.json).
All nine CVEs in that bulletin explicitly affect 16.11.0000–16.11.0031, with
16.11.0032 explicitly fixed. The official
[16.11 release history](https://arubanetworking.hpe.com/techdocs/AOS-Switch-RN/Content/16.11RN/16.11_Release_Overview.htm)
identifies KB, WC, YA, YB and YC firmware prefixes; these are accepted for
observed 16.11 versions only. No platform-specific upgrade compatibility or
later unlisted fixed build is inferred. Qualified/conflicting model ranges
and other version dialects remain Unknown. Independent firmware and lifecycle
catalog coverage remains unverified for both families. RouterOS uses selected
shared CVE records, but a confirmed assessment requires the reviewed scope and vendor corroboration described in
[RouterOS evidence](MIKROTIK_EVIDENCE.md). Netgate imports original signed pfSense
CE/Plus notices using the published signing identity and verifies explicit edition
bounds. Future or ambiguous software scopes and missing model compatibility
remain Unknown. See [module operation and precise limits](VENDOR_MODULES.md#hpe-aruba-mikrotik-and-netgate).

## Sync and coverage

Public Fortinet and Cisco advisory ingestion is separate from authenticated
Cisco Software Checker and firmware catalogs. In a matching online Compose
deployment the public feeds run automatically; they need no Cisco credentials.
When historical import is enabled, the history window is configurable to one,
two or three calendar years (current year plus previous years, default three).
Newest published advisories are prioritized; retained imported advisories are
not deleted by changing the window. Current-feed updates can still include
older revised notices. A prebuilt image must support the history worker before
it can be enabled in that stack.

In the app, **Settings → System status** shows source attempts, successes and
history progress where available. **Settings → Sources** manages supported
enrichment and product selection for advisory imports and available firmware or software release catalogs. Enable or pause the nine source modules under
**Settings → Sources → Vendors**. See [module operation](VENDOR_MODULES.md). A missing
worker or deployment setting can leave a source unavailable. A healthy service
does not establish complete feed coverage.

[Operations](OPERATIONS.md) describes freshness checks; [Compose](COMPOSE.md)
describes which services are started. See the [firmware catalog guide](fortios-release-catalog.md)
for release inventory and the [Cisco guide](CISCO_CHECKER.md) for optional
authenticated lookup.

## Fixture provenance

The public repository contains constructed offline fixtures, not a bulk copy of
vendor advisory pages or feeds. Synthetic CSAF, RSS and HTML inputs preserve
technical parser invariants, factual identifiers, version ranges and structure
where needed for deterministic regression coverage. Their hashes identify only
the test files, not current vendor advisories. Do not treat their contents as
live evidence or use them to make an operational vulnerability decision.

The Meraki parser uses narrow table and qualifier checks for its reviewed source
contract. Its regression fixture exercises the required factual values and
minimal syntax. The [Cisco source audit](../tools/audit_cisco_sources.py) lists the
vendor URLs used for independent verification. Installations fetch current data
from the source endpoints instead of shipping their contents.

### Catalyst IOS XE model restrictions

For the [CW9800 advisory](https://www.cisco.com/.well-known/csaf/2026/cisco-sa-wlc-dos-hnx5kgom.json),
record product `ios_xe`, model `CW9800H` or `CW9800M`, and the actual installed
release. Only reviewed models with exact affected releases qualify. The
[embedded controller advisory](https://www.cisco.com/.well-known/csaf/2025/cisco-sa-wlc-file-uplpd-rhzg9ufc.json)
covers reviewed C9800 hardware/cloud models and exact IOS XE 17.12 releases.
The [Catalyst 9200 secure boot advisory](https://www.cisco.com/.well-known/csaf/2026/cisco-sa-xe-secureboot-bypass-b6uyxysz.json)
uses reviewed 9200 models and exact 17.9 releases. Missing models remain Unknown
for these scoped reviews. Other legacy IOS XE advisory forms may rely on
software-only structured evidence when a model is not required by the existing
matcher; verify the source and actual model before operational decisions.
A switch or AP model alone cannot establish that it runs a wireless controller.
No AireOS or AP assessment is inferred from IOS XE controller evidence.

The [Catalyst 9000 advisory](https://www.cisco.com/.well-known/csaf/2025/cisco-sa-cat9k-ptmd7bgy.json)
requires port configuration evidence. A matching C9300-48P and release
alone remain Unknown until the trunk, TrustSec or MACsec condition is verified.

### Legacy Cisco wireless controllers (AireOS)

Record product `aireos` / `Cisco AireOS`, the exact four-component installed
release, and the actual controller model. The reviewed 3504, 5520, 8540 and
virtual WLC scope is limited to 8.10; a missing or unrecognized model remains
Unknown. The [SISF advisory](https://www.cisco.com/.well-known/csaf/2025/cisco-sa-sisf-dos-zgwt4ddy.json)
requires IPv6 configuration confirmation and identifies an exact published
fixed release, [8.10.196.0](https://www.cisco.com/c/en/us/td/docs/wireless/controller/release/notes/crn810mr11.html).
Other reviewed conditional advisories remain Unknown unless a documented
fixed release applies. Aironet APs and Mobility Express are not interchangeable
with controller software. Cisco Catalyst Center and unrelated families are
not matched by these rules.
