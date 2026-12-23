# Advisory sources and coverage

Beacon imports public advisories and matches them against recorded
inventory. It does not probe devices or infer exposure from firmware alone.
Which releases and models can be matched depends on the evidence a vendor
publishes. Missing or ambiguous evidence remains unconfirmed.

| Source | What it provides | Important limit |
| --- | --- | --- |
| [Fortinet PSIRT](https://fortiguard.fortinet.com/psirt) | Advisory revisions with products, affected and fixed releases, and published severity and CVSS where available. | A missing score stays blank. Model and configuration qualifications still apply. |
| [Cisco CSAF](https://www.cisco.com/.well-known/csaf/provider-metadata.json) | Public advisory documents without credentials. Reviewed coverage includes Cisco IOS, IOS XE, ASA, FTD and supported Meraki products. | Not every advisory includes a usable model or fixed-release boundary. Coverage is not a promise of complete history. |
| [Cisco Software Checker](CISCO_CHECKER.md) | Optional release-specific evidence through the authenticated openVuln API. | Requires a Cisco Client ID and Client Secret configured by an authorized Operator. Public Cisco advisories work without it. |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Lists CVEs known to have been exploited. | A listing is about the CVE, not proof that a particular device is exposed. Not listed means absent from a verified catalog; Unavailable means evidence is missing. Neither implies safety. |

The Fortinet importer accepts the observed CSAF 2.0 and 2.1 advisory profiles. It preserves the original document, uses recognised product-status rules, and reads CVSS 3.1 from CSAF 2.1 metrics. It does not interpret all CSAF 2.1 extensions, infer missing scores, or treat unsupported product rules as proof of non-impact.

See [firmware matching](firmware-fix-matching.md) for how versions are compared.
Model and firmware lifecycle evidence is separate: end of support does not
make an unaffected device vulnerable, and it does not prove that no compatible
fix exists. A matching source record must support either conclusion.

## Product coverage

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
Cisco ISE and unrelated vendor families do not have a general verified matcher.

Do not consider a missing finding proof that an unsupported device or
uninterpretable advisory is unaffected. Firmware catalog sync and
advisory assessment are separate capabilities.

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
enrichment and firmware catalog controls, not the public PSIRT feeds. A missing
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
