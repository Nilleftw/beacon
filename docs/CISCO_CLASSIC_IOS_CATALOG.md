# Classic Cisco IOS documented firmware catalog

The selected Cisco IOS product (not IOS XE) uses the existing catalog worker to
retrieve exact documented release/model pairs. It does not assess exposure,
confirm an upgrade path or grant access to software binaries.

| Platform | Verified release notes | Hardware evidence |
| --- | --- | --- |
| Catalyst 2960-X / 2960-XR | [15.2(2)E](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960x/software/15-2_2_e/release_notes/OL-32568.html), [15.2(4)E](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960x/software/15-2_4_e/releasenotes/rn-1524e-2960x-xr.html), [15.2(6)Ex](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960x/software/15_2_6_e/release_notes/rn-1526e-2960x-xr.html), [15.2(7)Ex (PDF)](https://www.cisco.com/c/dam/en/us/td/docs/switches/lan/catalyst2960x/software/15-2_7_e/release_notes/Release_notes_2960x_2960xr_1527E.pdf) | [Exact ordering PIDs and software feature sets](https://www.cisco.com/c/en/us/products/collateral/switches/catalyst-2960-x-series-switches/datasheet_c78-728232.html), matched against the complete release-note hardware tables |
| Catalyst 2960-S | [15.2(2)E](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960/software/release/15-2_2_e/release/notes/OL_32525_01.html) | [Exact ordering PIDs](https://www.cisco.com/c/en/us/products/collateral/switches/catalyst-2960-s-series-switches/data_sheet_c78-726680.html) matched to hardware rows with documented minimum releases |
| Catalyst 3560-X / 3750-X | [15.2(4)E](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3750x_3560x/software/release/15-2_4_e/releasenotes/rn-1524e-3750x3560x.html) | [Exact switch ordering PIDs](https://www.cisco.com/c/en/us/products/collateral/switches/catalyst-3560-x-series-switches/data_sheet_c78-584733.html), matched to documented minimum release rows; accessories and integrated modules excluded |

Only explicit release-specific feature or resolved-caveat heading identities
within the documented train are imported. No inferred patch sequence, software
filename parsing, or cross-platform or feature-set compatibility. The 15.2(7)
PDF lists E0a, E1, E1a and E2–E14, not a bare E release or E15. A complete
source snapshot is published atomically; failures, missing previously verified
pairs, malformed tables or PDF, and unexpected redirects preserve the prior
verified snapshot. Catalog source and corroborating source hashes are retained.

The public source PDF is parsed locally by the version-locked pypdf library.
Only the documented hardware tables and explicit release headings are read,
with bounded file, page and extracted-text sizes. No PDF bytes are distributed
with Beacon. The worker needs only its existing outbound HTTPS rule for
`www.cisco.com`.

In a read-only check, the installed target catalog worker successfully fetched
the HTML release notes, 2960-X ordering page and 15.2(7) PDF over its standard TLS
connection; the target host also fetched the other ordering pages. Exact captured official bytes were replayed through the updated
worker entry point in the development cloud: 120 platform/version rows,
79 distinct hardware PIDs and 1,615 release/model pairs. The new dependency
and parser were not installed on the target during that check. The cloud's
direct public requests returned 403.

Classic IOS 15.2(3)E and 15.2(5)E HTML notes redirected to a generic Cisco
support page during verification. Catalyst 2960-SF, Plus, original 2960,
other fixed switches, chassis, routers and industrial products remain
unverified by this catalog. Cisco CSAF and existing reviewed traditional
IOS advisory matching remain independent of catalog availability. Manual
inventory entry remains available.
