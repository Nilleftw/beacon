# RouterOS source evidence

The MikroTik module accepts the exact RouterOS product identity. RouterBOOT,
SwOS, WinBox, CHR-specific, architecture-specific, package-specific and
model-qualified evidence is not silently generalized to an installed RouterOS
device. Numeric stable releases use two or three components, where the base
release and an explicit zero patch are equivalent. Beta and release candidates,
unsupported comparators and conflicting data remain unresolved.

## Advisory authority

MikroTik's published notices corroborate six CERT-PL records
(CVE-2026-67276, CVE-2026-67277, CVE-2026-67278, CVE-2026-67279,
CVE-2026-67281 and CVE-2026-86060) and VulnCheck CVE-2026-89020. For these
precisely reviewed records, the implementation checks the CVE ID, CNA
organization UUID, SHA-256 of canonical affected rows, and exact reference
to the corresponding vendor notice. A third-party CNA or the mere presence
of a vendor-domain link is not general vendor authority. New or corrected
unreviewed scopes remain unresolved until corroborated and reviewed.
Published CVE reference evidence can still be retained for review; the
absence of an authorized match does not establish safety.

For CVE-2026-67278, the vendor distinguishes the final 7.24.3 and 7.23.6
security fixes from incomplete earlier fixes. The matcher does not cross
release trains to recommend a patch. An explicit unaffected default is
only applied at/after a reviewed exclusive affected upper bound within
that bound's ending release train, not to an arbitrary other train. For
CVE-2026-89020 the CNA default is unknown, so the matcher identifies
explicitly affected ranges but does not infer a fix or unaffected status
from their endpoints.

Primary sources:

- https://mikrotik.com/supportsec/september-2026-vulnerability/
- https://mikrotik.com/supportsec/cve-2026-89020/
- https://github.com/CVEProject/cvelistV5

## Release and model catalog

The official RouterOS changelog is fetched from the fixed URL
https://mikrotik.com/download/changelogs?channelFilter=. The parser
retains version, release date, channel, source URL and source SHA-256,
not changelog prose or firmware binaries. Only numeric stable and
long-term releases are cataloged. Model identities come from a bounded
reviewed sample of official product pages with explicit Product code and
RouterOS Operating System fields:

- https://mikrotik.com/product/rb6011
- https://mikrotik.com/product/RB750Gr3
- https://mikrotik.com/product/RB911G-5HPnD
- https://mikrotik.com/product/RB941-2nD
- https://mikrotik.com/product/RBcAP2nD

The model list is partial, not a complete hardware catalog. Release
channels, product identifiers and dates do not establish device/release
compatibility, supported upgrade paths, or end-of-support dates. No
such metadata is inferred. The official upgrade documentation
(https://help.mikrotik.com/docs/spaces/ROS/pages/328142/Upgrading%20and%20installation)
describes intermediate release requirements.

The sources above were checked on 2026-12-29. The changelog included 662
headers, yielding 313 distinct stable/long-term releases (264 stable,
56 long-term including 7 entries in both channels). Five exact model
identities were corroborated. The parser fails closed on malformed,
ambiguous or missing required source metadata.

## Expanded reviewed hardware names

The bounded product-page set also includes CCR2004-16G-2S+, CCR2116-12G-4S+,
CRS326-24S+2Q+RM, CRS326-24G-2S+IN, RB3011UiAS-RM, RB2011UiAS-IN and
RB450. Each additional official product page returned HTTP 200 on
2026-12-29 and its exact Product code and Operating System fields were
validated locally. Dual-boot models are listed as possible RouterOS inventory
identities; the observed installed OS remains an independent inventory value.
No current firmware compatibility, EOL date or end-of-software-support status
is inferred from the model page, a discontinued label, warranty or release
channel. The sync has a fixed 41-page model list, plus the changelog. On 2026-12-30
all 41 official model pages were retrieved and the exact Product code and
Operating System fields validated, including 29 additional identities across
RB, CCR, CRS, hAP, hEX, cAP, wAP and L009 families. The full catalog replay
returned 313 distinct stable/long-term releases and 41 exact identities;
there are no inferred model-to-release links. The bounded set remains
partial and the complete model/release matrix remains unavailable. For
example, the CSS326-24G-2S+RM product page explicitly lists SwOS rather than
RouterOS, and RDS2216 lists a special ROSE edition rather than the reviewed
RouterOS scope. Neither is silently added. The full reviewed source URLs
and SHA-256 values are retained with the snapshot.
