# ADR 0101: Use explicit Fortinet branch exclusions with reviewed evidence

## Decision

Preserve UNKNOWN when an advisory is silent about a branch. A reviewed
branch exclusion must be pinned to the advisory ID, exact CSAF digest and
canonical product. Explicit affected rules, conflicts, unresolved installed
versions and unreviewed qualifiers must not fall through to the exclusion.
Software applicability does not establish exposure.

## First review: FG-IR-23-097 / CVE-2023-27997

- FortiOS 7.4: the reviewed CSAF revision explicitly lists all 7.4 releases
  as known not affected.
- FortiOS 7.6: the [Fortinet CNA record](https://www.cve.org/CVERecord?id=CVE-2023-27997)
  explicitly declares FortiOS `defaultStatus: unaffected` with affected
  version intervals that end at 7.2.4 or earlier. The CSAF CVE entry is the
  local reference anchor; the separate CNA record supplies the exclusion.
- The initial review covers only standard FortiOS in these two branches,
  without platform/edition qualifiers, for generic inventory or FortiGate-VM.
  FortiOS-6K7K, FortiProxy, other branches and revised CSAF evidence do not
  inherit this review.
