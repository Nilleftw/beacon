# Fixed firmware matching

Fixed means that the recorded, installed release includes a documented fix for
the advisory. For comparable releases of the same product and release train,
the rule is **installed version >= fixed version**. A shipped firmware fix is a
minimum, not an equality check. The words “or later” are not required.
Preserve specific vendor exceptions and do not infer a fix from a missing
affected entry, a higher release in another train, or a proposed update.

Adapters supply the authoritative product and hardware scope, version format,
release train and fix evidence. The common comparator only orders releases
within that established train. Sources without a reliable fix boundary
continue to produce Unknown rather than a false Fixed result. A recorded
technician decision remains separate from the automatic assessment.

- Fortinet CSAF: use shipped vendor guidance corroborated by the source's
  explicit product and software status.
- Cisco IOS, IOS XE, Adaptive Security Appliance (ASA) and Firewall Threat
  Defense (FTD): use reviewed product scope and structured CSAF `fixed` or
  `first_fixed` entries. Respect Cisco hardware relationships where required.
- Cisco Meraki MX, Z, MR and MS: use the existing reviewed model and firmware
  scopes and same-train published fixed-release thresholds.

New products and vendors must implement this contract when added. Windows
Server is not supported by this change: its adapter must understand product
and servicing branch, the installed build and vendor-backed cumulative update
supersedence. Do not compare KB identifiers or unrelated build branches as
though they were one firmware train.
