# Beacon documentation map

Start with the [README](../README.md) to run the app and [CONTRIBUTING](../CONTRIBUTING.md) to make a change. Then read only the documents that apply. Follow a current rule or guide for what to do now; use verification records and decision records for evidence and context.

## Where to start as a user

- Installing or evaluating Beacon: [README](../README.md) and [Docker Compose](COMPOSE.md).
- Working on vulnerabilities: open **Help** in Beacon for the English or Swedish
  technician guide; it is maintained alongside the current UI.
- First-time configuration and CSV import: [Administrator quick start](ADMIN_GUIDE.md).
- Administering a shared installation: [Authentication](AUTH.md), [Operations](OPERATIONS.md),
  [Firewall requirements](NETWORK.md) and [Sources](SOURCES.md).
- Developing with or without AI: follow [CONTRIBUTING](../CONTRIBUTING.md) and
  consult the specific document from the map below.

See [release compatibility](RELEASING.md#existing-installations) for retained identifiers.

## Getting started

| Document | Kind | Read or update when |
| --- | --- | --- |
| [README](../README.md) | Guide | Installing or evaluating the app. Update when the main entry points or supported scope change. |
| [AGENTS](../AGENTS.md) | Current rule | Read before all contributor or agent work; UI density and Carbon requirements. |
| [CONTRIBUTING](../CONTRIBUTING.md) | Current rule | Preparing a change or review. Update the shared workflow, not individual task notes. |
| [Release notes](releases/README.md) | Index | Find published notes and pending versions. Update for every release and patch. |
| [Beacon v0.1.6](releases/v0.1.6.md) | Release notes | Nine vendor modules, expanded catalogs, workflow refinements and verification. |
| [Unreleased candidate notes](releases/unreleased-candidate.md) | Working reference | Direct readers to the current version-specific draft. |
| [Beacon v0.1.5](releases/v0.1.5.md) | Release notes | Microsoft source status clarification and synthetic demo updates. |
| [Beacon v0.1.4](releases/v0.1.4.md) | Release notes | Six opt-in vendor modules, automatic CVE archive, migration and verification. |
| [Beacon v0.1.3](releases/v0.1.3.md) | Release notes | Inventory CSV, local password confirmation, About and verification. |
| [Beacon v0.1.2](releases/v0.1.2.md) | Release notes | Python package rename and compatibility. |
| [Beacon v0.1.1](releases/v0.1.1.md) | Release notes | Changes since v0.1.0, upgrade steps, limitations and verification. |
| [Beacon v0.1.0](releases/v0.1.0.md) | Release notes | Changes, upgrade steps, limitations and verification. |
| [Administrator quick start](ADMIN_GUIDE.md) | Guide | Setting up accounts, SSO, SMTP, sources and inventory for a compatible installation. |
| [Documentation map](DOCUMENTATION.md) | Guide | Choosing what to read. Update when tracked Markdown is added, moved, removed or changes purpose. |
| [Security policy](../SECURITY.md) | Current policy | Reporting a security issue or deciding what can be shared. Update if reporting policy changes. |

## UI, components and verification

| Document | Kind | Read or update when |
| --- | --- | --- |
| [Style guide](../STYLE_GUIDE.md) | Current rule | Changing layout, tokens, typography or interaction. Update only for approved shared design changes. |
| [UI component contract](UI_COMPONENT_CONTRACT.md) | Current rule | Selecting or changing a Carbon component. Update shared component rules here rather than repeating the style guide. |
| [Palette](PALETTE.md) | Current token reference | Changing an approved color or severity role. Current Beacon Carbon tag rules plus historical legacy palette provenance. |
| [Contrast report](CONTRAST_REPORT.md) | Generated verification evidence | Checking legacy palette contrast. Regenerate after an approved legacy token change; do not hand-edit or treat it as current UI evidence. |
| [Desktop UI verification](DESKTOP_UI_VERIFICATION.md) | Current checklist | Planning and recording visual, keyboard and responsive checks. Update if the review method changes. |
| [UI review matrix](UI_REVIEW_MATRIX.md) | Verification reference | Finding affected routes, nested states and existing coverage. Update when routes, states or test coverage change. |
| [Web development](../web/README.md) | Guide | Building or testing the app or standalone synthetic lab. Update the frontend commands when they change. |
| [Synthetic Pages demo](../web/pages-demo/README.md) | Guide | Build and test the offline GitHub Pages fixture and review the public artifact. |
| [Deferred automation UI tests](../web/tests/deferred/README.md) | Verification reference | Retain token UI workflow coverage until the automation UI is released. |
| [UI pattern reference](../web/ui-reference/README.md) | Example | Trying a Carbon pattern in the standalone reference, not choosing a deployment. Update when its examples change. |
| [IBM Plex fonts](../frontend/src/fonts/README.md) | Provenance reference | Updating bundled fonts. Update with the font version, source and license information. |

## Deployment, authentication and releases

| Document | Kind | Read or update when |
| --- | --- | --- |
| [Docker Compose](COMPOSE.md) | Guide | Installing, upgrading or changing services, settings and volumes. Update affected instructions for source-built and prebuilt Docker. |
| [Operations](OPERATIONS.md) | Guide | Checking readiness, source freshness or backup and restore, or running a configured instance. Update when operating steps change. |
| [Authentication and access](AUTH.md) | Guide | Configuring or changing local accounts, Entra sign-in, roles or sessions. Update with supported behavior and verification. |
| [Account invitations](account-invitations.md) | Guide | Invite local users by verified email. |
| [Advisory reports](REPORTS.md) | Guide | Prepare, copy or export scoped advisory reports. |
| [Notifications](vulnerability-notifications.md) | Guide | Configure customer contacts and personal advisory subscriptions. |
| [Authentication review](security/AUTHENTICATION_REVIEW.md) | Historical review | Review authentication hardening evidence and explicit limits. |
| [Firewall requirements](NETWORK.md) | Current reference | Reviewing inbound access or worker egress. Update when a required destination, port or optional integration changes. |
| [Versions and releases](RELEASING.md) | Guide | Cutting, verifying or identifying a release or Docker image. Update when versioning or publication changes. |
| [ADR 0031: Local production authentication](adr/0031-local-production-auth.md) | Historical decision | Understanding why local sign-in came first. It is not the current setup guide; use [Authentication and access](AUTH.md) for that. |

## Advisory sources and matching

| Document | Kind | Read or update when |
| --- | --- | --- |
| [Advisory sources](SOURCES.md) | Current reference | Adding a source or changing coverage or provenance. Update coverage and known limits, not assumptions. |
| [Vendor modules](VENDOR_MODULES.md) | Guide | Source selection, automatic archive acquisition, pause, resource requirements and acceptance evidence. |
| [Public vendor catalog](PUBLIC_VENDOR_CATALOG.md) | Current reference | PAN-OS, UniFi and Junos model/release evidence and coverage limits. |
| [PAN-OS validation](PANOS_VALIDATION.md) | Historical evidence | Reproduce limited version-boundary and qualifier validation. |
| [CVE List experiment](CVE_LIST_EXPERIMENT.md) | Historical lab | Standalone isolated archive experiment; not the supported production deployment. |
| [Windows Server](WINDOWS_SERVER.md) | Guide | Configure the server source, import verified OS build observations and review matching limits. |
| [Synthetic fixtures](../tests/fixtures/README.md) | Provenance reference | Maintain synthetic test data without copying vendor documents. |
| [Cisco Software Checker](CISCO_CHECKER.md) | Guide | Enabling or changing the optional authenticated lookup. Update supported setup, rate or cache behavior when it changes. |
| [Firmware fix matching](firmware-fix-matching.md) | Current rule | Interpreting or changing first-fixed evidence and applicability. Update when reviewed matching rules change. |
| [Firmware catalog](fortios-release-catalog.md) | Guide | Changing FortiOS or optional product release catalog sync and its evidence. Update source bounds, model scope and operation separately from assessment. |
| [ADR 0101: FortiOS branch exclusions](adr/0101-source-backed-fortios-branch-exclusions.md) | Decision and evidence | Reviewing why explicit, revision-pinned FortiOS exclusions are permitted. Add evidence or supersede the decision if it changes. |

**Avoid duplicate guidance.** Keep installation commands in Compose and link to them from the README and Operations. Keep layout rules in the style guide, component choices in the UI contract, and review steps in the verification checklist. Repeated prose can be replaced with links; keep the matrix, generated contrast results and ADR evidence.

## Two examples

**Add a Fix availability filter to an advisory device table.** Read the style guide and UI component contract for the existing filter pattern. Use the UI review matrix to identify affected states. Use source-backed fix availability rather than treating end of support as proof that no fix exists. Start with `make web-check`; use synthetic affected, fixed and unknown rows. Open the rendered advisory in desktop Dark Mode, then at 390 and 320 px. Test selection, clear, empty results and focus with keyboard and pointer.

**Add a worker that reads public firmware release notes.** Start with Advisory sources, the FortiOS firmware catalog for a reference design, and the Compose and firewall guides. Add source-provenance parser fixtures for a valid result, an unsupported record and an interrupted pull. Run `make test`; run `make integration` if database writes, state or grants are affected. Test both Compose layouts in disposable projects, including initial start, restart with the same volumes, upstream failure and offline startup. Update Operations if troubleshooting changes and the firewall matrix if destinations change. Verify the worker does not need customer records or an unnecessarily privileged database role.

## Optional AI starting prompt

Copy this into Codex or another coding tool only after replacing the brackets and selecting relevant map entries:

```text
Read README.md and CONTRIBUTING.md first.
The product is Beacon. Keep persisted identifiers compatible with existing installations.
Implement [small change] for [workflow]. Read only these additional documents:
[applicable paths from docs/DOCUMENTATION.md]. Follow repository conventions.
Use synthetic data and verify the actual entry point. Run the relevant tests
and verify both Compose layouts if deployment behavior changes. Report what
you verified and what you could not verify.
Do not send customer records, credentials, internal hostnames or URLs,
database exports, private logs, or internal screenshots to external services.
Use vendor URLs as references and independently constructed synthetic fixtures instead of copying vendor material into the repository.
```

## Check the map before committing

From the repository root, with any new Markdown files already tracked, run:

```sh
python3 tools/check_docs_map.py
```

The check compares the table against `git ls-files` and checks repository-local Markdown links and fragments offline. It does not check the availability or contents of external sites.

## Extended implementation and evidence references

| Document | Kind | Read or update when |
| --- | --- | --- |
| [API](API.md) | Reference | Provisioning or changing scoped programmatic credentials and API endpoints. |
| [NetBox](NETBOX.md) | Guide | Deferred inventory integration implementation reference; not available in the v0.1.6 interface. |
| [Carbon UX audit plan](CARBON_UX_AUDIT_PLAN.md) | Current rule | Performing an evidence-based component and accessibility audit. |
| [Product coverage register](PRODUCT_COVERAGE.md) | Reference | Checking independently verified advisory, model, firmware and lifecycle scope. |
| [Cisco classic IOS catalog](CISCO_CLASSIC_IOS_CATALOG.md) | Evidence | Reviewing exact classic IOS release and hardware boundaries. |
| [Cisco IOS XE catalog](CISCO_IOSXE_CATALOG.md) | Evidence | Reviewing documented Catalyst release and hardware compatibility. |
| [Meraki lifecycle](MERAKI_LIFECYCLE.md) | Evidence | Checking explicit Meraki hardware retirement records. |
| [MikroTik evidence](MIKROTIK_EVIDENCE.md) | Evidence | Reviewing exact RouterOS CVE scope and corroborating source evidence. |
| [Juniper, Palo Alto and Ubiquiti portfolio](PORTFOLIO_JUNIPER_PAN_UBIQUITI.md) | Evidence | Reviewing additional product-family boundaries and evidence gaps. |
