# NetBox (deferred)

**Not available in the v0.1.6 interface.** Live integration acceptance is deferred. The following implementation reference is retained for future development; do not enable this integration for production use in v0.1.6.

Beacon can import selected network and security devices from an existing NetBox installation. It can also explicitly write an updated firmware version back to the device's configured NetBox custom field. It does not install firmware, automatically overwrite either inventory, or continuously poll NetBox.

## Deployment and configuration

1. Have the host administrator add `BEACON_NETBOX_ALLOWED_ORIGIN=https://netbox.example.internal` to the installation's Compose environment (the exact HTTPS origin, with a non-default port if needed). Recreate the web service using the same Compose files and project. Only a host-approved private RFC1918 or ULA destination is allowed. No loopback, link-local, public addresses, redirects or cross-origin pagination are accepted. DNS resolution is checked and the TLS connection is pinned to the checked address, with normal hostname verification. Do not disable TLS validation.
2. If the certificate uses a private CA, set `BEACON_NETBOX_CA_FILE` to a host PEM CA bundle and include the matching `compose.netbox-ca.yaml` override with the installation's base Compose file. This is a read-only public trust bundle, not a private key. Standard offline overrides disable NetBox even if an origin is configured.
3. In NetBox, create a **text** custom field assigned to `dcim.device`, e.g. `firmware`. NetBox's stock Device model does not provide a generic installed-firmware field. Populate the field with the actual installed version, not a recommended release.
4. Create a dedicated read-only NetBox API token for viewing devices and their custom-field definition (restrict object permissions to the intended inventory). Use a separate dedicated token with scoped device-change permission only if firmware writeback is required. Never use a superuser token. Both current v2 Bearer and legacy Token authentication are supported. Test uses read operations; it does not prove a token can modify a device.
5. Sign into Beacon as an Operator, open **Settings → Integrations → NetBox**, enter the exact custom-field name and the token(s), save, test and explicitly enable. The host-origin and private CA settings cannot be changed through the API. Read-only integration does not require the write token. The settings page never displays saved token values.

## Import and writeback

Load devices manually, select up to 25 at a time, and select the authorized Beacon customer/site. Map each device to a verified Beacon vendor and product. Imported identity uses the connection namespace and immutable NetBox numeric device ID, not a name or an existing unrelated external ID. Unsupported products, missing firmware, changed remote identity and local conflicts are explicitly reported. Preview changes and confirm the exact reviewed selection; the commit re-fetches source records and rejects stale previews. Imports are idempotent and changed firmware re-enters normal Beacon assessment. Retired/deleted linked records cannot be silently recreated.

For an already linked asset, update its installed firmware in Beacon after the actual firmware change. Preview and explicitly confirm writeback. Beacon checks local observed version, saved source baseline, remote identity/timestamp/ETag, exact field, and an approval hash. Only the single configured custom field is patched. The validated NetBox 4.7.8+ within the 4.7 series supports conditional PATCH (If-Match checked under a server-side database row lock); earlier or unverified versions remain read-only. Beacon holds a bounded local inventory-row lock during the request, then re-reads the source and reconciles the link. If either side changes or confirmation fails, it reports conflict or unverified writeback. Do not blindly retry an unverified write; re-read and reconcile first. Independent changes after successful confirmation remain possible.

The bounded source listing is limited to 1,000 devices, with explicit error rather than silent truncation. For larger sources, restrict the token's object permissions to the intended inventory. Windows Server is not imported through this network-device mapper. No plugin is required.

## Privacy and recovery

No outbound connection is made simply by loading settings or enabling the integration. Test, load, preview and confirm actions are explicit session-authenticated, CSRF-protected Operator actions; Beacon API tokens cannot call these integration management routes. All remote URLs are fixed to the approved origin and known endpoints. Requests, response sizes, pagination and concurrent operations are bounded. Source error bodies and tokens are not exposed in audit or API responses.

Tokens are encrypted at rest using installation-specific authenticated encryption, stored outside PostgreSQL in a web-only secret volume. Online and full host backups deliberately exclude NetBox token files (the host archive preserves only the volume root's metadata). Connection/link metadata and imported inventory are retained. After recovery re-enter tokens, test and enable before use; no recovered credential is silently active. Pausing or removing integration access does not delete imported devices, findings or history. Keep a separate authorized credential recovery procedure in your organization's secret manager.

The implementation was verified against the official NetBox 4.7.8 REST shape and an actual TLS-verified synthetic protocol fixture, not a live production installation. Confirm object permission configuration on your own NetBox.
