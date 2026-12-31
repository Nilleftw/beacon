# Beacon

Beacon is a free, open-source, self-hosted vulnerability management platform for network, security and server teams. Match security advisories against network devices and Windows Server inventory, prioritize work and coordinate fixes across customers and teams.

<p align="center">
  <a href="https://nilleftw.github.io/beacon/"><strong>Try the live demo</strong></a> | <a href="#quick-install">Quick install</a> | <a href="docs/DOCUMENTATION.md">Documentation</a> | <a href="https://github.com/Nilleftw/beacon/releases/latest">Latest release</a>
</p>

![Beacon: self-hosted vulnerability management for network, security and server teams. Overview with priority advisories and work counts.](docs/images/beacon-showcase.png)

*Screenshot uses synthetic demonstration data. [Try the interactive demo without an account](https://nilleftw.github.io/beacon/).*

## What you can do

- Match advisories to your devices and servers, prioritize by severity and known exploitation (CISA KEV).
- See affected versions, vendor-backed fixes and findings that need review.
- Assign work, track remediation and manage customer inventory.
- Get advisory and assignment notifications and send internal or customer reports.
- Manage access with local accounts, Microsoft Entra ID and role-based permissions.
- Keep data on your own infrastructure with online backups and [post-quantum-ready TLS](docs/COMPOSE.md#post-quantum-ready-tls) (hybrid ML-KEM key exchange and ML-DSA certificates with compatible clients).

## Supported sources

| Vendor | Coverage |
| --- | --- |
| Fortinet | PSIRT advisories, firmware and lifecycle catalogs for supported product families |
| Cisco | IOS, IOS XE, ASA, FTD, selected Meraki, ISE, Catalyst and WLC applicability; bounded [Catalyst IOS](docs/CISCO_CLASSIC_IOS_CATALOG.md) and [IOS XE](docs/CISCO_IOSXE_CATALOG.md) catalogs |
| Microsoft | Initial Windows Server 2019, 2022 and 2025 LTSC support via MSRC |
| Palo Alto Networks | PAN-OS CVE records, documented models, releases and lifecycle |
| Juniper | Junos OS and Junos OS Evolved CVE records and public model/release data |
| Ubiquiti | Selected UniFi and EdgeRouter CVE and public model/release evidence |
| HPE Aruba | Official AOS-CX and AOS-Switch CSAF bulletins; selected AOS-CX release/model catalog |
| MikroTik | RouterOS CVE records with vendor-corroborated matching, public releases and selected model identities |
| Netgate | Signed pfSense CE and Plus advisories and documented software releases |

Enable or pause individual vendors in **Settings → Sources → Vendors**. The optional public modules start off by default. Palo Alto Networks, Juniper, Ubiquiti and MikroTik share one verified, incrementally updated Git cache; HPE Aruba and Netgate use direct authoritative vendor advisories. See [module configuration](docs/VENDOR_MODULES.md). Coverage varies by product and available vendor evidence. See the [product coverage register](docs/PRODUCT_COVERAGE.md), [firmware catalogs](docs/fortios-release-catalog.md) and [Windows Server coverage](docs/WINDOWS_SERVER.md).

Operators can optionally enable release checks under **Settings → Maintenance → Updates**. Checks are off by default and do not install updates.

Beacon matches recorded inventory against vendor evidence; it does not scan or patch devices. This is an early release: validate it in your environment before production use.

## Quick install

**Upgrading from v0.1.1 or earlier?** Follow the [namespace migration guide](docs/OPERATIONS.md#namespace-migration-from-v011) before switching to the new `stable-v2` image. The old `stable` channel remains unchanged.

For a new installation, use Docker Engine with Compose v2 on an amd64 Linux host. PostgreSQL is included. No GitHub account or registry login is required. The public image is `ghcr.io/nilleftw/beacon-app:stable-v2`.

1. Download [compose.yaml](https://github.com/Nilleftw/beacon/releases/latest/download/compose.yaml) into a new directory.
2. Start Beacon from that directory:

   ```sh
   docker compose up -d
   ```

3. Open `https://127.0.0.1:19444` on the host. For access from another computer, [configure the private bind address](docs/COMPOSE.md#prebuilt-docker-install) before starting. Verify the HTTPS certificate before signing in. For a direct CA-issued certificate, see [Trusted HTTPS certificates](docs/COMPOSE.md#trusted-https-certificates).
4. Retrieve the initial password in a private terminal:

   ```sh
   docker compose --profile host-admin run --rm --no-deps initial-password
   ```

5. Sign in as `operator` and choose and confirm a new password of at least 16 characters. The initial password expires after one hour; rerun the retrieval command if needed.

See the [installation guide](docs/COMPOSE.md) for certificates, network access, source builds and updates. Check **Settings → System status** for source sync progress before assessing your inventory.

## Documentation

- [Administrator quick start](docs/ADMIN_GUIDE.md); Help is also available inside Beacon.
- [Authentication and permissions](docs/AUTH.md), [operations and backups](docs/OPERATIONS.md), [network requirements](docs/NETWORK.md)
- [Reports](docs/REPORTS.md) and [notifications](docs/vulnerability-notifications.md)
- [Release notes](docs/releases/README.md) and [full documentation](docs/DOCUMENTATION.md)

## Contributing

Feedback, bug reports and feature requests are welcome. [Open an issue](https://github.com/Nilleftw/beacon/issues), read the [contribution guide](CONTRIBUTING.md) or see the [security policy](SECURITY.md).

## License

[Apache License 2.0](LICENSE). Commercial and enterprise use, modification and redistribution are permitted under its terms. Retain the applicable notices, including [NOTICE](NOTICE). Third-party components and vendor material remain subject to their own terms.

Beacon is an independent project built with Python, FastAPI, PostgreSQL, React and IBM Carbon.
