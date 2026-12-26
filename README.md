<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="frontend/public/brand/beacon-wordmark-on-dark.svg">
    <img alt="Beacon" src="frontend/public/brand/beacon-wordmark-on-light.svg" width="230">
  </picture>
</h1>

Beacon is a self-hosted vulnerability management workspace for network and
security and server teams. Match vendor advisories against recorded devices, prioritize
findings, assign work and track remediation across customers and teams.

**Early release:** Beacon is publicly available. Validate it in your own
environment before production use. This README describes the source checkout;
see [Releases](https://github.com/Nilleftw/beacon/releases) for features available
in the published build. Beacon does not scan or patch managed devices,
and vendor coverage is not exhaustive.

[Try the interactive demo](https://nilleftw.github.io/beacon/) (synthetic data, no account required),
or [run the demo locally](web/pages-demo/README.md).

**Post-quantum-ready TLS:** Beacon's native HTTPS supports hybrid
X25519 + ML-KEM-768 key exchange and ML-DSA-65 server certificates with
compatible clients. Both were verified with the TLS library in Beacon v0.1.0.
Conventional ECDSA certificates remain the default. See [TLS compatibility](docs/COMPOSE.md#post-quantum-ready-tls).

## Install

**Existing installation?** Follow the [migration guide](docs/RELEASING.md#existing-installations)
before switching. Keep the existing project name and volumes.

Docker Engine with Compose v2 on an amd64 Linux host. PostgreSQL
is included and stays on a private network.

No GitHub account, personal access token or registry login is required.

1. Download [compose.yaml](https://github.com/Nilleftw/beacon/releases/latest/download/compose.yaml)
   into a new directory.
2. From that directory, start Beacon:

   ```sh
   docker compose up -d
   ```

3. Open `https://127.0.0.1:19444` on the Docker host. For access from another
   computer, set `BEACON_BIND_ADDRESS` to the server's private IP address in an
   optional `.env` file **before starting**. See the [installation guide](docs/COMPOSE.md)
   for network access, custom ports and optional overlays.

Check readiness with `docker compose ps -a` if needed. Verify the HTTPS
certificate at the chosen URL. From the same directory on the Docker
host, display the generated password in a private, unrecorded terminal.

```sh
docker compose --profile host-admin run --rm --no-deps initial-password
```

Sign in as `operator` at the chosen URL. The generated password expires after one
hour. If it expires before setup is finished, rerun the same host command to
issue a fresh password. The password is never printed in
normal startup logs. Choose a different password of at least
16 characters to finish signing in. Save it securely for local access if
Microsoft sign-in fails. For later changes use **Account → Change password**.
Configure and verify **Account → Recovery email** once SMTP is available.

For an installer-supplied password, follow the [private prompt
instructions](docs/COMPOSE.md#prebuilt-docker-install) before startup.
Skip retrieval in that case. The [source build](docs/COMPOSE.md#build-from-source)
prompts for a password and defaults to `https://127.0.0.1:8443`.

Check **Settings → System status** for the running build and feed progress.
An initial empty advisory list is not
proof that your inventory is clear.

The image `ghcr.io/nilleftw/beacon-app:stable-v2` tracks verified builds from `main` and can lag behind it. Existing installations through v0.1.1 must follow the [namespace migration guide](docs/OPERATIONS.md#namespace-migration-from-v011) before switching to this channel. Their original `stable` image remains available and does not advance across this boundary.
With the matching prebuilt stack, Operators can download an encrypted full Beacon or
database backup under **Settings → Maintenance** while Beacon runs. See the
[limits and isolated recovery procedure](docs/OPERATIONS.md#online-application-backup).

For compatible Compose files, source builds, offline use, updates and backups,
see the [installation guide](docs/COMPOSE.md). The database, configuration,
TLS keys and source data live in [Docker volumes](docs/COMPOSE.md#where-beacon-stores-data).

## In action

**Overview:** See critical advisories, remaining work, findings needing review
and My work across teams. The notification bell shows new assignments;
optional email reminders can be enabled in Account.

![Beacon Overview with priority advisories and work counts](docs/images/beacon-overview.png)

**Advisory details:** Compare installed firmware with source-backed fix
information, assess devices, assign technicians and track progress. Separate
inventory facts, assessment evidence and technician decisions.

![Beacon Advisory details showing device assessments and progress](docs/images/beacon-advisory-details.png)

*Screenshots from the running application using demonstration data. Inventory,
users, assignments, counts and assessment results are synthetic.*

## Coverage in this source checkout

| Capability | Supported sources |
| --- | --- |
| Public advisories | Fortinet PSIRT; Cisco CSAF (IOS, IOS XE, ASA, FTD, reviewed Meraki MX/Z/MR/MS and bounded ISE, Catalyst and WLC applicability); optional Microsoft MSRC (initial Windows Server 2019/2022/2025 LTSC support) |
| Firmware catalogs | FortiOS, FortiManager, FortiAnalyzer, FortiClient EMS, FortiAuthenticator, FortiSwitchOS, FortiAP and FortiAP-W2; Cisco ASA, bounded FTD and ISE release references |
| Enrichment | CISA KEV and optional authenticated Cisco Software Checker for eligible ASA and FTD findings |

Coverage varies by product, release and available vendor evidence. See
[advisory sources](docs/SOURCES.md) and [firmware catalog coverage](docs/fortios-release-catalog.md).
See the [Windows Server guide](docs/WINDOWS_SERVER.md) for precise build coverage, source controls and import requirements.
Different product families use different assessment evidence: an OS build alone
does not establish applicability for unsupported Windows components, and a firmware
catalog entry is not proof of vulnerability coverage.

## Documentation

- [Release notes by version](docs/releases/README.md) and [GitHub releases](https://github.com/Nilleftw/beacon/releases).
- [Administrator quick start](docs/ADMIN_GUIDE.md): customers, devices, CSV import, SSO, SMTP and source configuration.
- [Installation and updates](docs/COMPOSE.md): Docker, source builds, offline use and backups.
- [Authentication and permissions](docs/AUTH.md), [operations](docs/OPERATIONS.md) and [network requirements](docs/NETWORK.md).
- [Advisory reports](docs/REPORTS.md), [email invitations](docs/account-invitations.md) and [notification subscriptions](docs/vulnerability-notifications.md). Personal subscriptions support authorized local accounts; Microsoft account subscriptions require optional read-only Graph authorization synchronization configured in Settings → Single sign-on (direct user app roles).
- **Help** inside Beacon: opens the active workspace guide. Choose General, Network & Security or Servers in English or Swedish.
- [Contributing](CONTRIBUTING.md) and [documentation map](docs/DOCUMENTATION.md): development, tests and guidance for AI-assisted changes.
- [Security policy](SECURITY.md).

## Request a feature

Open an [issue](https://github.com/Nilleftw/beacon/issues) with the
workflow you need, relevant vendor/product and a synthetic example. To add
support yourself, follow the [feature contribution guide](CONTRIBUTING.md#request-or-add-a-feature).

Built with Python, FastAPI, PostgreSQL, React and IBM Carbon. This independent
project uses public vendor evidence and is not affiliated with the vendors.

## License

Beacon's original source code is licensed under the [Apache License 2.0](LICENSE).
Commercial and enterprise use, modification, and redistribution are permitted
under its terms. Retain the applicable notices, including [NOTICE](NOTICE).
Forks can use a different product name; attribution to the original project is
required as specified in the license. Third-party components and vendor material
are subject to their own terms and are not relicensed by Beacon.
