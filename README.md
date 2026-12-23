<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="frontend/public/brand/beacon-wordmark-on-dark.svg">
    <img alt="Beacon" src="frontend/public/brand/beacon-wordmark-on-light.svg" width="230">
  </picture>
</h1>

Beacon is a self-hosted vulnerability management workspace for network and
security teams. Match vendor advisories against recorded devices, prioritize
findings, assign work and track remediation across customers and teams.

**Early release:** Beacon is publicly available. Validate it in your own
environment before production use. Beacon does not scan or patch managed devices,
and vendor coverage is not exhaustive.

[Try the interactive demo](https://nilleftw.github.io/beacon/) (synthetic data, no account required),
or [run the demo locally](web/pages-demo/README.md).

## Install

**Existing installation?** Follow the [migration guide](docs/RELEASING.md#existing-installations)
before switching. Keep the existing project name and volumes.

Docker Engine with Compose v2 on an amd64 Linux host. PostgreSQL
is included and stays on a private network.

No GitHub account, personal access token or registry login is required.
Download `beacon-compose.zip` from the [latest release](https://github.com/Nilleftw/beacon/releases/latest)
and extract it into a new installation directory. On Linux, with `curl` and `unzip` installed:

```sh
mkdir beacon
cd beacon
curl -fLO https://github.com/Nilleftw/beacon/releases/latest/download/beacon-compose.zip
unzip beacon-compose.zip
umask 077
cp -n .env.example .env
chmod 600 .env
```

Use the matching release files instead of an arbitrary checkout of `main`.

Leave `BEACON_INITIAL_OPERATOR_PASSWORD` blank for automatic generation.
Choose the address and port in `.env` **before the first start**.

| Where you open Beacon | Settings | Browser URL |
| --- | --- | --- |
| On the Docker host | Keep the defaults | `https://127.0.0.1:19444` |
| From another computer on the LAN | Set `BEACON_BIND_ADDRESS` to the server's private IPv4 address, for example `192.168.1.10` | `https://192.168.1.10:19444` |

Replace the example address with the actual server address. If port 19444 is
busy, set `BEACON_HTTPS_PORT` to an unused port from 1024 to 65535 and use
that port in the URL. Loopback is accessible only on the host. For LAN access,
allow only trusted clients through the firewall. Start the stack and check readiness.

```sh
docker compose up -d
docker compose ps -a
```

Wait for `setup` to exit successfully and `web` to become healthy. Verify the
HTTPS certificate at the chosen URL. From the same directory on the Docker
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

The image `ghcr.io/nilleftw/beacon-app:stable` tracks verified builds from `main` and can lag behind it.
For compatible Compose files, source builds, offline use, updates and backups,
see the [installation guide](docs/COMPOSE.md). The database, configuration,
TLS keys and source data live in [Docker volumes](docs/COMPOSE.md#where-beacon-stores-data).

## In action

**Overview:** See critical advisories, remaining work, findings needing review
and My work across teams.

![Beacon Overview with priority advisories and work counts](docs/images/beacon-overview.png)

**Advisory details:** Compare installed firmware with source-backed fix
information, assess devices, assign technicians and track progress. Separate
inventory facts, assessment evidence and technician decisions.

![Beacon Advisory details showing device assessments and progress](docs/images/beacon-advisory-details.png)

*Screenshots from the running application using demonstration data. Inventory,
users, assignments, counts and assessment results are synthetic.*

## Current coverage

| Capability | Supported sources |
| --- | --- |
| Public advisories | Fortinet PSIRT; Cisco CSAF (IOS, IOS XE, ASA, FTD and reviewed Meraki MX/Z/MR/MS) |
| Firmware catalogs | FortiOS, FortiManager, FortiAnalyzer, FortiClient EMS, FortiAuthenticator, Cisco ASA and bounded Cisco FTD reference data |
| Enrichment | CISA KEV and optional authenticated Cisco Software Checker for eligible ASA and FTD findings |

Coverage varies by product, release and available vendor evidence. See
[advisory sources](docs/SOURCES.md) and [firmware catalog coverage](docs/fortios-release-catalog.md).
Some integrations require source-built Compose or a compatible published image.

## Documentation

- [Administrator quick start](docs/ADMIN_GUIDE.md): customers, devices, CSV import, SSO, SMTP and source configuration.
- [Installation and updates](docs/COMPOSE.md): Docker, source builds, offline use and backups.
- [Authentication and permissions](docs/AUTH.md), [operations](docs/OPERATIONS.md) and [network requirements](docs/NETWORK.md).
- **Help** inside Beacon: English and Swedish workflow guide, including account recovery and setup.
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
