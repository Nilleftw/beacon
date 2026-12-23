# Contributing to Beacon

Start with the [README](README.md) to run the application. Use GitHub Issues
for bugs and proposals and a pull request for changes. Include the problem,
what changed, how to verify it and any remaining limitations. Link relevant
vendor documentation when adding support for a source, product or release.
Use English for code, comments, documentation, commits, issues and pull requests.
Translated Help content is the exception.

Use the [documentation map](docs/DOCUMENTATION.md) to find the current rules,
verify a UI or source change, or give a coding tool just the context it needs.

## Development

- The application UI is in [web](web/README.md). Python API, ingestion and
  matching live in `fortiwatch/`; schema changes go in `migrations/`.
- Use `make bootstrap`, `make build` and `make demo-web` for local work with
  synthetic data. `make start` serves an already configured instance.
- Run `make test` and `make web-check`. For database or privilege changes,
  run `make integration`; for recovery changes, run `make restore-drill`.
  Unit tests should not depend on live feeds or customer data.
- Follow the [design guide](STYLE_GUIDE.md) and review the rendered view in
  desktop Dark Mode, then at relevant smaller sizes. Test with pointer and
  keyboard. Include empty, dense, error and permission states when affected.

### Try the local synthetic demo

For a browser-only preview, follow the [static demo guide](web/pages-demo/README.md).
For the API-backed demo, use Linux with Git, Python 3.12+, Node.js 24, GNU Make
and Podman. Run the following from the checkout:

```sh
make bootstrap
make demo-web
```

Open the loopback HTTPS address printed in the terminal and sign in as
`operator` with the password you choose at first launch. The demo builds the
web UI and uses a self-signed certificate. Never point it at a real database.
For a configured manual web/API installation, see
[Operations](docs/OPERATIONS.md#start-a-configured-installation).

## Evidence and permissions

Use deterministic, source-backed assessments. Keep installed software,
hardware identity, configuration exposure and technician decisions separate.
An unknown result is not proof of safety. See [firmware matching](docs/firmware-fix-matching.md)
and [sources](docs/SOURCES.md). Preserve original advisory revisions and keep
published severity distinct from an internal assessment.

Enforce access on the server for requests, exports and jobs. The Team filter
does not grant access. Use synthetic inventory and public advisory material
with provenance. Never add customer records, real credentials, databases,
private hostnames or screenshots of live data to a commit or CI artifact.

## Docker Compose deployments

A systemd unit is not a substitute for Compose support. When adding or changing
a background job, its configuration, or persistent data, update and test both
the [source-built deployment](compose.yaml) and the [prebuilt Docker deployment](deploy/compose/compose.yaml).
Check first start and a restart with existing volumes, startup without external
network access, and which services can read or write shared volumes. Keep
public-feed workers isolated from database credentials unless the job needs
database access. Document new outbound destinations and any setup changes.
Test with a disposable project and synthetic data before updating a release.
Keep the published prebuilt image and its Compose services in sync in the same
rollout. Do not introduce environment-specific names into code for a test host.
Technical identifiers stay unchanged until the planned repository migration.

## Request or add a feature

[Open an issue](https://github.com/Nilleftw/beacon/issues) in English.
Describe the problem, the desired workflow and what should count as success.
A small synthetic example, public vendor documentation or a screenshot of
synthetic data is more useful than private customer inventory. For a new
vendor or product, identify which parts are needed: advisory ingestion,
firmware catalog, lifecycle, matching, or all of them. These are separate
capabilities.

To add vendor support:

1. Check the [existing sources](docs/SOURCES.md) and
   [catalog coverage](docs/fortios-release-catalog.md). Link official public
   advisories or release notes, describe the source format and whether a
   credential is required.
2. Add a source adapter/parser with representative public or synthetic
   fixtures. Preserve original evidence, documented products and versions.
   Do not match all devices from one vendor when the product scope is unclear.
   Unknown or contradictory evidence remains unconfirmed.
3. Implement product-specific version ordering and supported assessment
   semantics according to [firmware fix matching](docs/firmware-fix-matching.md).
   Test both true matches and false matches, including different products,
   missing models and versions.
4. If the feature requires a worker or configuration, wire both source-built
   and prebuilt Compose, keep network and credential access least-privileged,
   and update [network requirements](docs/NETWORK.md).
5. Update [the current source coverage documentation](docs/SOURCES.md) and
   relevant settings/help. Run the required tests and verify the actual UI
   and deployment path before submitting a PR.

If using an AI coding assistant, start with the
[documentation map and example prompt](docs/DOCUMENTATION.md#optional-ai-starting-prompt).
Do not provide live customer data or secrets to the assistant.
