# Security

Report a security issue privately to the repository maintainer. Do not include
credentials, customer information or working exploit material in public
issues. A useful report names the affected version, describes the impact,
and explains the behavior using synthetic data where possible.

Beacon does not scan, log in to or modify managed devices. It compares
recorded inventory with vendor evidence. An unknown assessment is not a
clearance, and a published mitigation is not automatically a compatible fix.

Before any shared deployment, review [operations](docs/OPERATIONS.md) and
[authentication](docs/AUTH.md). Keep PostgreSQL private, verify access with
restricted accounts, use trusted HTTPS and rehearse a restore. Do not commit
secrets, inventory or database dumps even to a private repository.
