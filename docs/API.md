# Programmatic API

> The automation credential-management UI is deferred to v0.1.7. The following is implementation reference, not an available provisioning workflow in v0.1.6. Existing backend authorization and credential lifecycle protections remain unchanged.

Beacon exposes a deliberately small, authenticated HTTPS API for external CMDB
and other authorized clients. It is separate from the optional [NetBox connector](NETBOX.md).
Creating a Beacon API token makes no outbound calls, discovers no inventory
and does not enable automatic synchronization.

## Provision a dedicated account

1. An Operator creates an ordinary managed local account in Settings →
   Users & roles, and assigns the narrowest applicable built-in or custom role.
2. Complete the account's first sign-in and password change. Enable the
   independent **API access** account setting.
3. Sign in as the dedicated account and open Account → API tokens. Name the
   token, select only the scopes required, and choose 30, 90, 180 or 365 days
   (default 30). Copy the one-time credential directly into the integration's
   secret store. It cannot be revealed again.

Configured bootstrap/emergency or Entra logins cannot issue persistent API
credentials. Do not share a personal Operator token with an integration.
Operators may list and revoke another managed account's tokens, never mint or
reveal them.

## Authenticate requests

Send `Authorization: Bearer <token>` only over a certificate-verified HTTPS
connection. Do not put tokens in URLs, request bodies, scripts, command history,
or logs. The caller should load the value from a protected secret store.
For example (where the shell environment is already populated securely):

```bash
printf 'Authorization: Bearer %s\n' "$BEACON_API_TOKEN" | curl --fail-with-body --header @- \
  "https://beacon.example.test/api/msp/workspaces"
```

The token is not a browser session: do not send cookies or CSRF tokens in bearer
requests. Sending cookies together with Authorization is rejected. Browser
requests continue to require their ordinary authenticated session and
write-request CSRF protection. No bearer is accepted on authentication,
account/token management, backups, audit, exports, mail, administrative or
integration settings routes, nor on destructive or bulk-import operations.

Each request must satisfy the exact method/route policy, the token's selected
scope and the account's current effective permissions. Scope IDs are independent:
a token with `devices_write` does not implicitly include `devices_read`; choose
both if needed. The account-level API flag alone grants nothing.

## Endpoint contract

These endpoints reuse existing application response and validation contracts.
The selected account's normal customer grants apply. Managed local accounts
currently have organization-wide feature access across authorized customers; team
assignment is a responsibility filter, not an access boundary. A token does not
create any new customer grant or support a narrower per-customer ACL in this version.

| Scope | Verb | Route |
| --- | --- | --- |
| `customers_read` | GET | `/api/msp/workspaces` |
| `customers_read` | GET | `/api/sites` |
| `devices_read` | GET | `/api/assets`, `/api/assets/{asset_id}` |
| `devices_write` | POST | `/api/assets` |
| `devices_write` | PATCH | `/api/assets/{asset_id}/identity`, `/api/assets/{asset_id}/version` |
| `advisories_read` | GET | `/api/advisories`, `/api/findings`, `/api/findings/{asset_id}/{vendor}/{advisory_id}/workflow` |
| `models_read` | GET | `/api/device-models` |
| `firmware_read` | GET | `/api/fortios-releases`, `/api/product-releases` |

Obtain a workspace UUID from the workspace list. For customer-level calls
select it with `?workspace_id=<UUID>` or the `X-Beacon-Tenant` header. If both
are present they must agree. If omitted, the installation's default workspace is
used. Model and firmware reads return existing catalog/release evidence; use
the same product identity as in an asset. Device list/detail includes the
existing assessment summary. Workflow history is read-only for bearer
credentials in this version. Device writes use existing validators, optimistic
concurrency checks, tenant boundaries, audit and evaluation scheduling.

List requests support the existing `limit` and `offset` parameters where
provided. Use `external_id` on asset requests to identify inventory from a
CMDB; uniqueness is per workspace. To create a device, POST a JSON object with
`site_id`, `hostname`, `vendor`, `product`, `version` and any existing optional
`model`, `platform`, `edition`, `external_id`. Identity edits require current
`expected_hostname` and `expected_site_id`; version edits require the currently
recorded version. Read current state before mutation and treat 409 as a
conflict, not permission to overwrite newer evidence.

## Operational behavior

- Invalid, expired or revoked credentials: 401. Missing scope, account/resource
  grants, mixed authentication or forbidden route: 403. Invalid request: 422.
  Resource absence: 404. Conflict: 409. Rate exceeded: 429 with Retry-After.
- The bearer admission limit is 1,200 requests per UTC minute across the
  installation and 120 authenticated authorized requests per token per minute.
  Respect Retry-After. There are at most 100 retained token records per account.
- Only a high-entropy secret's SHA-256 digest is retained. The API displays
  name, selected/effective scopes, creation/expiry/last use and revocation.
  Token creation, explicit revocation, account grant changes and bearer write
  requests are audited without token material. Successful mutations also use
  the existing object audit events. Last use reflects successful authorization,
  not necessarily a successful resource operation.
- Removing API access, blocking/removing the account, resetting/changing the
  password permanently revokes its outstanding tokens; re-enabling does not
  revive them. Roles are rechecked live, so a token cannot bypass a role
  downgrade. To replace a token create a new one, securely switch the
  integration, then revoke the old one.
- Supported application backups exclude API token records and restores clear
  any remaining token records. Cold host recovery with the matching backup helper
  permanently revokes restored API tokens before startup. Account API grants and
  audit history are retained; generate replacement tokens after recovery.
