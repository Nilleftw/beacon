# ADR 0031 — Local production authentication

Status: historical decision accepted for P2, 2026-11-26; superseded by later local-account and optional Entra support. See [current authentication guide](../AUTH.md).

The organisation will not register an Entra application. An explicitly selected local mode provides one self-hosted operator account. The server stores a scrypt password hash in configuration, requires an exact HTTPS Origin for login, and throttles failed attempts in PostgreSQL across workers (five failures cause a 15-minute lockout). The account maps to a fixed principal UUID and a server-selected customer UUID; customer grants remain mandatory and are rechecked on every request. Successful login creates the existing 30-minute opaque session with Secure/HttpOnly cookie and CSRF token. Logout revokes it. The local session uses the reserved nil identity-tenant UUID and is accepted only by local mode.

The mode requires `FORTIWATCH_AUTH_MODE=local`; development auth stays forbidden. HTTPS, a non-owner PostgreSQL role, migration checks and forced tenant RLS remain required. This supports one configured operator. Multi-user management, password reset and MFA are not included. Do not expose it publicly before an infrastructure security review.
