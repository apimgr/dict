# Security and privacy

The service is self-hosted. Dictionary lookups are public and read-only.
Operator and owner credentials protect administrative and owner-scoped
operations; the service has no user accounts. Use HTTPS for remote access and
restrict operator access at the network boundary.

## Credentials and stored data

The generated `server.operator_token` is kept in `secrets.yml` and disclosed
once at first start. It grants operator access and must be handled as a
credential. Send it in `Authorization: Bearer <token>`; URLs and query
parameters are not accepted as credentials. Owner tokens are separate,
owner-scoped credentials. The primary owner token manages that owner's linked
tokens. An owner token does not grant operator access. The
`/api/v1/server/auth/check` endpoint checks a supplied credential without
returning it or updating its last-used time.

Protect `server.yml`, `secrets.yml`, configuration drop-ins, and private key
files. Unix private files use mode `0600`; Windows system-mode paths are
restricted to the service account, SYSTEM, and Administrators. Keep database
backups protected as well: they contain owner-token and security-report state.
Owner-token values are stored encrypted for owner reveal, with hashes used for
lookup; the operator token is validated by hash and is not stored in the
database.

## Browser request protection

Mutating browser forms use a signed double-submit CSRF token. The server sets
a `csrf_token` cookie with `SameSite=Strict`; `Secure` follows
`web.csrf.secure`, and the cookie is readable by page JavaScript. Forms submit
the same token in a hidden `csrf_token` field, and same-origin script requests
use the `X-CSRF-Token` header. The signature is bound to the current
`owner_token` cookie, so a token issued in one owner context cannot be replayed
in another.

CSRF checks apply to state-changing frontend routes. `/api/**` routes are
outside CSRF scope, and requests authenticated with an `Authorization:
Bearer` header do not need a browser token. There is no `Origin`-header
bypass. Missing or invalid tokens return `403` with `CSRF_FAILED` and are
recorded as `security.csrf_failure`. `web.csrf.enabled` may be disabled for a
deployment with no browser forms; configured frontend exemptions use
`web.csrf.exempt_paths`.

## Network exposure and abuse controls

Bind listeners to loopback when a reverse proxy is the public entry point.
Configure trusted proxies explicitly before relying on forwarded client IP,
scheme, host, prefix, or CORS origin headers. Do not trust forwarded headers
from arbitrary clients. Restrict the DICT listener to clients that need it.

Rate limiting is always on for covered request classes. Defaults are 120 read
requests, 10 write requests, 120 health requests, and 240 total requests per
client per minute. Token operations allow 10 attempts per 15 minutes; failed
authentication allows 5 attempts per IP per 15 minutes. Authentication
failures are throttled without revoking a token. Limits are configured under
`limit.rate.*`; an unavailable external rate-limit cache falls back to local
counters and does not fail open. See the [configuration reference](configuration.md).

The optional IP blocklist controls are under `security.blocklists.*` and
`security.allowlist`. The built-in threat list is active by default. Use an
allowlist only for known trusted addresses and keep its entries current.
Request processing is bounded, request paths are validated, and security
headers are emitted. Public health and discovery responses omit credentials
and local filesystem paths. Debug endpoints require explicit debug mode and
the operator credential.

## Reporting a vulnerability

Use `/server/security` for the human-readable reporting instructions and
current contact options. The machine-readable `/.well-known/security.txt`
lists those channels in RFC 9116 preference order. Its contact form link
includes a rotating `security_id`; open that link to select the security
report form. The report is validated and reviewed before confirmation. If the
submission is accepted, the service stores its contents encrypted and returns
a tracking identifier.

The public policy is at `/server/security/policy`; public acknowledgments are
at `/server/security/thanks`. Researchers may receive a status link at
`/server/security/report/{tracking_id}`. That link includes a one-shot status
token, not an API credential. It reveals only the report state, maintainer
comment, and expected disclosure date. The token is hashed, compared in
constant time, and usable once per UTC day. `HEAD` does not consume a use. The
link expires 30 days after the report closes. Status responses are not cached
or indexed. Do not include exploit details in a public issue.

## Public discovery and security endpoints

The service defines these `/.well-known/` entries:

- `/.well-known/security.txt` is the RFC 9116 security contact document.
- `/.well-known/pgp-key.asc` is available while a security keypair is
  configured.
- `/.well-known/llms.txt` publishes the generated public endpoint guide.
- `/.well-known/acme-challenge/{token}` is used when ACME HTTP-01 is active.

Unknown `/.well-known/` entries return `404`. This project does not enable
WebFinger, OpenID Provider Metadata, Android App Links, Apple association, or
MTA-STS endpoints.

Other public security and discovery pages are `/server/security`,
`/server/security/policy`, `/server/security/thanks`, `/server/healthz`, and
`/server/docs/swagger` and `/server/docs/graphql`. The versioned API exposes
health at `/api/v1/server/healthz` and the security overview, policy, and
acknowledgments at `/api/v1/server/security`,
`/api/v1/server/security/policy`, and `/api/v1/server/security/thanks`.
Health responses provide operational status without local paths or
credentials. Discovery output uses configured public origins and does not
treat an untrusted `Host` header as proof of the server's public identity.

## Data and privacy

Bundled reference files are public, read-only data with per-source license and
attribution terms. Lookup terms are user input and may reveal interests; they
are not sent to an external dictionary provider. Operators remain responsible
for access logs, backups, retention settings, and the legal terms that apply
to their deployment.
