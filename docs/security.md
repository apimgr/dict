# Security and privacy

The service is intended to be self-hosted. Dictionary lookups are public and
read-only; operator and ownership functions use separate credentials. Keep
administrative endpoints behind trusted network controls and use HTTPS for
remote access.

## Credentials

The generated `server.token` is stored in `secrets.yml` and shown only in the
startup banner that generated it. Treat it as an operator credential. Send it
as `Authorization: Bearer <token>`; URLs and query parameters are not accepted
as credentials. The `/api/v1/server/auth/check` endpoint validates a supplied
operator or owner credential without returning it or updating its use time.

Owner tokens authorize owner-scoped operations where a project defines them;
this project has no mutable owner resources. Owners use the primary token to
manage their linked tokens. Operator routes require the operator token, and
an owner token does not grant operator access. Protect `secrets.yml` and
private key files with the platform's private-path permissions: Unix files
use mode `0600`, and Windows system-mode paths grant access only to the
service account, SYSTEM, and Administrators.

## Browser request protection

Mutating browser forms use a stateless signed double-submit CSRF token. The
server sets a `csrf_token` cookie with `SameSite=Strict`, `Secure` according to
`web.csrf.secure`, and without `HttpOnly` so the page's JavaScript can read it.
Each form submits the same token in a hidden `csrf_token` field; same-origin
script requests use the `X-CSRF-Token` header. The signed token is bound to the
current `owner_token` cookie, so a token issued in one owner context cannot be
replayed in another.

CSRF checks apply to state-changing frontend routes. `/api/**` routes are
outside CSRF scope, and requests using an `Authorization: Bearer` header do
not need the browser token. There is no `Origin`-header bypass. Invalid or
missing tokens return `403` with `CSRF_FAILED` and are recorded as
`security.csrf_failure`. The `web.csrf.enabled` setting may be disabled only
for deployments with no browser forms; configured frontend exemptions are
listed under `web.csrf.exempt_paths`.

## Network exposure

Bind listeners to loopback when a reverse proxy is the public entry point.
Configure trusted proxies explicitly before relying on forwarded client IP,
scheme, host, prefix, or CORS origin headers. Do not trust forwarded headers
from arbitrary clients. Restrict the DICT listener to clients that need it.

The server validates request paths, bounds request processing, applies rate
limits, and emits security headers. Public health and discovery responses
contain operational status but omit local filesystem paths and credentials.
Debug endpoints are disabled unless explicitly enabled and require the
operator token.

## Reporting a vulnerability

Use the public security reporting form at `/server/contact`. A current
`security_id` selects its security report fields and is also advertised by the
security contact resources. The form validates and reviews a report before
confirmation. The server stores report content encrypted and limits public
status responses to triage fields. Do not include exploit details in a public
issue.

## Public standards and discovery endpoints

- `/api/autodiscover` identifies the server and supported client releases.
- `/.well-known/security.txt` provides security contact information.
- `/.well-known/llms.txt` publishes a generated, public endpoint guide.
- `/server/healthz`, `/api/v1/server/healthz`, and its `.txt` alias expose
  public health status.
- `/server/docs/swagger` and `/server/docs/graphql` provide API documentation.

Discovery output uses configured public origins. It does not treat an
untrusted `Host` header as proof of the server's public identity.

## Data and privacy

The bundled reference files are public, read-only data with per-source license
and attribution terms. Search terms are user input and may reveal interests;
they are not sent to an external dictionary provider. Operators remain
responsible for access logs, backups, retention settings, and the legal terms
that apply to their deployment.
