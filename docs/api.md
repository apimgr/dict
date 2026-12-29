# API reference

The HTTP API is versioned under `/api/v1`. Public dictionary reads do not
require authentication. JSON endpoints support an explicit
`Accept: text/plain`, HTTP-tool text detection, and `.txt` aliases where
specified. An explicit JSON `Accept` value takes precedence. GraphQL, MCP,
and source archive responses keep their own formats.

## Discovery and health

| Method | Path | Access | Purpose |
|---|---|---|---|
| `GET` | `/api/autodiscover` | Public | Identify the server, API version, CLI releases, and public origins. |
| `GET` | `/api/v1/server/healthz` | Public | Structured health and feature state. |
| `GET` | `/api/v1/server/healthz.txt` | Public | Plain-text health summary. |
| `GET` | `/api/healthz` | Public | Unversioned direct alias of the current versioned health API. |
| `GET` | `/server/healthz` | Public | Health result negotiated as HTML, JSON, or text. |
| `GET` | `/healthz` | Public, when enabled | Optional root health page alias, controlled by `healthz.root.enabled`. |

Health output reports public component status and checks. It does not expose
filesystem paths or operator credentials.

## Lexical endpoints

| Method | Path | Parameters |
|---|---|---|
| `GET` | `/api/v1/dictionaries` | Optional `language`, `content_type`, `page`, `limit`, `sort`, and `order`. |
| `GET` | `/api/v1/definitions` | Required `term`; optional `database`, `page`, `limit`, `sort`, and `order`. |
| `GET` | `/api/v1/matches` | Required `term`; optional `database`, `strategy`, `page`, `limit`, and `order`. |
| `GET` | `/api/v1/entries` | Required `database` and `headword`; optional `page`, `limit`, `sort`, and `order`. |
| `GET` | `/api/v1/sources` | Required `source` key or DICT database name; returns the selected source's provenance, license, attribution, and archive URL. |
| `GET` | `/api/v1/sources/{source}/archive` | Source key; returns the original source archive and notices as a binary response. |

List and search responses include pagination metadata. Lexical entries identify
their source database. Source archive downloads preserve the upstream archive
and attribution material. The browser source page at
`/dictionaries/{database}/source` uses the source record endpoint and links to
the archive download. GraphQL exposes the same public record through
`dictionarySource(source: String!)`.

## Server content and reports

The localized content routes are `GET /api/v1/homepage`,
`/api/v1/server/about`, `/help`, `/privacy`, and `/terms`. They accept an
optional `lang` value. `GET /api/v1/server/contact` returns a fresh report-form
descriptor and single-use challenge. Contact submissions use
`POST /api/v1/server/contact`; the API first returns a review step, then
requires a signed review token and `confirmed=true` for confirmation. The
security reporting fields are selected by a valid current or recently issued
`security_id`.

Additional server endpoints include:

| Method | Path | Access | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/server/auth/check` | Bearer token | Validate an operator or owner token without returning it or updating its use time. |
| `GET` | `/api/v1/server/dpo` | Public | Return the configured DPO name, contact address, and privacy URL. |
| `GET` | `/api/v1/server/security` | Public | Return security reporting contacts, policy links, and PGP-key metadata. |
| `GET` | `/api/v1/server/security/policy` | Public | Return the coordinated-disclosure policy. |
| `GET` | `/api/v1/server/security/thanks` | Public | List published security acknowledgements. |
| `POST` | `/api/v1/server/reports/{name}` | Public | Accept browser security and network reports; supported media types receive an empty `204` for valid or malformed payloads. Rate-limited requests receive an empty `429`; unsupported media types receive `415`. |
| `GET` | `/api/v1/server/preferences/tokens` | Primary owner or operator Bearer token | List masked token metadata for that owner; the operator token addresses the system owner. |
| `POST` | `/api/v1/server/preferences/tokens` | Primary owner or operator Bearer token | Create a linked token for that owner; the operator token addresses the system owner. |
| `POST` | `/api/v1/server/preferences/tokens/primary` | Public | Issue a primary owner token on request; a caller with any existing valid token receives `409`. |
| `POST` | `/api/v1/server/preferences/tokens/primary/reveal` | Primary owner Bearer token | Reveal the primary token on explicit request. |
| `POST` | `/api/v1/server/preferences/tokens/primary/rotate` | Primary owner Bearer token | Replace the primary token while preserving its owner and linked tokens. |
| `DELETE` | `/api/v1/server/preferences/tokens/primary` | Primary owner Bearer token | Revoke the primary and delete its owner and linked tokens. |
| `POST` | `/api/v1/server/preferences/tokens/{token_id}/reveal` | Primary owner or operator Bearer token | Reveal a linked token on explicit request; the operator can manage system-owner linked tokens. |
| `POST` | `/api/v1/server/preferences/tokens/{token_id}/rotate` | Primary owner or operator Bearer token | Replace a linked token; the operator can manage system-owner linked tokens. |
| `PATCH` | `/api/v1/server/preferences/tokens/{token_id}` | Primary owner or operator Bearer token | Rename a linked token or change its expiry; the operator can manage system-owner linked tokens. |
| `DELETE` | `/api/v1/server/preferences/tokens/{token_id}` | Primary owner or operator Bearer token | Revoke a linked token; the operator can manage system-owner linked tokens. |
| `GET` | `/api/v1/server/metrics[/{service}]` | Service-specific Bearer token by default | Return Prometheus, Grafana, or Loki endpoint data. |
| `GET` | `/api/metrics[/{service}]` | Service-specific Bearer token by default | Unversioned alias for the current versioned metrics handlers. |
| `GET` | `/metrics[/{service}]` | Service-specific Bearer token by default | Root alias, mounted when `metrics.root.enabled` is true (default true). |

Token-management API routes accept Bearer credentials only; browser cookies
do not authorize API requests. Owner primary tokens manage that owner's
tokens, while the operator token can manage linked tokens for the system
owner. Linked tokens cannot manage tokens, and the operator token cannot
reveal, rotate, or revoke the system owner's primary token. Primary-token
issuance requires no token but returns `409` when the caller already presents
a valid token. Token secrets are returned only by explicit issuance, reveal,
or rotation actions in no-store responses.

## OpenAPI and GraphQL

- OpenAPI JSON: `/api/v1/server/swagger` and `/api/swagger`.
- Interactive OpenAPI page: `/server/docs/swagger`.
- GraphQL: `POST` or supported query `GET` at `/api/v1/server/graphql`.
- Interactive GraphQL page: `/server/docs/graphql`.

GraphQL is query-only. The schemas and interactive pages describe the runtime
contracts; this page summarizes the public integration points.

## MCP

MCP Streamable HTTP uses `POST /api/v1/server/mcp`, with aliases `/api/mcp` and
`/mcp`. Every request requires a valid REST Bearer token: an owner primary or
linked token, or the operator token. A linked token is recommended for an
integration and can be limited to the `read` scope; the tool registry exposes
only operations allowed for that token, and MCP's `read` scope admits
read-only tools. `GET /api/v1/server/help/mcp` describes the endpoint and
eligible tools.

## Response and error behavior

JSON responses use the standard `{ "ok": true, "data": ... }` success
envelope and a canonical error envelope on failure. Invalid parameters return
client errors; missing lexical entries produce the documented not-found
result. Use the OpenAPI document for each operation's exact fields and status
codes.
