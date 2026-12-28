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
| `GET` | `/server/healthz` | Public | Browser health page. |

Health output reports public component status and checks. It does not expose
filesystem paths or operator credentials.

## Lexical endpoints

| Method | Path | Parameters |
|---|---|---|
| `GET` | `/api/v1/dictionaries` | Optional `language`, `content_type`, `page`, `limit`, `sort`, and `order`. |
| `GET` | `/api/v1/definitions` | Required `term`; optional `database`, `page`, `limit`, `sort`, and `order`. |
| `GET` | `/api/v1/matches` | Required `term`; optional `database`, `strategy`, `page`, `limit`, and `order`. |
| `GET` | `/api/v1/entries` | Required `database` and `headword`; optional `page`, `limit`, `sort`, and `order`. |
| `GET` | `/api/v1/sources/{source}/archive` | Source key; returns the original source archive and notices as a binary response. |

List and search responses include pagination metadata. Lexical entries identify
their source database. Source archive downloads preserve the upstream archive
and attribution material.

## Server content and reports

The localized content routes are `GET /api/v1/homepage`,
`/api/v1/server/about`, `/help`, `/privacy`, and `/terms`. They accept an
optional `lang` value. `GET /api/v1/server/contact` returns a fresh report-form
descriptor and single-use challenge. Contact submissions use
`POST /api/v1/server/contact`; the API first returns a review step, then
requires a signed review token and `confirmed=true` for confirmation. The
security reporting fields are selected by a valid current or recently issued
`security_id`.

## OpenAPI and GraphQL

- OpenAPI JSON: `/api/v1/server/swagger` and `/api/swagger`.
- Interactive OpenAPI page: `/server/docs/swagger`.
- GraphQL: `POST` or supported query `GET` at `/api/v1/server/graphql`.
- Interactive GraphQL page: `/server/docs/graphql`.

GraphQL is query-only. The schemas and interactive pages describe the runtime
contracts; this page summarizes the public integration points.

## MCP

MCP Streamable HTTP uses `POST /api/v1/server/mcp`, with aliases `/api/mcp` and
`/mcp`. It requires the operator Bearer token and exposes eligible read-only
API operations. `GET /api/v1/server/help/mcp` describes the configured
endpoint and available tools.

## Response and error behavior

JSON responses use the standard `{ "ok": true, "data": ... }` success
envelope and a canonical error envelope on failure. Invalid parameters return
client errors; missing lexical entries produce the documented not-found
result. Use the OpenAPI document for each operation's exact fields and status
codes.
