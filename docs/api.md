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
| `GET` | `/healthz` | Public, when enabled | Optional root health page alias, controlled by `healthz.root_alias`. |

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
and attribution material and return each archive's source-specific `Content-Type`.
The bundled FreeDict archives use `application/x-xz`; Apertium and Open English
WordNet archives use `application/gzip`. The browser source page at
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
`security_id`. Malformed JSON and invalid JSON field types return 400. Bodies
over 256 KiB return 413. Missing, invalid, or unknown report fields, invalid
form tokens, and an unconfirmed review return 422; an invalid review token
returns a fresh review token with the same status. Automated submissions receive
the ordinary review and success responses but are not delivered.

Additional server endpoints include:

| Method | Path | Access | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/server/auth/check` | Bearer token | Validate an operator or owner token without returning it or updating its use time. |
| `GET` | `/api/v1/server/dpo` | Public | Return the configured DPO name, contact address, and privacy URL. |
| `GET` | `/api/v1/server/privacy` | Public | Return the localized privacy policy, structured disclosures, and conditional CCPA state. |
| `GET` | `/api/v1/server/security` | Public | Return security reporting contacts, policy links, and PGP-key metadata. |
| `GET` | `/api/v1/server/preferences` | Public | Read this request's effective browser preferences: `theme`, `lang`, and namespaced `prefs`. |
| `GET` | `/api/v1/server/preferences/sync` | Public | Export preferences with a URL-safe `code` and an absolute `url` when the request origin resolves. |
| `GET` | `/api/v1/server/preferences/sync/import` | Public | Apply preference values from query parameters or `code`; returns effective values with `applied` and `ignored` arrays. |
| `POST` | `/api/v1/server/preferences` | Public | Save JSON or form preference fields and return effective values with `applied` and `ignored` arrays. |
| `GET` | `/api/v1/security/blocklists/{id}` | Operator Bearer token | Read one blocklist source's fail-open status, latest failure reason, freshness marker, and sanitized configured URL in the standard success envelope. |
| `GET` | `/api/v1/geoip/{database}` | Operator Bearer token | Read one GeoIP database's status, database type, fixed source URL, latest failure reason, and freshness marker. The response is never cached. |
| `POST` | `/api/v1/security/blocklists/{id}/refresh` | Operator Bearer token | Force one source refresh, bypassing only its hourly throttle; returns updated detail or a localized upstream failure without exposing the raw error. |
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
| `GET` | `/metrics[/{service}]` | Service-specific Bearer token by default | Root alias, mounted when `metric.root_alias` is true (default true). |

### Privacy page response

`GET /api/v1/server/privacy` returns the public page envelope. Its `data`
object always includes `summary`, `cookies`, `data`, `tracking`, `retention`,
`third_party`, `ccpa`, and `content`, along with localized page `sections` and
the sanitized operator `extension`:

```json
{
  "ok": true,
  "data": {
    "summary": {
      "data_stored_on_server": true,
      "data_sold": false,
      "user_control": true
    },
    "cookies": {
      "essential": {"enabled": true, "description": "..."},
      "preferences": {"enabled": true, "description": "..."},
      "analytics": {"enabled": false, "description": "..."}
    },
    "data": {
      "sold": false,
      "stored_on_server": true,
      "sharing": [{"condition": "analytics", "when": "with consent", "data": "page views"}]
    },
    "tracking": {"enabled": false, "type": "", "type_name": ""},
    "retention": {"period": "...", "export_available": true, "deletion_available": true},
    "third_party": {"services": []},
    "ccpa": {
      "applicable": false,
      "opt_out_url": "/server/privacy#ccpa-opt-out",
      "user_opted_out": false
    },
    "content": {"consent_message": "...", "data_usage": "..."},
    "extension": ""
  }
}
```

The `ccpa` object is always returned. `applicable` follows
`privacy.data.sold`; when false the page includes a no-sale notice and no
opt-out form, and when true it includes the CSRF-protected opt-out form.
`user_opted_out` reflects the request's `ccpa_opt_out` cookie. Analytics
tracking and its third-party disclosure are included only when configured.
Configured third-party policy links are rendered only for HTTPS URLs. The
GraphQL `privacyPage` field exposes the same data with camel-case field names.

Token-management API routes accept Bearer credentials only; browser cookies
do not authorize API requests. Owner primary tokens manage that owner's
tokens, while the operator token can manage linked tokens for the system
owner. Linked tokens cannot manage tokens, and the operator token cannot
reveal, rotate, or revoke the system owner's primary token. Primary-token
issuance requires no token but returns `409` when the caller already presents
a valid token. Token secrets are returned only by explicit issuance, reveal,
or rotation actions in no-store responses.

Preference routes do not require Bearer credentials. The preferences read and
export routes read only the current request's preference cookies; export
includes an encoded code and an absolute import URL only when the public
request origin resolves. Import deliberately uses `GET` so a shared browser
link can apply preferences; explicit query fields override the matching values
inside `code`. Import and `POST /api/v1/server/preferences` write theme,
language, and preference cookies only when this browser's consent cookie
grants the Preferences category. The JSON result reports blocked writes with
`consent_required` and reports accepted or invalid values through `applied`
and `ignored`. An API preference write with no valid fields returns `400`.
API preferences writes do not require a browser CSRF token.

Blocklist detail and refresh operations also require the operator Bearer token.
They do not use browser-cookie authentication or CSRF tokens; a manual refresh
always forces the selected source past its hourly update throttle, even when
scheduled auto-update is disabled.

## OpenAPI and GraphQL

- OpenAPI JSON: `/api/v1/server/swagger` and `/api/swagger`.
- Interactive OpenAPI page: `/server/docs/swagger`.
- GraphQL: `POST` or supported query `GET` at `/api/v1/server/graphql`.
- Interactive GraphQL page: `/server/docs/graphql`.

GraphQL is query-only. The schemas and interactive pages describe the runtime
contracts; this page summarizes the public integration points. Public-only
queries use `Cache-Control: public, max-age=30`; queries that select per-request
fields such as `health` use `private, no-store`, including when the field comes
through a fragment or alias.

The unversioned discovery endpoint is also available as the typed GraphQL
field `autodiscover`. It reports the request's validated public origins, so a
query selecting it uses `Cache-Control: private, no-store`.

```graphql
query {
  autodiscover {
    name
    version
    api { currentVersion }
    urls
    cliVersions { key value { key value } }
  }
}
```

GraphQL list fields `dictionaries`, `definitions`, `matches`, and `entries`
return an object with `items` and `pagination`. The pagination object reports
`page`, `limit`, `total`, and `pages`, matching the corresponding REST list
response. For example:

```graphql
query {
  definitions(term: "hello", page: 1, limit: 10) {
    items { database headword text source license attribution }
    pagination { page limit total pages }
  }
}
```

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
envelope and a canonical error envelope on failure. Malformed request formats
return `400 BAD_REQUEST`; valid requests with missing or invalid parameter
values return `422 VALIDATION_FAILED`. Missing lexical entries produce the
documented not-found result. GraphQL execution errors use HTTP 200 and include
the canonical code and status in `errors[].extensions`; malformed
GraphQL-over-HTTP requests use the appropriate transport status. Rate limits
return `429 RATE_LIMITED` with `Retry-After`. Use the OpenAPI document for each
operation's exact fields and status codes. Documented standard 4xx and 5xx
responses use the OpenAPI `Error` schema even when an operation-specific
response only supplies its description. GraphQL transport errors keep the
GraphQL response map, and browser-report intake keeps its empty-body `429`
contract. Optional `details` is omitted when the response has no structured
context.
