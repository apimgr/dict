# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never expose secrets, DSNs, internal hostnames/IPs, file paths, dependency details, or stack traces in public health/API responses.
- Never add health subroutes or invent an alternate health schema; follow the canonical health structure and exact field order.
- Never add unversioned API routes outside the exhaustive exceptions in AI.md.
- Never create singular collection routes or hardcode `v1` where the configured API base/version helper applies.
- Never return ad hoc error bodies or put `Retry-After` in an error body.
- Never implement a public-facing API feature without its paired page unless AI.md explicitly defines it as machine-only or credential-gated.
- Never downgrade HTTPS failures to HTTP or silently serve without a configured HTTPS certificate.
- Never expose DNS provider credentials or pass them through environment variables beyond the specified provider-construction call.

## CRITICAL - ALWAYS DO

- Return the complete public-safe health contract, including status, restart/degraded reasons, build/runtime information, features, checks, and safe aggregate statistics.
- Keep `/server/healthz`, the versioned API health route, and allowed unversioned aliases aligned; use maintenance state in `status`, not `mode`.
- Version API routes as `/api/{api_version}/...` and use lowercase, hyphenated, plural collection names with stable resource IDs.
- Pair user-facing API resources with web routes and keep page data consistent with the API. Machine-only endpoints are the documented exception.
- Use the canonical success/error response shapes, correct status codes, content negotiation, and generated OpenAPI/GraphQL documentation synchronized with routes.
- Validate every parameter and body on the server; bound request sizes/timeouts and use standard HTTP semantics.
- Use Let's Encrypt HTTP-01, TLS-ALPN-01, or DNS-01 as specified. Validate certificate identity, expiry, readability, and ownership before serving TLS.
- Store DNS-01 credentials as a flat secret map in `secrets.yml`, encrypt values at rest, and never log or return them.
- Keep overlay traffic on HTTP semantics; never redirect Tor/I2P requests to HTTPS.

## Key Rules

- Treat route inventories, schemas, status codes, and ordering in AI.md as exact contracts.
- Keep health, API, web, OpenAPI, GraphQL, and TLS behavior mutually consistent.

For complete details, see AI.md PART 13, 14, 15.
