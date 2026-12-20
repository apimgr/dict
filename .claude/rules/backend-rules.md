# Backend Rules (PART 9, 10, 11, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never expose stack traces, database details, paths, secret values, or internal host data in client responses.
- Never retry non-idempotent work after a request may have reached the peer; honor `Retry-After` for 408/429.
- Never concatenate input into SQL, use `SELECT *` in application queries, or perform destructive schema changes.
- Never store operator-editable configuration in the database; never add a second database migration/version mechanism.
- Never use credentials in cache keys or cache private/session-dependent responses as public.
- Never weaken authentication, CSRF, CSP, CORS, abuse limits, or safe defaults to improve convenience.
- Never route outbound Tor traffic to a destination supplied by an inbound visitor.
- Never use Tor relay/exit functionality or expose overlay addresses without explicit configuration.
- Never add HTTPS, HSTS, or upgrade redirects to Tor or I2P overlay requests.

## CRITICAL - ALWAYS DO

- Return canonical API errors with the correct HTTP status and localized public-safe message; log internal context with a request ID.
- Retry only idempotent operations or operations protected by a receiver-honored idempotency key; use bounded timeouts and backoff.
- Use parameterized database queries with named columns. Make schema changes additive and idempotent in the required phase order; never drop tables/columns.
- Use database transactions for multi-row consistency and verify rollback/failure behavior.
- Keep cache keys hierarchical and lowercase; use per-content TTLs, invalidate on updates, and never let cache retention extend token validity.
- Encrypt secrets at rest, redact credentials from all logs and output, and require constant-time comparisons for credentials.
- Use secure HTTP headers, strict input validation, CSRF protections for browser state changes, and canonical request/response contracts.
- Keep audit events append-only and tamper-evident with the specified chained integrity fields and retention rules.
- Treat data and health information as public only when explicitly safe; never expose credential-bearing URLs or internal database endpoints.
- Keep Tor app-scoped and use a dedicated loopback backend; generate no port/config until a provider is available.
- Build I2P support in; activate it only according to `i2p.enabled` and the specified environment/container default, with a private key and dedicated backend.

## Key Rules

- Follow the required database/cache lifecycle, schema, recovery, and outage behavior.
- Keep authentication, audit logging, privacy, and overlay boundaries consistent across all routes.

For complete details, see AI.md PART 9, 10, 11, 31.
