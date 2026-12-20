# Feature Rules (PART 17, 18, 19, 20, 21, 22)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never deliver email or notifications without honoring configured consent, routing, and user preferences.
- Never make scheduled work unbounded, non-idempotent, or unsafe to retry.
- Never treat optional GeoIP data as authoritative identity or block core behavior when it is unavailable.
- Never expose metrics, backups, or update operations through unauthenticated administrative interfaces.
- Never restore a backup without validating its contents and protecting existing data.
- Never execute an update without verifying its source and handling failure safely.

## CRITICAL - ALWAYS DO

- Make notification delivery observable, retryable, and configurable; keep secrets out of logs.
- Give scheduled tasks explicit lifecycle, timeout, and failure handling.
- Keep GeoIP lookup local and privacy-aware; support disabled or missing databases.
- Protect metrics and administrative operations according to the spec's access rules.
- Validate backup integrity and document restore behavior.
- Verify update artifacts before installation and report outcomes clearly.

## Key Rules

- Follow the project's config keys and defaults for each feature; do not invent behavior.
- Keep optional integrations disabled or gracefully unavailable when their prerequisites are absent.
- Add tests and documentation for enabled feature behavior and failure paths.

For complete details, see AI.md PART 17, 18, 19, 20, 21, 22.
