# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never edit operator configuration in a database or create an admin web UI for configuration; config is file-backed.
- Never write credentials to `server.yml` or a drop-in. Credentials live in `secrets.yml` with mode `0600`.
- Never regenerate a nonempty malformed `server.token`; preserve it, fail operator authentication closed, and report degraded health.
- Never silently replace a higher-layer invalid configuration value with a lower-layer value without one warning naming the setting and source.
- Never use `SafePath` for file names or `SafeResourcePath` for configured identifiers; these are separate validation contracts.
- Never let debug mode or the debug flag bypass authentication or any security check.
- Never use `strconv.ParseBool()` or silently default invalid request booleans.
- Never change a valid configured port. A privileged port must fail with guidance when binding is unavailable; it is not randomized.

## CRITICAL - ALWAYS DO

- Merge defaults, `server.yml`, byte-ordered `server.d/*.yml`, `secrets.yml`, every-start environment, then flags. Maps merge recursively; lists replace as a whole.
- Ignore missing, null, empty, or invalid layer values according to each key's definition; use the next lower layer and ultimately the built-in default.
- Preserve file text/comments on writes; atomically replace configuration and keep private permissions. Back up legacy rewrites byte-for-byte.
- Move operator-provided credentials to `secrets.yml` and persist generated secrets there before serving.
- Use `config.ParseBool()` for request values (invalid means HTTP 400) and `config.ParseBoolOrDefault()` for configuration values (warn once and fall through).
- Normalize and validate every path. Reject traversal and encoded traversal before routing; use `SafeResourcePath` then a base-directory check for resource files.
- Resolve mode by `--mode`, `MODE`, `server.mode`, then production. Resolve debug independently; `--debug`/`DEBUG` win, and `MODE=debug` only defaults debug on.
- Keep rate limits, request bounds, timeouts, compression, trusted proxy parsing, and cache behavior configured under their canonical keys.
- Keep maintenance separate from configured mode; health uses `status` for maintenance and reports only public-safe details.

## Key Rules

- Validate all spec-defined keys and preserve source precedence and provenance.
- Keep debug access authenticated and follow the mode and port rules in the spec.

For complete details, see AI.md PART 5, 6, 12.
