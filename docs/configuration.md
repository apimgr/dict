# Configuration

The server reads configuration files from its configuration directory. Use
`--config` or `CONFIG_DIR` to select a different directory.

## Default directories

On Windows, an administrator uses `%ProgramData%\apimgr\dict` for data,
cache, and logs, with configuration in its `config` subdirectory. A
non-administrator uses `%AppData%\apimgr\dict` for configuration and
`%LocalAppData%\apimgr\dict` for data, cache, and logs. User backups go under
`%LocalAppData%\Backups\apimgr\dict`; administrator backups go under
`%ProgramData%\Backups\apimgr\dict`.

## Files

| File | Purpose |
|------|---------|
| `server.yml` | Base configuration. The server creates it on first run. Any setting may be placed here. |
| `server.d/*.yml` and `server.d/*.yaml` | Optional overrides, read in byte-wise filename order. |
| `secrets.yml` | Credentials. It is read after the base file and all drop-ins. |

Fresh setup creates `server.yml` and `secrets.yml`; it does not create
`server.d/`. Files with hidden names, backup suffixes (`.bak`, `~`, `.orig`),
other extensions, or nested directories are ignored. A drop-in symlink is
accepted only when its resolved target remains inside `server.d/`.

Older installations may have a `yaml.d/` directory. If `server.d/` is absent,
the server renames `yaml.d/` to `server.d/` once. If that rename cannot be
performed, the server reads the old directory and logs a warning. If both
directories exist, `server.d/` takes precedence and `yaml.d/` is ignored with
a warning.

## Precedence and values

Values are merged from lowest to highest priority:

1. Built-in defaults.
2. `server.yml`.
3. Each `server.d/` drop-in, in byte-wise filename order.
4. `secrets.yml`.
5. Every-start environment variables.
6. Command-line flags.

Mappings merge recursively. A scalar or list in a higher layer replaces the
lower value as a whole. Lists are never appended.

A missing or `null` value leaves the lower layer in effect. Empty strings,
lists, and maps also fall through unless that setting defines an empty value
as meaningful. In the implemented settings, empty privacy or terms content
clears operator text; empty retention text selects the built-in translated
copy; empty public contact fields mean no value is published; and empty data
sharing or third-party lists mean no configured entries. An empty database or
cache URL is treated as missing. An invalid value is ignored with a warning
naming its file and key, and the next lower layer supplies the value. A
malformed file is skipped at startup; on reload its last good copy remains
active.

The current built-in defaults and type checks are declared in
`src/config/config.go`. This guide's key list covers that implemented subset;
the full configuration schema and source-aware editing workflows remain in
progress.

## First-run environment values

These variables seed configuration only when `server.yml` does not yet exist.
After first run, change the saved value in the configuration files.

| Variable | Saved setting |
|----------|---------------|
| `APPLICATION_NAME` | `server.branding.title` in `server.yml` |
| `APPLICATION_TAGLINE` | `server.branding.tagline` in `server.yml` |
| `DB_TYPE`, `DB_HOST`, `DB_TOKEN` | `DB_TYPE` selects SQLite or libSQL; `DB_HOST` builds the SQLite file or libSQL URL; `DB_TOKEN` seeds `server.database.token` in `secrets.yml`. `DATABASE_DRIVER` remains a deprecated alias for `DB_TYPE`. |
| `DATABASE_URL` | `server.database.url`; credential-bearing URLs go to `secrets.yml` |
| `CACHE_URL` | `server.cache.url`; accepts Valkey, Redis, or Unix socket URLs; credential-bearing URLs go to `secrets.yml` |
| `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Separate `server.cache` settings when `CACHE_URL` is unset. `CACHE_HOST` accepts a Unix socket such as `unix:///run/valkey/valkey.sock`; it is stored as `host`, so the username, password, and database still apply. `CACHE_PORT` is ignored for a socket. `CACHE_PASSWORD` is stored in `secrets.yml`. |
| `I2P_ENABLED` | `server.i2p.enabled` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS` | SMTP connection settings in `server.yml` |
| `SMTP_PASSWORD` | `server.notifications.email.smtp.password` in `secrets.yml` |
| `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Sender settings in `server.yml` |

Secrets are never copied into `server.yml`. Credentials in the database or
cache URL user information or credential query parameters are written to
`secrets.yml`. The server does not log these values.

`server.token` is generated when absent or empty and written only to
`secrets.yml`. The server discloses it once in the startup banner of the
process that generated it. A malformed configured token is preserved and
operator authentication fails closed; the server does not replace it.

## Every-start environment variables

These values are read each time the process starts and are not written to a
file:

| Variable | Purpose |
|----------|---------|
| `CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `LOG_DIR`, `BACKUP_DIR` | Select runtime directories; the matching flag takes precedence, followed by the environment variable, the `data.dir`, `cache.dir`, `log.dir`, or `backup.dir` setting where applicable, then the platform default. `CONFIG_DIR` has no file setting because it locates `server.yml`. |
| `PID_FILE` | Select the PID file path. |
| `DOMAIN` | Override public host names. Comma-separated entries are normalized by removing `http://` or `https://`, path, query, fragment, port, and trailing dot, then lowercasing and collapsing duplicates. Production accepts only non-IP host names with an ICANN public suffix and rejects development-only suffixes; development also accepts dotted development names and `localhost`. IP addresses, single-label names other than development `localhost`, overlay-network suffixes, other schemes, and user information are ignored with a warning. |
| `LISTEN`, `PORT` | Override the HTTP bind address and port. |
| `MODE`, `DEBUG` | Select application mode and debug behavior. |
| `NO_COLOR`, `TERM` | Control terminal color and terminal capabilities. |
| `DICT_OUTPUT_COLOR`, `DICT_OUTPUT_EMOJI` | Set shared terminal color and emoji preferences for this binary; a non-empty `NO_COLOR` disables both. |
| `TZ` | Select the server's time zone for user-facing timestamps. |

Command-scoped variables are read only by their documented command. The
server does not apply generic environment overrides to arbitrary config keys.
`DATABASE_URL` overrides all `DB_*` variables, and `CACHE_URL` overrides all
`CACHE_*` variables. These variables seed files only on the first run.
An unsupported or malformed database URL is retained as rejected database
configuration and never causes the default SQLite driver to be selected.

## Base URL

`server.baseurl` selects the path prefix mounted by the HTTP server. The
default `/` serves routes at the root. For example, `server.baseurl: /dict`
serves the homepage at `/dict/` and the API below `/dict/api/`. The `--baseurl`
flag overrides the configured value for that process. Empty string and `/`
both select the root. Values must be absolute path prefixes and cannot contain
queries, fragments, backslashes, or traversal segments.

For a reverse proxy that removes an external prefix before forwarding, the
trusted proxy may send `X-Forwarded-Prefix`, `X-Forwarded-Path`, or
`X-Script-Name`. The first valid header determines generated URLs for that
request; the proxy remains responsible for forwarding the stripped request
path to the corresponding application route.

`NO_COLOR` disables colors and emojis whenever it is non-empty. On a TTY,
`--color=on` may enable ANSI colors under `TERM=dumb`, but it never overrides
`NO_COLOR`; pipes and files always receive plain output. `--color` also accepts
the shared truthy and falsey values. The server and client parse this policy;
`output.color` and `output.emoji` in `server.yml` apply to the server when no
higher-priority environment or CLI value is set. Applying colors and emoji
consistently to command output remains unfinished.

## Debug diagnostics

`--debug` or a truthy `DEBUG` enables the root `/debug/*` endpoints. `MODE=debug`
selects debug mode and enables the debug flag by default; an explicit
`--debug=false` or `DEBUG=false` disables the endpoints. Every debug endpoint
requires `Authorization: Bearer <server.token>`. The currently implemented
endpoints are:

| Endpoint | Purpose |
|----------|---------|
| `/debug/pprof` and `/debug/pprof/*` | Go runtime profiles; the command-line endpoint reports only the binary name. |
| `/debug/vars` | Runtime variables with command-line arguments redacted. |
| `/debug/memory` | Runtime memory statistics. |
| `/debug/goroutines` | Goroutine count and stack summary. |

Debug mode does not disable authentication or other security checks. The debug
flag has no `server.yml` setting and must be enabled per run.

## Implemented configuration defaults

The following settings currently have built-in defaults and type validation.
Unlisted keys may be accepted by YAML parsing but are not yet covered by the
complete schema validation required by `AI.md`.

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `server.address` | string | `[::]` | HTTP bind address. |
| `server.port` | integer | Random unused port from `64000`–`64999` on hosts; `80` in application containers | HTTP bind port. The first-run selection is written to `server.yml` and reused on later starts. |
| `server.pid` | boolean | `true` | Create and check the server PID file at startup. Containers and Windows skip PID-file management. |
| `server.mode` | string | `production` | Application mode. |
| `tracking.type` | string | empty | Consent-gated analytics provider: `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, `cloudflare`, or `none`. |
| `tracking.id` | string | empty | Provider site ID or token. Required by configured providers except `simple`. |
| `tracking.url` | string | empty | HTTPS endpoint for self-hosted providers; required by Matomo, Piwik, OWA, and Umami, optional for Fathom and Plausible. |
| `limit.read.requests` | integer | `120` | Read requests allowed in the configured window per resolved client IP, or per valid configured operator Bearer credential. Valid range: `1`–`1000000`. |
| `limit.read.window` | integer | `60` | Read rate-limit window in seconds (`1`–`86400`). |
| `limit.write.requests` | integer | `10` | Write requests allowed in the configured window per resolved client IP, or per valid configured operator Bearer credential. Valid range: `1`–`1000000`. |
| `limit.write.window` | integer | `60` | Write rate-limit window in seconds (`1`–`86400`). |
| `limit.health.requests` | integer | `120` | Health and status requests allowed in the configured window per resolved client IP, or per valid configured operator Bearer credential. Valid range: `1`–`1000000`. |
| `limit.health.window` | integer | `60` | Health rate-limit window in seconds (`1`–`86400`). |
| `limit.global_burst` | integer | `240` | Absolute request ceiling per resolved client IP or valid configured operator Bearer credential across endpoint classes per minute. Valid range: `1`–`1000000`. |
| `limit.strict.requests` | integer | `10` | Reserved limit for sensitive owner/token operations. The current application has no matching operations, so this setting is not enforced yet. Valid range: `1`–`1000000`. |
| `limit.strict.window` | integer | `900` | Strict rate-limit window in seconds (`1`–`86400`). |
| `limit.auth_failures.requests` | integer | `5` | Failed MCP authentication attempts allowed per resolved client IP in the configured window; after the limit, requests from that IP are rejected until the window falls below the limit. Valid range: `1`–`1000000`. |
| `limit.auth_failures.window` | integer | `900` | Authentication failure window in seconds (`1`–`86400`). |
| `limit.auth_failures.prefix_requests` | integer | `20` | Failed comparisons allowed per existing operator-token prefix across all IPs. Valid range: `1`–`1000000`. |
| `limit.auth_failures.global_requests` | integer | `1000` | Failed MCP authentication attempts allowed server-wide. Valid range: `1`–`1000000`. |
| `server.i18n.default_language` | string | `en` | Default interface locale. |
| `server.i18n.available_languages` | list | `en`, `es`, `fr`, `de`, `it`, `ar` | Shipped interface locales. |
| `server.branding.title` | string | `dict` | Application title. |
| `server.branding.tagline` | string | `Self-hosted lexical reference` | Application tagline. |
| `server.branding.content.privacy` | string | empty | Additional privacy-page text. |
| `server.branding.content.terms` | string | empty | Operator terms-page text. |
| `server.database.driver` | string | `sqlite` | SQLite is the only available driver in this build; configured libSQL, PostgreSQL, MySQL/MariaDB, or MSSQL drivers are rejected at startup. |
| `server.database.url` | string | empty | Optional SQLite file path or local `file:` URL; empty selects the default file under the data directory. |
| `server.database.token` | string | empty | libSQL authentication token; store in `secrets.yml`. |
| `server.cache.url` | string | empty | Optional cache connection URL. |
| `server.cache.type` | string | `memory` | Cache type: `memory`, `none`, `valkey`, or `redis`. |
| `server.cache.host` | string | empty | Cache host or address. |
| `server.cache.port` | integer | `6379` | Cache TCP port. |
| `server.cache.db` | integer | `0` | Cache database index. |
| `server.cache.username` | string | empty | Cache ACL username. |
| `server.cache.password` | string | empty | Cache credential; store in `secrets.yml`. |
| `server.cache.tls` | boolean | `false` | Enable cache TLS. |
| `server.cache.tls_skip_verify` | boolean | `true` | Accept an unverified cache certificate when TLS is enabled. |
| `server.cache.tls_ca` | string | empty | CA file under the configuration `ssl/` directory. |
| `server.cache.tls_cert` | string | empty | Client certificate file under the configuration `ssl/` directory. |
| `server.cache.tls_key` | string | empty | Client key file under the configuration `ssl/` directory. |
| `server.cache.pool_size` | integer | `10` | Maximum Redis/Valkey connections in the pool. |
| `server.cache.min_idle` | integer | `2` | Minimum idle Redis/Valkey connections. |
| `server.cache.timeout` | duration | `5s` | Redis/Valkey connection and operation timeout. |
| `server.cache.prefix` | string | `dict:` | Namespace for cache keys. |
| `server.cache.ttl` | duration | `1h` | Default TTL for cache entries without a content-specific TTL. Public API response entries use the fixed 30-second TTL. |
| `server.notifications.email.smtp.host` | string | empty | SMTP host. |
| `server.notifications.email.smtp.port` | integer | `587` | SMTP port. |
| `server.notifications.email.smtp.username` | string | empty | SMTP username. |
| `server.notifications.email.smtp.password` | string | empty | SMTP credential; store in `secrets.yml`. |
| `server.notifications.email.smtp.tls` | string | `auto` | SMTP TLS mode. |
| `server.notifications.email.from.name` | string | `dict` | Email sender name. |
| `server.notifications.email.from.email` | string | empty | Email sender address. |
| `server.privacy.data.sold` | boolean | `false` | Whether the instance reports personal-data sales as enabled. |
| `server.privacy.data.sharing` | list | empty | Configured data-sharing disclosures. |
| `server.privacy.data.stored_on_server` | boolean | `false` | Whether personal data is stored on the instance. |
| `server.privacy.retention.period` | string | empty | Operator retention disclosure. |
| `server.privacy.retention.export_available` | boolean | `false` | Export availability setting. |
| `server.privacy.retention.deletion_available` | boolean | `false` | Deletion availability setting. |
| `server.privacy.cookies.preferences_enabled` | boolean | `true` | Offer the optional preference-cookie category. |
| `server.privacy.cookies.analytics_enabled` | boolean | `true` | Offer the optional analytics-cookie category. |
| `server.privacy.consent.show_until_acknowledged` | boolean | `true` | Show the consent banner until the visitor makes a choice. |
| `server.privacy.consent.message` | string | localized fallback | Banner message when data is not sold; at most 2000 characters. |
| `server.privacy.consent.message_if_sold` | string | localized fallback | Banner message when data is sold; at most 2000 characters. |
| `server.privacy.consent.policy_url` | string | `/server/privacy` | A local path or HTTPS privacy-policy URL. |
| `server.privacy.consent.policy_text` | string | localized fallback | Privacy-policy link label; at most 80 characters. |
| `server.privacy.consent.policy_version` | string | `1` | Policy revision identifier. |
| `server.privacy.consent.buttons_decline` | string | localized fallback | Decline button label; at most 40 characters. |
| `server.privacy.consent.buttons_accept` | string | localized fallback | Accept button label; at most 40 characters. |
| `server.privacy.consent.show_preferences` | boolean | `true` | Show the granular preference link. |
| `server.privacy.consent.preferences_text` | string | localized fallback | Granular preference link label; at most 40 characters. |
| `server.privacy.third_party.services` | list | empty | Third-party service disclosures. |
| `server.contact.general.name` | string | empty | Public operator name. |
| `server.contact.general.email` | string | empty | Public operator email. |
| `page.contact.enabled` | boolean | `true` | Enable the security, abuse, DMCA, and privacy report form. When false, its HTML and API routes return 404. |
| `web.cors` | string | `*` | CORS policy: `*` allows any origin without credentials; an empty string disables CORS headers; `fqdn`, `remote`, and explicit HTTP(S) origins form a credentialed allow-list. Explicit lists also include `DOMAIN` origins and trusted-proxy origins after the configured sample threshold. |
| `web.hsts.enabled` | boolean | `true` | Emit HSTS on HTTPS requests, including requests verified through a trusted HTTPS proxy. |
| `web.hsts.max_age_seconds` | integer | `63072000` | HSTS lifetime in seconds, from `1` through `63072000`. |
| `web.hsts.include_subdomains` | boolean | `true` | Add `includeSubDomains` to HSTS. |
| `web.hsts.preload` | boolean | `true` | Add `preload` to HSTS. |
| `web.csp.reports_enabled` | boolean | `true` | Process valid CSP violation reports sent to the API report endpoint. |
| `web.csp.reports_sample_rate` | number | `1.0` | Fraction of valid CSP violation reports logged, from `0.0` through `1.0`. |
| `web.csp.enabled` | boolean | `true` | Emit a CSP response header. |
| `web.csp.mode` | string | `enforce` | `enforce` or `report-only`; development mode always uses report-only. |
| `web.csp.directives.*` | string | Per-directive CSP defaults | Replace a directive's source list. Values cannot contain semicolons or header control characters. `connect-src`, `frame-ancestors`, and `form-action` also include resolved server origins. |
| `web.headers.nel_enabled` | boolean | `true` | Emit Network Error Logging headers when an absolute reporting URL resolves. |
| `web.headers.nel_max_age_seconds` | integer | `2592000` | NEL policy lifetime in seconds. |
| `web.headers.nel_include_subdomains` | boolean | `true` | Include subdomains in NEL policy. |
| `web.headers.nel_sample_rate` | number | `1.0` | NEL failure sampling fraction, from `0.0` through `1.0`. |
| `web.reports.rate_limit_per_minute` | integer | `60` | Refill rate for the in-process token bucket shared by browser-report endpoints, per resolved client IP. Valid range: `1`–`100000`. The bucket resets on restart and is not shared between server instances. |
| `web.reports.rate_limit_per_ip_burst` | integer | `10` | Capacity for the in-process browser-report token bucket, per resolved client IP. Valid range: `1`–`100000`. |
| `proxy.trusted` | list | empty | Explicit trusted proxy IP addresses or CIDRs. Hostnames are rejected. In the current implementation, no loopback, private, link-local, or listener-subnet range is trusted implicitly; forwarded headers from any peer not listed here are ignored. AI.md also requires implicit trusted ranges, which remain unimplemented. |
| `proxy.ip_header` | string | `auto` | Client-IP header policy: `auto` tries `X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, then `X-Client-IP`; a valid header name pins resolution to only that header. `X-Forwarded-For` and RFC 7239 `Forwarded` chains are walked right to left until the first untrusted hop; other headers provide one address. Invalid auto headers fall through to the next header, while an invalid pinned header falls back to the TCP peer. IPv4-mapped IPv6 addresses are normalized. |
| `url_detection.learning` | boolean | `true` | Learn forwarded origins only from trusted proxy peers. |
| `url_detection.min_samples` | integer | `3` | Trusted requests for a host required before the forwarded origin is learned; valid range `1`–`1000`. |
| `url_detection.sample_window` | duration | `5m` | Time window for trusted host samples; valid range `1m`–`24h`. |
| `url_detection.log_changes` | boolean | `true` | Log when a trusted-proxy host is learned. |
| `url_detection.live_reload` | boolean | `true` | Apply learned origins to request-time CORS decisions without restart. |
| `dictd.address` | string | `[::]` | DICT listener address. |
| `dictd.port` | integer | `2628` | DICT listener port. |

HTTP read, write, health, and global-burst limits are always active for
requests other than `OPTIONS` and the browser-report endpoints. The limiter
uses weighted sliding windows and HMAC-derived keys based on the persistent
SQLite `app_secrets.installation_secret`. Counters restore from SQLite at
startup and flush every 30 seconds and on shutdown; live enforcement remains
process-local and counters are not shared between server instances. Entries
are pruned opportunistically after the general map exceeds 100,000 entries;
entries older than 48 hours are removed. A valid
configured operator Bearer credential selects a token-scoped counter; other
requests use the resolved client IP. Failed MCP authentication is counted per
client IP and also uses token-prefix and server-wide failure budgets. The
browser-report endpoints bypass the general limiter and use their separate
per-IP in-process token bucket, which prunes entries older than one hour only
when the report map reaches 10,000 entries. Any non-report request rejected by
the general limiter currently receives the canonical JSON `429` error, even
when the request targeted an HTML page. `limit.strict.*` is accepted by
configuration but not enforced because the corresponding owner/token
operations do not yet exist. Durable database counters, external cache
integration, strict-operation enforcement, and shared report-bucket storage
remain unfinished. Startup opens the SQLite store with separate bounded read
and write handles and creates only `server_state`, `rate_limits`, and
`app_secrets` idempotently. The installation secret is created once and
retained in `app_secrets`. Rate-limit counters are persisted in `rate_limits`,
but shared external-cache enforcement and strict-operation limits are not yet
implemented. The full AI.md schema, remote database drivers, and cached health
probes are not implemented.

## Permissions and reload

The configuration directory, `server.d/`, and private configuration files use
owner-only permissions. Read-only files and mounts are accepted when they are
not group- or world-writable; unsafe writable files are rejected. Changes to
`server.yml`, drop-ins, `secrets.yml`, and configured assets are detected and
reloaded without restarting when the affected setting supports reload.
App-owned paths such as the configuration directory, `server.d/`,
`server.yml`, and `secrets.yml` may be symlinks. The server reads drop-in and
asset file symlinks through their targets without changing target permissions.

Listener address and port changes require a restart. The server never creates
drop-ins. Configuration writes must preserve unrelated file content and
comments and target the file supplying the value; that source-aware writer is
not yet implemented for this project.
