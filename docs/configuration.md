# Configuration

The server reads configuration files from its configuration directory. Use
`--config` or `CONFIG_DIR` to select a different directory.

## Files

The configuration directory defaults to `/etc/apimgr/dict` for a Linux or
BSD service and `$HOME/.config/apimgr/dict` for a user process. On macOS it is
`/Library/Application Support/apimgr/dict` for a service and
`$HOME/Library/Application Support/apimgr/dict` for a user process. On Windows,
service configuration is under `%ProgramData%\apimgr\dict\config`; user
configuration is under `%AppData%\apimgr\dict`. The application container
uses `/config/dict`. `--config` or `CONFIG_DIR` selects a different directory.

| File | Purpose |
|------|---------|
| `{config_dir}/server.yml` | Base configuration, created on first run. Any setting may be placed here. |
| `{config_dir}/server.d/*.yml` and `*.yaml` | Optional overrides, read in byte-wise filename order. |
| `{config_dir}/secrets.yml` | Credentials, read after the base file and all drop-ins. |

Fresh setup creates `server.yml` and `secrets.yml`; it does not create
`server.d/`. Only files ending in `.yml` or `.yaml` are read. Files with hidden
names, backup suffixes (`.bak`, `~`, `.orig`), other extensions, or nested
directories are ignored. A drop-in symlink is followed for reading even when
its target is outside `server.d/`; the target is unchanged, and settings from
that drop-in cannot be written back.

Configuration files use only the current names and key paths. Older setting
names are unknown and removed from writable files with a byte-for-byte `.bak`
copy; malformed or unwritable files are left
alone. Reconfigure `server.d/` drop-ins and settings manually using the keys
in the current configuration reference.

This build has `app_reset: true` under `## App reset` in `SPEC.md`; its
effective cutoff is `202701020133` UTC. On normal server startup, an existing
database that holds application tables, or an existing node, is stale when its
version record is missing or older than the cutoff. A hand-written
configuration for its first start, with no application database tables or
other node data, is not reset. The version recorded for a first run is the
later of the `AI.md` title version and the reached reset cutoff. A stale
database loses the application's tables and cache keys. A
stale node also clears application-owned config,
data, database, cache, log, and backup paths. Its `server.yml` and `secrets.yml`
retain only the database and cache connection settings, so the operator must
configure all other settings again. A current SQLite database and its journal
files are kept when its database record is not stale. The reset also keeps
`{config_dir}/instance.lock`, `{config_dir}/ssl/`, the `tor/` and `i2p/`
directories under config and data, `audit.log`, its `.anchor`, and
`{log_dir}/audit/`. Symbolic links inside cleared trees are removed without
following them. Symlinked app paths keep their link and only application-owned
contents are cleared; configured paths outside app-owned directories remain
untouched and are named in a warning. Reset has no confirmation prompt and
creates no backup to restore. If a configured remote database cannot be
reached, startup deletes nothing and retries the reset on the next start.

## Precedence

Values are merged from lowest to highest priority:

1. Built-in defaults.
2. `server.yml`.
3. Each `server.d/` drop-in, in byte-wise filename order.
4. `secrets.yml`.
5. Every-start environment variables.
6. Command-line flags.

Mappings merge recursively. A scalar or list in a higher layer replaces the
lower value as a whole. Lists are never appended.

For example, if `server.yml` sets `server.port` to `64001`,
`server.d/20-local.yml` sets it to `64002`, and `PORT=64003` is present, the
effective port is `64003`. The command-line `--port` flag, when supplied,
overrides all three.

## Missing, empty and invalid values

A missing or `null` value leaves the lower layer in effect. Empty strings,
lists, and maps also fall through unless that setting defines an empty value
as meaningful. In the implemented settings, empty privacy or terms content
clears operator text; empty retention text selects the built-in translated
copy; empty public contact fields mean no value is published; and empty data
sharing or third-party lists mean no configured entries. An empty database or
cache URL is treated as missing. An invalid value is ignored with a warning
naming its file and key, and the next lower layer supplies the value. A
malformed file is skipped at startup; on reload its last good copy remains
active. A valid every-start environment variable or command-line flag shadows
its matching file setting completely: an invalid, duplicated, or missing file
value for that key is not validated and produces no warning. Removing the
override makes the file value subject to normal validation again.

## Where changes are saved

Server-side changes are written to the file that supplies the setting. A key
that comes only from its built-in default is saved to `server.yml`; a key
supplied by a drop-in stays in that drop-in. Credentials are kept in
`secrets.yml`, the one file-placement exception. Updates preserve unrelated
values and comments, and fail when the supplying file is read-only instead of
moving the setting to another file. Settings in a drop-in symlink can be read
but cannot be written back through that drop-in. The server has no settings
API; operators edit the files or use the documented CLI maintenance commands.
When an every-start environment variable or command-line flag supplies a
setting, server-side writes to that shadowed key are refused instead of
changing a lower-priority file value.

The client setup wizard saves `server.url` and an explicitly saved
`auth.token` to the selected `cli.yml`. With `--config`, “Set as default
server” also updates the default `cli.yml`; environment and one-run flag
values are not saved automatically. Client config updates are written through
symlink targets using an atomic replacement.

The key reference below follows the current AI.md server key table. Run
`dict --maintenance config show` to print merged settings and identify the
file, drop-in, environment, flag, or default that supplies each key. Secret
values are masked. HTTP and DICT listener, mode, and output overrides show their flag
or environment source. `data.dir`, `cache.dir`, `logging.dir`, and `backup.dir`
show their resolved value and winning flag, environment variable, or file
source. `CONFIG_DIR` and `DATABASE_DIR` are listed separately because they do
not have configuration keys.

## Environment variables

### Init-only (first-run) variables

These variables seed configuration only when `server.yml` does not yet exist.
After first run, change the saved value in the configuration files.

| Variable | Saved setting |
|----------|---------------|
| `APPLICATION_NAME` | `branding.title` in `server.yml` |
| `APPLICATION_TAGLINE` | `branding.tagline` in `server.yml` |
| `DB_TYPE`, `DB_HOST`, `DB_TOKEN` | `DB_TYPE` selects SQLite or libSQL; `DB_HOST` builds the SQLite file or libSQL URL; `DB_TOKEN` seeds `db.token` in `secrets.yml`. |
| `DATABASE_URL` | Seeds `db.url`; a credential-bearing value is kept in `secrets.yml`. Old `server.database.*` keys are ignored and must be reconfigured with current `db.*` keys. |
| `CACHE_URL` | `db.cache.url`; accepts Valkey, Redis, or Unix socket URLs; credential-bearing URLs go to `secrets.yml` |
| `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Separate `db.cache` settings when `CACHE_URL` is unset. `CACHE_HOST` accepts a Unix socket such as `unix:///run/valkey/valkey.sock`; it is stored as `host`, so the username, password, and database still apply. `CACHE_PORT` is ignored for a socket. `CACHE_PASSWORD` is stored in `secrets.yml`. Old `server.cache.*` keys are ignored and must be reconfigured with current `db.cache.*` keys. |
| `I2P_ENABLED` | `i2p.enabled` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS` | `notify.email.smtp.host`, `port`, `user`, and `tls.mode` in `server.yml`. Old `server.notifications.*` keys are ignored and must be reconfigured. |
| `SMTP_PASSWORD` | `notify.email.smtp.password` in `secrets.yml` |
| `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Sender settings in `server.yml` |

Secrets are never copied into `server.yml`. Credentials in the database or
cache URL user information or credential query parameters are written to
`secrets.yml`. The server does not log these values.

The current credential handoff is the sole file-placement exception: recognized
credential keys found in `server.yml` or a drop-in move to `secrets.yml`, and an
existing credential in `secrets.yml` takes precedence. This does not convert
legacy key names or extract credentials from old database URL formats.

LibSQL URLs must not contain query parameters. If `DATABASE_URL` or `db.url`
contains `authToken`, `auth_token`, `jwt`, or another query option, the server
leaves the saved URL unchanged, rejects that database connection, and starts
in database maintenance mode. It does not extract or copy the URL token into
`db.token`. Reconfigure `db.url` without a query and place the token in
`db.token` in `secrets.yml`. The error names the configuration key and never
prints the URL or token value.

`server.operator_token` is generated when absent or empty and written only to
`secrets.yml`. The server discloses it once in the startup banner of the
process that generated it. A malformed configured token is preserved and
operator authentication fails closed; the server does not replace it.

### Every-start variables

These values are read each time the process starts and are not written to a
file:

| Variable | Purpose |
|----------|---------|
| `CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `LOG_DIR`, `BACKUP_DIR` | Select runtime directories; the matching flag takes precedence, followed by the environment variable, the `data.dir`, `cache.dir`, `logging.dir`, or `backup.dir` setting where applicable, then the platform default. `CONFIG_DIR` has no file setting because it locates `server.yml`. |
| `PID_FILE` | Select the PID file path. |
| `DOMAIN` | Override public host names. Comma-separated entries are normalized by removing `http://` or `https://`, path, query, fragment, port, and trailing dot, then lowercasing and collapsing duplicates. Production accepts only non-IP host names with an ICANN public suffix and rejects development-only suffixes; development also accepts dotted development names and `localhost`. IP addresses, single-label names other than development `localhost`, overlay-network suffixes, other schemes, and user information are ignored with a warning. |
| `LISTEN`, `PORT` | Override the bind address and web listener ports. `PORT` accepts one port or an `HTTP,HTTPS` pair, for example `8080,8443`. |
| `DICT_PORT` | Override `dictd.port` at every start; `--dict-port` takes precedence, and the environment value is never saved to a file. |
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

## Overlay network settings

| Key | Default | Description |
|-----|---------|-------------|
| `tor.enabled` | `true` | Starts the app-managed Tor hidden service when a Tor binary is available. |
| `tor.binary` | `""` | Optional Tor executable path; an empty value enables automatic detection. |
| `tor.publish_address` | `false` | Publishes the onion address through autodiscovery. |
| `tor.contact_email` | `""` | Contact address for Tor responses. |
| `tor.outbound` | `false` | Sends this server's supported outgoing requests through Tor. |
| `i2p.enabled` | Container-dependent | Enables the I2P eepsite; on by default in application containers and off elsewhere. |
| `i2p.publish_address` | `false` | Publishes the I2P address through autodiscovery. |
| `i2p.binary` | `""` | Optional i2pd executable path; an empty value enables automatic detection. |
| `i2p.sam_address` | `""` | External SAM bridge address used only when no i2pd executable is available. |

## Base URL

`server.base_path` selects the path prefix mounted by the HTTP server. The
default `/` serves routes at the root. For example, `server.base_path: /dict`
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
`terminal.color` and `terminal.emoji` in `server.yml` apply to the server when no
higher-priority environment or CLI value is set. Command status and result
output use semantic colors and symbols when the shared terminal policy permits
them; redirected output stays plain.

## Debug diagnostics

`--debug` or a truthy `DEBUG` enables the root `/debug/*` endpoints. `MODE=debug`
selects debug mode and enables the debug flag by default; an explicit
`--debug=false` or `DEBUG=false` disables the endpoints. Every debug endpoint
requires `Authorization: Bearer <server.operator_token>`. The currently implemented
endpoints are:

| Endpoint | Purpose |
|----------|---------|
| `/debug/pprof` and `/debug/pprof/*` | Go runtime profiles; the command-line endpoint reports only the binary name. |
| `/debug/vars` | Runtime variables with command-line arguments redacted. |
| `/debug/memory` | Runtime memory statistics. |
| `/debug/goroutines` | Goroutine count and stack summary. |
| `/debug/components` | Authenticated component and UI state catalog. |

Debug mode does not disable authentication or other security checks. The debug
flag has no `server.yml` setting and must be enabled per run.

## Complete configuration key reference

### Configuration Key Reference

**This is the one place that defines a configuration key.** Every key of `server.yml` is listed once below with its default and meaning; every other part of this spec points here and never redefines a default. A key not in these tables is unknown and is removed from its file ("Unknown Keys"). A default here and a default in a YAML example elsewhere must be equal; when they differ, this table wins.

- Every key has a name and one sentence that says what changing it changes. A value that cannot be described that way is not a key.
- A key of a PROJECT-SPECIFIC feature (a raw-service port, a limit on the project's own content) is not in these tables: the project lists it in IDEA.md `## Business logic` under a section named for the feature, with its default and meaning, and it follows the rules of this list.
- A key is `{section}.{subject}.{property}`, at most four levels; the only exception is `logging.protocol.{service_id}.{log_id}.*`. One word per idea: `enabled`, `expiry` (how long something issued stays valid), `retention` (how long or how many are kept), `timeout`, `schedule`, `file`, `dir`, `url`, `host`, `port`, `user`, `password`, `token`, `default_x`, `max_x`, `min_x`, `allow_x`, `require_x`. Lists are plural. No unit in a name.
- Secrets (`*.password`, `*.token`, `*_token`, `*.api_key`, `*secret_key`, `security.encryption_key`, `ssl.letsencrypt.dns.credentials`) belong in `secrets.yml`, which uses the same key paths. The one entry of `ssl.letsencrypt.dns.credentials` that is not a secret is the key file path `DNSUPDATE_TSIG_FILE`: a path is no credential, so it stays in `server.yml` or a drop-in ("Secrets File").
- Client keys are defined in "Client Configuration Key Reference" (`cli.yml`, PART 32), never in these tables.
- Reload: every key is live-reloadable except the restart-required settings of "Smart Config Reload" (`server.port`, `server.address`, `server.mode`, `server.daemonize`, `server.pid_file`, the TLS listener keys `ssl.enabled`, `ssl.cert`, `ssl.key` and `ssl.min_version`, a directory key, the database connection, `logging.audit_log.group` and `logging.audit_log.file`), which apply at the next start. `ssl.letsencrypt.*` reloads live.

Duration and size units are case-insensitive. Durations accept whole numbers with
`s`, `m` or `min`, `h`, `d`, `w`, `mo` or `month`, and `y`; `m` means minutes
and `mo` means months. Sizes accept `B`, `KB` or `K`, `MB` or `M`, `GB` or
`G`, and `TB` or `T`. A bare number uses the unit listed for that key.

#### `server.*`: Server identity

| Key | Default | Description |
|-----|---------|-------------|
| `server.port` | `{random}` | Port the server listens on: one port, or `{http},{https}`; empty picks a free 64xxx port once and saves it; `0:{https}` or `none:{https}` serves HTTPS only |
| `server.address` | `"[::]"` | IPv4 or IPv6 address the server listens on; `[::]` and `::` are accepted, quote bracketed IPv6 because bare `[::]` is a YAML list |
| `server.mode` | `production` | `production`, `development` or `debug`; sets log detail and debugging behavior (PART 6) |
| `server.api_version` | `v1` | Lowercase path segment using only letters, numbers, `-`, and `_`; clients use the same `/api/{api_version}/` version |
| `server.base_path` | `/` | Path the application is served under behind a proxy; empty or `/` is the root. `/robots.txt` and `/.well-known/**` are also answered at the origin root |
| `server.operator_token` | (generated) | Secret that grants full operator access; generated at first run when empty, kept in `secrets.yml` |
| `server.pid_file` | `true` | Write a PID file at start; ignored in containers and on Windows |
| `server.daemonize` | `false` | Detach from the terminal when started by hand |

#### `builds.*`: Build egress

| Key | Default | Description |
|-----|---------|-------------|
| `builds.egress_proxy` | `""` | Upstream proxy URL; empty denies build network access |
| `builds.egress_proxy_token` | `""` | Bearer token required by the proxy (secret; stored in `secrets.yml`) |

#### `data.*`, `cache.*`, `backup.dir`, `logging.dir`: Directories and data sources

| Key | Default | Description |
|-----|---------|-------------|
| `data.dir` | `{data_dir}` | Where application data is stored (`--data`, then `DATA_DIR`, then this key) |
| `cache.dir` | `{cache_dir}` | Where disposable files are cached on disk (`--cache`, then `CACHE_DIR`, then this key) |
| `data.nvd.url` | `"https://nvd.nist.gov/feeds/json/cve/2.0"` | Where the CVE database is downloaded from (a mirror for offline sites) |
| `data.trivy.enabled` | `false` | Also download the Trivy vulnerability database |
| `data.trivy.url` | `"ghcr.io/aquasecurity/trivy-db:2"` | Where the Trivy database is pulled from (OCI layer, schema version 2) |

The configuration directory has no key: `--config`, then `CONFIG_DIR`, then the platform default locate the file itself.

#### `db.*`: Database

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `db.driver` | `sqlite` | | Database type: `sqlite`, `libsql`, `postgres`, `mysql` (`mariadb`) or `mssql`; empty keeps SQLite |
| `db.url` | `""` | | Full connection string; when set it wins over the separate fields; empty uses SQLite at `{db_dir}/server.db`; `${DATABASE_URL}` ties it to the environment |
| `db.host` | `localhost` | | Database server host |
| `db.port` | `""` | | Database server port; empty uses the driver default (PostgreSQL `5432`, MySQL and MariaDB `3306`, SQL Server `1433`) |
| `db.name` | `{project_name}` | | Database name |
| `db.user` | `{project_name}` | | Database user |
| `db.password` | `""` | | Database password (secret); `${DB_PASSWORD}` ties it to the environment |
| `db.token` | `""` | | libSQL auth token (secret) |
| `db.tls.mode` | `""` | | `disable`, `prefer`, `require`, `verify-ca` or `verify-full`; empty follows the connection string ("TLS") |
| `db.tls.ca` | `""` | | CA file to trust for the database server (not used by `libsql`) |
| `db.tls.cert` | `""` | | Client certificate file for mutual TLS (not used by `libsql`) |
| `db.tls.key` | `""` | | Key file of that client certificate (not used by `libsql`) |
| `db.pool.max_open` | `25` | | Most connections open at once |
| `db.pool.max_idle` | `5` | | Most connections kept open while idle |
| `db.pool.max_lifetime` | `5m` | minutes | A connection older than this is replaced |
| `db.pool.max_idle_time` | `1m` | minutes | A connection idle longer than this is closed |

#### `db.cache.*`: Cache server (Valkey/Redis)

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `db.cache.type` | `memory` | | `memory`, `valkey`, `redis` or `none`; cluster and mixed mode need `valkey` or `redis` |
| `db.cache.url` | `""` | | Full connection string; when set it wins over the separate fields |
| `db.cache.host` | `localhost` | | Cache server host |
| `db.cache.port` | `6379` | | Cache server port |
| `db.cache.user` | `""` | | Cache ACL user |
| `db.cache.password` | `""` | | Cache password (secret) |
| `db.cache.db` | `0` | | Numbered database on the cache server |
| `db.cache.tls.mode` | `""` | | `off`, `require`, `verify-ca` or `verify-full`; empty follows the URL scheme (`rediss://`, `valkeys://` mean TLS) |
| `db.cache.tls.ca` | `""` | | CA file to trust for the cache server |
| `db.cache.tls.cert` | `""` | | Client certificate file for the cache |
| `db.cache.tls.key` | `""` | | Key file of that client certificate |
| `db.cache.pool_size` | `10` | | Most connections to the cache server |
| `db.cache.timeout` | `5s` | seconds | A cache operation is given up after this long |
| `db.cache.key_prefix` | `"{project_name}:"` | | Text put before every key, so applications can share one cache server |

#### `logging.*`: Log files and syslog

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `logging.dir` | `{log_dir}` | | Folder of the live log files (`--log`, then `LOG_DIR`, then this key) |
| `logging.level` | `""` | | `debug`, `info`, `warn` or `error`; empty follows `server.mode`; `debug` log output needs the debug flag or mode |
| `logging.rotate` | `weekly,50MB` | megabytes | When live logs roll over: `never`, `daily`, `weekly`, `monthly`, `yearly`, a size, or a time and a size joined by a comma ("Rotation Options") |
| `logging.retention` | `0` | files | Rotated files kept: a bare number is a count (`1` keeps one, `0` keeps none), a value with a unit (`30d`, `4w`, `6mo`) keeps by age, `forever` never deletes ("Retention Options") |
| `logging.compress` | `true` | | Gzip rotated files; live files are never compressed |
| `logging.access_log.file` | `access.log` | | Access log file name or path; a relative value is inside `logging.dir` |
| `logging.access_log.format` | `apache` | | `apache` (Combined), `apache_common`, `nginx`, `json` or `custom` |
| `logging.access_log.pattern` | `""` | | Line pattern used when the format is `custom`; empty falls back to `apache` with ONE warning |
| `logging.access_log.rotate` | `monthly` | megabytes | Rotation rule of the access log only |
| `logging.server_log.file` | `server.log` | | Server log file name or path |
| `logging.error_log.file` | `error.log` | | Error log file name or path |
| `logging.debug_log.file` | `debug.log` | | Debug log file name or path; written only in debug mode |
| `logging.security_log.file` | `security.log` | | Security log file name or path |
| `logging.security_log.format` | `fail2ban` | | `fail2ban`, `syslog`, `cef`, `json` or `text`; the generated Fail2ban rules need `fail2ban` |
| `logging.audit_log.file` | `audit.log` | | Audit log file name inside `logging.dir`: 1–64 characters of `[A-Za-z0-9._-]`, not ending in `.anchor` and not the name of another log |
| `logging.audit_log.format` | `ocsf` | | `ocsf` (OCSF events, one JSON object per line) or `cef` (for older tools) ("Audit Log Format") |
| `logging.audit_log.rotate` | `daily` | megabytes | Rotation rule of the audit log only |
| `logging.audit_log.retention` | `0` | files | As `logging.retention`, for rotated audit files; a compliance limit sets a minimum age ("Compliance Limits") |
| `logging.audit_log.group` | `""` | | System installs: an existing OS group that may read the audit log |
| `logging.audit_log.include_user_agent` | `true` | | Record the client's user agent with each audit entry that comes from a request |
| `logging.syslog.address` | `""` | | Syslog server `host`, `host:port` (`[::1]:514`) or an absolute Unix socket path; setting it turns syslog on |
| `logging.syslog.transport` | `udp` | | `udp`, `tcp` or `tls`; a missing port takes UDP and TCP 514, TLS 6514 |
| `logging.syslog.facility` | `user` | | Syslog facility |
| `logging.syslog.debug` | `false` | | Also send debug lines to syslog, only while debug mode produces them |
| `logging.syslog.tls.verify` | `true` | | Check the syslog server certificate |
| `logging.syslog.tls.ca` | `""` | | CA file to trust for the syslog server |
| `logging.syslog.tls.cert` | `""` | | Client certificate file for syslog |
| `logging.syslog.tls.key` | `""` | | Key file of that certificate |

Audit logging is required and has no switch. **Where rotated files go:** every rotated log moves to `{log_dir}/old/`, and every rotated audit log to `{log_dir}/audit/`; the live files stay in `{log_dir}`, a log with its own path included. The server creates both folders when missing.

#### `terminal.*`: Terminal output

| Key | Default | Description |
|-----|---------|-------------|
| `terminal.color` | `auto` | Color in the server's console output: `auto`, or a truthy or falsey value (`--color`, `{PROJECT_NAME}_OUTPUT_COLOR`); a non-empty `NO_COLOR` wins |
| `terminal.emoji` | unset | Emoji in console output; unset is automatic (`{PROJECT_NAME}_OUTPUT_EMOJI`); a non-empty `NO_COLOR` wins |

#### `metric.*`: Metrics and network log sinks

| Key | Default | Description |
|-----|---------|-------------|
| `metric.enabled` | `true` | Serve the `/server/metrics` endpoint |
| `metric.root_alias` | `true` | Also serve it at `/metrics` |
| `metric.allow_unauthenticated` | `false` | Serve metrics without a token; firewalled networks only |
| `metric.prometheus.token` | `""` | Token Prometheus must send to scrape; generated into `secrets.yml` when unset |
| `metric.grafana.token` | `""` | Token Grafana must send to scrape; generated into `secrets.yml` when unset |
| `metric.loki.url` | `""` | Loki push URL, which MUST end in `/loki/api/v1/push` ("Loki sink"); setting it turns Loki forwarding on |
| `metric.loki.user` | `""` | User name for Loki Basic authentication |
| `metric.loki.password` | `""` | Password for Loki Basic authentication (secret) |
| `metric.loki.push_token` | `""` | Bearer token sent to Loki (secret); when set it is used instead of user and password |
| `metric.loki.status_token` | `""` | Token a caller needs to read the Loki delivery status; generated into `secrets.yml` when unset |
| `metric.loki.tenant` | `""` | Loki tenant ID (`X-Scope-OrgID`) |
| `metric.loki.environment` | `""` | Value of the `environment` label on every line |
| `metric.loki.debug` | `false` | Also send debug lines to Loki, only while debug mode produces them |

#### `ssl.*`: TLS

| Key | Default | Description |
|-----|---------|-------------|
| `ssl.enabled` | `auto` | Serve HTTPS: `auto` turns it on when a valid certificate matching `{fqdn}` is found ("Certificate Lookup Order") or Let's Encrypt is on; `true` forces it, `false` keeps plain HTTP (set `false` behind a reverse proxy that speaks HTTP to this server) |
| `ssl.cert` | `""` | Your certificate file (PEM, full chain), used instead of the automatic search; user managed, never renewed by the server |
| `ssl.key` | `""` | Key file of that certificate; empty means the key is in the `ssl.cert` file |
| `ssl.min_version` | `"TLS1.2"` | Oldest TLS version accepted: `TLS1.2` or `TLS1.3` |
| `ssl.letsencrypt.enabled` | `false` | Get and renew a certificate from Let's Encrypt |
| `ssl.letsencrypt.email` | `""` | Contact address given to Let's Encrypt; empty uses `contact.admin.email` |
| `ssl.letsencrypt.challenge` | `http-01` | How ownership is proven: `http-01`, `tls-alpn-01` or `dns-01` |
| `ssl.letsencrypt.domains` | `[]` | Extra names for the certificate, added to the `DOMAIN` hosts without duplicates |
| `ssl.letsencrypt.staging` | `false` | Use the Let's Encrypt test server; its certificates are not trusted |
| `ssl.letsencrypt.dns.provider` | `""` | DNS service used for `dns-01` |
| `ssl.letsencrypt.dns.credentials` | `{}` | That service's lego environment variables and values (secrets), for example `DNSUPDATE_TSIG_KEY: "acme"` |

#### `limit.*`: Limits

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `limit.rate.read.requests` | `120` | | Page and API reads one client may make per minute |
| `limit.rate.write.requests` | `10` | | Changes one client may make per minute |
| `limit.rate.health.requests` | `120` | | Health checks one client may make per minute |
| `limit.rate.token_ops.requests` | `10` | | Token create, reveal, rotate and revoke attempts per 15 minutes |
| `limit.rate.auth_failures.per_ip` | `5` | | Failed logins from one IP before it is locked for 15 minutes |
| `limit.rate.per_client_max` | `240` | | Most requests of all kinds one client may make per minute |
| `limit.max_body_size` | `10MB` | megabytes | Largest body of an ordinary request; uploads have their own limit |
| `limit.max_active_requests` | unset | | Requests handled at once before answering `503`; unset is `max(32, min(4096, logical CPUs × 64))` |
| `limit.timeout.read` | `30s` | seconds | Longest time to receive an ordinary request |
| `limit.timeout.write` | `30s` | seconds | Longest time to send an ordinary response |

A request "client" is the token when the request carries a valid one, otherwise the IP address.

#### `compression.*`, `web.*`: Web

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `compression.level` | `5` | | Compression effort 1-9 (gzip, brotli); `0` turns compression off |
| `web.cors` | `"*"` | | Which other sites may call this server: `*` (every origin, no credentials), `fqdn`, `remote`, a list of origins or a mix; empty means none ("CORS") |
| `web.hsts.max_age` | `2y` | seconds | How long browsers must use HTTPS only; `0` turns HSTS off; under one year the site cannot be preloaded |
| `web.hsts.include_subdomains` | `true` | | Apply that rule to subdomains too |
| `web.hsts.preload` | `true` | | Ask browsers to ship the domain as HTTPS-only; hard to undo, and needs `include_subdomains` and at least one year |
| `web.csp.mode` | `enforce` | | Content Security Policy: `enforce`, `report-only` or `off` |
| `web.headers.honor_gpc` | `true` | | Treat a `Sec-GPC: 1` request as an opt-out of sale and sharing |
| `web.headers.honor_dnt` | `false` | | Treat `DNT: 1` like that signal, except for the sale opt-out |
| `web.robots.allow` | `["/", "/api"]` | | Paths search engines may crawl |
| `web.robots.deny` | `[]` | | Paths they may not; these also leave the sitemap |
| `web.security_txt.report_url` | `"https://github.com/{project_org}/{project_name}/security/advisories/new"` | | First place to report a vulnerability |
| `web.security_txt.policy` | `""` | | Your disclosure policy page (Markdown, at most 65,536 bytes); empty uses the built-in safe-harbor text ("Disclosure policy storage") |
| `web.security_txt.keyservers` | `["keys.openpgp.org"]` | | Where the security PGP key is published; `[]` publishes nowhere |

The `Expires` line of `security.txt` is calculated at generation, one year ahead; it has no key.

#### `branding.*`, `announcements.*`: Branding

| Key | Default | Description |
|-----|---------|-------------|
| `branding.title` | `{app_name}` | Name shown everywhere (brand, page titles, About, e-mail); default is the IDEA.md project variable `app_name`, or `project_name` without one |
| `branding.tagline` | `""` | Short slogan: one string, or a map of language tag to string |
| `branding.description` | `""` | Longer text used in page metadata (meta, OpenGraph, manifest, `llms.txt`, health); it never replaces the About content, which comes from IDEA.md |
| `branding.favicon` | `""` | Browser tab icon: an `https://` URL, a `data:` URI or a file name in `{data_dir}/assets/` |
| `branding.logo` | `""` | Logo, in the same three forms |
| `branding.theme` | `dark` | Theme for visitors without a theme cookie: `dark`, `light` or `auto` |
| `branding.accent` | `""` | Brand color `#RRGGBB`; empty uses the built-in one |
| `branding.content.{name}.format` | `md` | `md`, `html` or `txt` for your text; `header` and `footer` are `html` only; `{name}` is `header`, `about`, `privacy`, `terms` or `footer` ("Page Content") |
| `branding.content.{name}.body` | (empty) | Your text: one string, or a map from language code to string with an optional `default`; empty leaves the built-in content |
| `announcements.messages` | `[]` | Banners shown to visitors; none listed means no banner |

#### `security.*`: Security

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `security.blocklists.enabled` | `true` | | Block addresses on threat lists |
| `security.blocklists.sources` | `[]` | | Lists added to the built-in `firehol_level1`, which is always active |
| `security.blocklists.message` | `""` | | Text a blocked visitor sees; empty uses the translated `errors.forbidden` |
| `security.ip_block.addresses` | `[]` | | IPs and CIDR ranges that are always blocked |
| `security.allowlist` | `[]` | | IPs and CIDR ranges that skip blocklists, country rules and rate limits; entries are `cidr` with an optional `description`, or a bare string ("Allowlist", PART 12) |
| `security.encryption_key` | `""` | | Key that encrypts stored secrets (base64, 32 bytes); generated at first run, never edited by hand (secret) |
| `security.reports.retention` | `365d` | days | How long closed security reports are kept |

#### `restore.*`, `proxy.*`: Restore and proxy

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `restore.max_archive_size` | `20GB` | megabytes | Largest backup file that can be restored |
| `restore.max_expanded_size` | `50GB` | megabytes | Largest size a backup may unpack to |
| `proxy.trusted` | `[]` | | Extra proxy addresses whose forwarded headers are believed (the always-trusted ranges are never listed) |
| `proxy.ip_header` | `auto` | | Header carrying the visitor's IP; `auto` tries the common ones ("Client IP Detection") |

#### `token.*`: Tokens

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `token.cookie_expiry` | `1y` | days | How long the owner cookie lasts; each use restarts it |
| `token.idle_retention` | `0` | days | Delete an owner with no resources after this long without use; `0` never |
| `token.max_linked` | `25` | | Most active linked tokens per owner |

#### `notify.*`, `contact.*`: Notifications and contacts

| Key | Default | Description |
|-----|---------|-------------|
| `notify.email.smtp.host` | `""` | Mail server; empty looks for a local one |
| `notify.email.smtp.port` | `587` | Mail server port |
| `notify.email.smtp.user` | `""` | Mail account |
| `notify.email.smtp.password` | `""` | Mail password (secret) |
| `notify.email.smtp.tls.mode` | `auto` | `auto`, `starttls`, `tls` or `none` |
| `notify.email.from.name` | `""` | Sender name; empty uses the title |
| `notify.email.from.address` | `""` | Sender address; empty is `no-reply@{fqdn}` |
| `notify.email.reply_to` | `""` | Reply-To address of outgoing e-mail; empty sends none |
| `notify.email.events` | `[backup_failed, ssl_expiring, ssl_renewal_failed, security_alert, scheduler_error, update_installed, update_failed, update_staged, maintenance_entered, maintenance_recovered]` | Events e-mailed to the operator; also listable: `startup`, `shutdown`, `backup_complete`, `ssl_renewed`, `update_available`, `ip_blocked` (an IP block other than the abuse-detection block, which always e-mails). Required Security events are always sent and are not listed |
| `notify.disk_low.threshold` | `85` | Warn when the disk is this percent full; `0` turns the warning off |
| `contact.admin.email` | `"webmaster@{fqdn}"` | Where server alerts go; never shown publicly; empty is the same as unset |
| `contact.security.email` | `"security@{fqdn}"` | Public address for vulnerability reports |
| `contact.abuse.email` | `"abuse@{fqdn}"` | Public address for abuse reports; `""` falls back to general, then admin |
| `contact.general.email` | `""` | Public general address; empty shows none, and mail for this role goes to the admin address |
| `contact.postmaster.email` | `"postmaster@{fqdn}"` | Where mail-system problems go, never public; `""` falls back to the admin address |
| `contact.dpo.name` | `""` | Data protection officer's name |
| `contact.dpo.email` | `""` | Data protection officer's address |
| `contact.{role}.webhooks.{transport}` | `""` | Chat or web address that also receives that role's messages; `{transport}` is `telegram`, `discord`, `slack`, `generic` or one IDEA.md declares, with its signing secret in the sibling `{transport}_secret`; `{role}` is `admin`, `security`, `abuse` or `general` |

#### `scheduler.*`: Scheduler

Only tasks an operator may turn off have `enabled`; every other task always runs on its fixed schedule ("Built-in Tasks").

| Key | Default | Description |
|-----|---------|-------------|
| `scheduler.timezone` | `America/New_York` | Time zone task times are written in |
| `scheduler.geoip_update.enabled` | `true` | Keep the country database up to date |
| `scheduler.geoip_update.schedule` | random minute on Sunday from 03:00 to 05:59 | When (cron or `@every {duration}`); saved at first run |
| `scheduler.blocklist_update.enabled` | `true` | Keep threat lists up to date |
| `scheduler.blocklist_update.schedule` | random minute from 03:00 to 05:59 | When |
| `scheduler.cve_update.enabled` | `true` | Keep the vulnerability database up to date |
| `scheduler.cve_update.schedule` | random minute from 03:00 to 05:59 | When |
| `scheduler.update_check.enabled` | `true` | Check for new releases |
| `scheduler.update_check.schedule` | random minute from 03:00 to 05:59 | When |
| `scheduler.public_ip_refresh.enabled` | `true` | Look up the server's public IP address for links |
| `scheduler.backup_daily.enabled` | `true` | Make a daily backup |
| `scheduler.backup_daily.schedule` | `"0 2 * * *"` | When |
| `scheduler.backup_hourly.enabled` | `false` | Also make hourly incremental backups |
| `scheduler.backup_hourly.schedule` | `"@hourly"` | When |

#### `backup.*`, `update.*`, `cli.*`: Backups, updates, CLI

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `backup.dir` | `{backup_dir}` | | Where backups are written (`--backup`, then `BACKUP_DIR`, then this key) |
| `backup.retention.daily` | `1` | copies | Daily full backups kept (1-365) |
| `backup.retention.weekly` | `0` | copies | Weekly backups kept (0-52) |
| `backup.retention.monthly` | `0` | copies | Monthly backups kept (0-12) |
| `backup.retention.yearly` | `0` | copies | Yearly backups kept (0-10) |
| `backup.retention.max_size` | `"10%"` | megabytes | Most space all backups may use: a percent with `%`, or a size; `0` is unlimited |
| `backup.encryption.password` | `""` | | Setting it encrypts backups (secret) |
| `update.branch` | `stable` | | Release channel: `stable`, `beta` or `devel` |
| `update.auto_install` | `false` | | Install updates instead of only announcing them; needs the update check |
| `update.defer` | `0` | days | Wait this long after a release before installing it |
| `update.min_version.cli` | `""` | | Oldest CLI accepted; empty accepts any |
| `cli.binary_download.require_auth` | `false` | | A token is needed to download the CLI |

#### `tor.*`, `i2p.*`, `geoip.*`: Overlay networks and countries

| Key | Default | Description |
|-----|---------|-------------|
| `tor.enabled` | `true` | Run a `.onion` service when the `tor` binary is found |
| `tor.binary` | `""` | Path to the `tor` binary; empty finds it |
| `tor.contact_email` | `""` | The only address shown to Tor visitors |
| `tor.publish_address` | `false` | Show the `.onion` address on public pages and discovery |
| `tor.outbound` | `false` | Send this server's outgoing requests through Tor |
| `i2p.enabled` | `false` | Run an I2P site; the default is `true` in an application container |
| `i2p.binary` | `""` | Path to `i2pd`; empty finds it |
| `i2p.sam_address` | `""` | External I2P router (`host:port`) used when `i2pd` is not installed |
| `i2p.publish_address` | `false` | Show the `.b32.i2p` address publicly |
| `geoip.deny_countries` | `[]` | Country codes to block |
| `geoip.allow_countries` | `[]` | Only these countries get in; overrides the deny list |
| `geoip.unknown` | `allow` | `allow` or `block` visitors with no known country |
| `geoip.tor` | `allow` | `allow` or `block` visitors on the `.onion` address |
| `geoip.content_restrictions` | `{}` | Content hidden per country code |
| `geoip.presets` | `{}` | Named country lists reused in allow and deny |

#### `privacy.*`, `compliance.*`: Privacy and compliance

| Key | Default | Description |
|-----|---------|-------------|
| `privacy.data.sold` | `false` | User data is sold; changes the notices and adds an opt-out |
| `privacy.data.stored_on_server` | `true` | The privacy page says data stays on this server |
| `privacy.data.sharing` | Three `{condition, when, data}` records | Sharing conditions listed on the privacy page; each text value is limited to 500 characters and the list to 20 records. |
| `privacy.retention.period` | the retention text of "Privacy & Consent" | Privacy page text on how long data is kept; it deletes nothing |
| `privacy.consent.message` | the banner text of "Privacy & Consent" | Cookie banner text |
| `privacy.consent.message_sold` | the sale banner text of "Privacy & Consent" | Banner text used when data is sold |
| `privacy.consent.policy_url` | `"/server/privacy"` | Where the banner's privacy link goes |
| `privacy.consent.policy_version` | `"1"` | Recorded with each consent; raise it when the policy changes |
| `privacy.cookies.preferences_enabled` | `true` | Offer the preference cookie choice |
| `privacy.cookies.analytics_enabled` | `true` | Offer the analytics cookie choice |
| `privacy.third_party.services` | `[]` | Up to 50 privacy-page services with non-empty `name`, `purpose`, and `data_sent` strings (each at most 200 characters) and an HTTPS `policy_url` |
| `compliance.standards` | `[]` | Standards to enforce: `gdpr`, `ccpa`, `hipaa`, `soc2`, `pci_dss`, `iso27001`, `fedramp`, `lgpd`, `pipeda`, `appi`, `pdpa_th`, `pdpa_sg`; each one's effects are in "Compliance Limits" and "Compliance-Specific Behaviors" |

An option of one standard, such as a GDPR region allow-list, is not a template key: a project that needs one declares it in IDEA.md `## Business logic`.

#### `analytics.*`, `maps.*`: Outside services

| Key | Default | Description |
|-----|---------|-------------|
| `analytics.provider` | `""` | `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, `cloudflare`; empty or `none` is off |
| `analytics.id` | `""` | Your site ID at that service |
| `analytics.url` | `""` | Address of a self-hosted analytics server (required for matomo, piwik, owa, umami) |
| `maps.provider` | `openstreetmap` | `openstreetmap`, `custom` or `off`; maps exist only when IDEA.md declares one |
| `maps.tile_url` | `"https://tile.openstreetmap.org/{z}/{x}/{y}.png"` | Where map images come from |
| `maps.attribution` | `"© OpenStreetMap contributors"` | Credit line shown on the map |
| `maps.proxy` | `false` | The server fetches map images, so no visitor contacts the provider (required for Tor and I2P visitors) |
| `maps.geocoder_url` | `"https://nominatim.openstreetmap.org"` | Service that turns addresses into coordinates |

#### `seo.*`: Search and link previews

| Key | Default | Description |
|-----|---------|-------------|
| `seo.keywords` | `[]` | Page keywords |
| `seo.author` | `""` | Author name in page metadata |
| `seo.title_separator` | `" - "` | Text between title and tagline in `<title>` |
| `seo.meta_tags` | `{}` | Your own extra meta tags |
| `seo.canonical_url` | `""` | Preferred address search engines should index; empty uses the request origin |
| `seo.noindex` | `false` | Ask search engines not to index; the sitemap and feeds are still served |
| `seo.opengraph.enabled` | `true` | Send OpenGraph link-preview tags |
| `seo.opengraph.image` | `""` | Preview image |
| `seo.opengraph.site_name` | `""` | Preview site name; empty uses the title |
| `seo.twitter.enabled` | `true` | Send Twitter card tags |
| `seo.twitter.card` | `summary_large_image` | `summary` or `summary_large_image` |
| `seo.twitter.site` | `""` | Your site's @handle |
| `seo.twitter.creator` | `""` | The content author's @handle |
| `seo.verification.google`, `.bing`, `.yandex`, `.baidu`, `.pinterest`, `.facebook` | `""` | Ownership code that service gave you |
| `seo.verification.custom` | `[]` | Other verification tags |
| `seo.feed.title` | `""` | Feed name; empty uses the title |

#### `page.*`, `i18n.*`, `domains.*`, `healthz.*`: Pages, languages, domains, health

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `page.contact.enabled` | `true` | | Show the public report form (security, abuse, DMCA, privacy) |
| `page.contact.captcha.provider` | `simple` | | `simple`, `recaptcha` or `hcaptcha` |
| `page.contact.captcha.site_key` | `""` | | Public key from the captcha service |
| `page.contact.captcha.secret_key` | `""` | | Secret key from the captcha service (secret) |
| `page.contact.success_message` | `"Thank you for your message. We'll respond soon."` | | Message after the form is sent |
| `page.help.content` | `""` | | Help page text (Markdown) |
| `i18n.default_language` | `en` | | Language when the visitor has no preference |
| `i18n.available_languages` | `[en, es, fr, de, it, ar]` | | Languages offered; the six required ones cannot be removed, and every extra locale the project embeds is added |
| `domains.enabled` | `true` | | Accept any name whose DNS points at the server ("Custom Domains (DNS Only)") |
| `domains.max` | `50` | | Most accepted names at once; `0` is unlimited |
| `healthz.root_alias` | `false` | | Also answer health checks at `/healthz` |

### DICT listener keys

These project-defined keys are declared in IDEA.md because the DICT listener
is this project's core raw protocol service. Changes require a restart.

| Key | Default | Description |
|-----|---------|-------------|
| `dictd.enabled` | `true` | Enable the DICT protocol listener. |
| `dictd.address` | `"[::]"` | IP address the DICT listener binds to. |
| `dictd.port` | `2628` | RFC 2229 DICT listener port; `DICT_PORT` overrides it at every start. |

#### Recorded state (written by the server, not settings)

The server writes these beside the settings. They are never edited by hand, never in the admin panel as settings, and never removed as unknown keys.

| Key | File | What it records |
|-----|------|-----------------|
| `server.spec_version` | `server.yml` and `server.db` | The later of the `%Y%m%d%H%M` in the `AI.md` title and a reached reset cutoff ("No Migrations") |
| `security.encryption_key_version` | `secrets.yml` | Version of the at-rest key, raised by each rotation |

### Project-Defined Values

These depend on what the application is, not where it runs. They are constants in code, never keys: the project states a value in IDEA.md `## Business logic` when it differs from the default.

| Value | Default |
|-------|---------|
| Archive import limits, only when IDEA.md declares a user-facing import: archive size, expanded size, file count, single file size, expansion ratio | `1GB`, `4GB`, `10000`, `512MB`, `100:1` |
| `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, `Cross-Origin-Resource-Policy` | `unsafe-none`, `unsafe-none`, `cross-origin` |
| Send `Clear-Site-Data` when a token is revoked | yes |
| `Server-Timing` in debug mode (never in production) | yes |
| Extra sections of `llms.txt`; endpoint list and request schemas in it | none; endpoints yes, schemas no |
| MIME types that are compressed | `text/html`, `text/css`, `text/javascript`, `application/json`, `application/xml` |
| `og:type` | `website` |
| Server, error and debug log line format (`text` or `json`) | `text` |
| Declared protocol service logs, `logging.protocol.{service_id}.{log_id}`: file name and format | the service's conventional name and format ("Protocol Service Logs") |
| Syslog APP-NAME | `{project_name}` |
| MCP help section of the project | the generated tool list |
| TTL of a cache entry written without its own | `1h` |
| Sitemap images; entries per feed | no; `50` |
| Metrics: system and runtime metrics, duration and size histogram buckets | on, on; the buckets of "Metrics" |
| Toast position and seconds for success and warning | `top-right`, `3`, `5` |

## Permissions and reload

The configuration directory, `server.d/`, and private configuration files use
owner-only permissions on Unix. At startup, the server repairs private
directories to `0700` and private files to `0600` before it reads configuration.
On Windows system-service startup, private paths under `%ProgramData%` receive
a protected ACL for `NT SERVICE\dict`, `NT AUTHORITY\SYSTEM`, and
`BUILTIN\Administrators`; user-mode paths retain their inherited per-user ACL.
An unfixable private path stops startup with an error naming the path. Changes to
`server.yml`, drop-ins, `secrets.yml`, and configured assets are detected and
reloaded without restarting when the affected setting supports reload.
App-owned paths such as the configuration directory, `server.d/`,
`server.yml`, and `secrets.yml` may be symlinks. The server reads drop-in and
asset file symlinks through their targets without changing target permissions.

Listener address and port changes require a restart. The server never creates
drop-ins. `Manager.Set` writes to the file supplying a setting and preserves
unrelated content and comments.
