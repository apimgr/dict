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
other extensions, or nested directories are ignored. A drop-in symlink is read
through its link even when its target is outside `server.d/`; the target is
left unchanged, and settings supplied by that drop-in cannot be written back.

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
progress. Run `dict --maintenance config show` to print the merged settings and
the file, drop-in, or default layer that supplied each key. Credential values
are masked. HTTP and DICT listener, mode, and output overrides show their flag
or environment source. `data.dir`, `cache.dir`, `log.dir`, and `backup.dir`
show their resolved value and winning flag, environment variable, or file
source. `CONFIG_DIR` and `DATABASE_DIR` are listed separately because they do
not have configuration keys.

## First-run environment values

These variables seed configuration only when `server.yml` does not yet exist.
After first run, change the saved value in the configuration files.

| Variable | Saved setting |
|----------|---------------|
| `APPLICATION_NAME` | `branding.title` in `server.yml` |
| `APPLICATION_TAGLINE` | `branding.tagline` in `server.yml` |
| `DB_TYPE`, `DB_HOST`, `DB_TOKEN` | `DB_TYPE` selects SQLite or libSQL; `DB_HOST` builds the SQLite file or libSQL URL; `DB_TOKEN` seeds `db.token` in `secrets.yml`. `DATABASE_DRIVER` remains a deprecated alias for `DB_TYPE`. |
| `DATABASE_URL` | `db.url`; credential-bearing URLs go to `secrets.yml`. Existing `server.database.*` settings migrate to `db.*` with a `.bak` copy; canonical values take precedence. |
| `CACHE_URL` | `cache.url`; accepts Valkey, Redis, or Unix socket URLs; credential-bearing URLs go to `secrets.yml` |
| `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Separate `cache` settings when `CACHE_URL` is unset. `CACHE_HOST` accepts a Unix socket such as `unix:///run/valkey/valkey.sock`; it is stored as `host`, so the username, password, and database still apply. `CACHE_PORT` is ignored for a socket. `CACHE_PASSWORD` is stored in `secrets.yml`. Existing `server.cache.*` values are migrated to `cache.*` with a `.bak` copy; a canonical value wins when both are present. |
| `I2P_ENABLED` | `i2p.enabled` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS` | `notify.email.smtp_host`, `smtp_port`, `smtp_username`, `smtp_tls` in `server.yml`. Existing `server.notifications.*` settings migrate to `notify.*` with a `.bak` copy; canonical values take precedence. |
| `SMTP_PASSWORD` | `notify.email.smtp_password` in `secrets.yml` |
| `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Sender settings in `server.yml` |

## Overlay network settings

| Key | Default | Description |
|-----|---------|-------------|
| `tor.enabled` | `true` | Starts the app-managed Tor hidden service when a Tor binary is available. |
| `tor.binary` | `""` | Optional Tor executable path; an empty value enables automatic detection. |
| `tor.expose` | `false` | Publishes the onion address through autodiscovery. |
| `tor.contact_email` | `""` | Contact address for Tor responses. |
| `tor.use_network` | `false` | Enables Tor for supported outbound application requests. |
| `i2p.enabled` | Container-dependent | Enables the I2P eepsite; on by default in application containers and off elsewhere. |
| `i2p.expose` | `false` | Publishes the I2P address through autodiscovery. |
| `i2p.binary` | `""` | Optional i2pd executable path; an empty value enables automatic detection. |
| `i2p.sam_address` | `""` | External SAM bridge address used only when no i2pd executable is available. |

Secrets are never copied into `server.yml`. Credentials in the database or
cache URL user information or credential query parameters are written to
`secrets.yml`. The server does not log these values.

On load, recognized credential keys found in `server.yml` or a drop-in move to
`secrets.yml`; the source file is saved as a byte-for-byte `.bak` first. A
credential already present in `secrets.yml` keeps precedence. A legacy libSQL
URL token supplied as `authToken`, `auth_token`, or `jwt` moves to `db.token`,
and the token parameter is removed from the saved `db.url`. If `db.token` is
already set, that value wins and the URL token is discarded.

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
| `LISTEN`, `PORT` | Override the bind address and web listener ports. `PORT` accepts one port or an `HTTP,HTTPS` pair, for example `8080,8443`. |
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
higher-priority environment or CLI value is set. Command status and result
output use semantic colors and symbols when the shared terminal policy permits
them; redirected output stays plain.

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
| `/debug/components` | Authenticated component and UI state catalog. |

Debug mode does not disable authentication or other security checks. The debug
flag has no `server.yml` setting and must be enabled per run.

## Complete configuration key reference

### Configuration Key Reference

**This is the one place that defines a configuration key.** Every key of `server.yml` is listed once below with its default and meaning; every other part of this spec points here and never redefines a default, so a value is read in one place only. A key not in these tables is unknown (ignored with the one warning of "Unset, empty and invalid values"). A default here and a default in a YAML example elsewhere must be equal; when they differ, this table wins and the example is wrong.

- A key of a PROJECT-SPECIFIC feature (a raw-service port, a limit on the project's own content) is not in these tables: the project lists it in IDEA.md `## Business logic` under a section named for the feature, with its default and meaning, and it follows the rules of this list; it is not an unknown key, and a key this specification defines is never redefined there. The key may sit inside a section the specification defines (an option of one compliance standard, for example) as long as no key of that name is defined here.
- Keys follow "Key Layout and Examples": up to four levels, short singular sections, a group for related settings, `_` only inside one setting's name.
- Secrets (`*.password`, `*.token`, `*.api_key`, `*_secret_key`, `security.encryption_key`, `ssl.letsencrypt.dns_credentials`) belong in `secrets.yml`, which uses the same key paths. The one entry of `ssl.letsencrypt.dns_credentials` that is not a secret is the key file path `DNSUPDATE_TSIG_FILE`: a path is no credential, so it stays in `server.yml` or a drop-in and never moves to `secrets.yml` ("Secrets File").
- Client keys (`cli.yml`) are defined in "Client Configuration Key Reference" (PART 32), never in these tables; the SERVER's own `cli.binary_download.*` keys (the CLI distribution) are the `cli.*` section below.
- **Reload:** Every setting in the reference is live-reloaded after saving unless its key is in this exact restart-required set: `server.port`, `server.address`, `server.mode` (fixed at start), `server.daemonize`, `server.pid`, `config.dir`, `data.dir`, `cache.dir`, `log.dir`, `backup.dir`, every `db.*` key, `ssl.enabled`, `ssl.cert`, `ssl.key`, `ssl.min_version`, `log.audit.group`, and `log.audit.file`. These settings apply at the next start and produce a warning when changed. Every other listed setting, including all `ssl.letsencrypt.*` settings, applies without a restart; ACME settings take effect at the next certificate issuance or renewal.

#### `server.*`: Server identity

| Key | Default | Description |
|-----|---------|-------------|
| `server.port` | `{random}` | Listen port; empty picks a free port in the 64xxx range at first run, then keeps it; `0:{https}` or `none:{https}` serves HTTPS only |
| `server.address` | `"[::]"` | Listen address; quote it, a bare `[::]` is a YAML list (default dual-stack) |
| `server.mode` | `production` | `production`, `development` or `debug` (explicit opt-in) |
| `server.fqdn` | `{hostname}` | Host name detected at first run, informational: `DOMAIN` fixes the public host |
| `server.api_version` | `v1` | API version prefix of `/api/{api_version}/` routes |
| `server.pid` | `true` | Create and check the PID file at start (false: none outside containers) |
| `server.daemonize` | `false` | Detach from the terminal at start (a service manager is the normal way) |
| `server.baseurl` | `/` | Path prefix when served below a sub-path; empty or `/` serves from the root |
| `server.token` | `(generated)` | Operator token (secret): generated at first run when empty, kept in `secrets.yml` |

#### `config.*`: Directories

| Key | Default | Description |
|-----|---------|-------------|
| `config.dir` | `{config_dir}` | Configuration directory (`--config`, then `CONFIG_DIR`, then the platform default; the file locates itself through these, so the app never writes this key to the file, and a value an operator writes here is accepted but informational and never used to find the file) |

#### `data.*`: Directories

| Key | Default | Description |
|-----|---------|-------------|
| `data.dir` | `{data_dir}` | Data directory (`--data`, then `DATA_DIR`, then this key) |
| `data.cve.source` | `"https://nvd.nist.gov/feeds/json/cve/2.0"` | Base URL of the NVD (NIST National Vulnerability Database) JSON 2.0 data feeds |
| `data.trivy.enabled` | `false` | Aqua Trivy vulnerability database (optional, for container scanning) |
| `data.trivy.source` | `"ghcr.io/aquasecurity/trivy-db:2"` | Trivy database source (OCI layer, schema version 2) |

#### `cache.*`: Cache

| Key | Default | Description |
|-----|---------|-------------|
| `cache.dir` | `{cache_dir}` | Cache directory (`--cache`, then `CACHE_DIR`, then this key) |
| `cache.type` | `memory` | `none`, `memory`, `valkey` or `redis` (valkey or redis for an external cache) |
| `cache.url` | `""` | Connection URL; when set it wins over host, port, password and db |
| `cache.host` | `localhost` | Individual connection settings (alternative to url) |
| `cache.port` | `6379` | Cache port |
| `cache.username` | `""` | ACL username (Redis 6+) |
| `cache.password` | `""` | Cache password (secret) |
| `cache.db` | `0` | Cache database number |
| `cache.tls` | `false` | TLS settings (for secure connections) |
| `cache.tls_skip_verify` | `true` | true = accept any certificate (self-signed); a set `cache.tls_ca` with no mode stated verifies the certificate instead ("TLS", `verify-full`) |
| `cache.tls_ca` | `""` | Private CA and client certificate |
| `cache.tls_cert` | `""` | Client certificate for TLS |
| `cache.tls_key` | `""` | Client key for TLS |
| `cache.pool_size` | `10` | Connection pool |
| `cache.min_idle` | `2` | Minimum idle connections |
| `cache.timeout` | `5s` | Operation timeout |
| `cache.prefix` | `"{project_name}:"` | Key prefix to avoid collisions (use unique prefix per app) |
| `cache.ttl` | `1h` | TTL of an entry a project writes without naming its own; every content type of "Cache TTL Defaults" keeps its own fixed TTL, which this key never changes |

#### `db.*`: Database

| Key | Default | Description |
|-----|---------|-------------|
| `db.driver` | `sqlite` | `sqlite`, `libsql`, `postgres`, `mysql` (`mariadb`) or `mssql`; empty keeps the SQLite default (MongoDB is only a project-specific block, never `db.driver`) |
| `db.url` | `""` | Full connection URL; empty uses SQLite at `{db_dir}/server.db`; when set it wins over host, port, name, username and password; `${DATABASE_URL}` ties it to the environment |
| `db.token` | `""` | libSQL auth token (secret, kept in `secrets.yml`; "Secrets File") |
| `db.host` | `localhost` | Database host (remote drivers) |
| `db.port` | `""` | Database port; empty uses the driver default (PostgreSQL `5432`, MySQL and MariaDB `3306`, SQL Server `1433`) |
| `db.name` | `{project_name}` | Database name |
| `db.username` | `{project_name}` | Database user |
| `db.password` | `""` | Database password (secret); `${DB_PASSWORD}` ties it to the environment |
| `db.sslmode` | `""` | `disable`, `prefer`, `require`, `verify-ca` or `verify-full`; empty: TLS only when the connection string asks for it ("TLS") |
| `db.cache.path` | `{data_dir}/db/cache.db` | Local SQLite mirror file kept beside a remote primary database |
| `db.cache.sync_interval` | `30s` | How often the mirror pulls changes from the remote |
| `db.cache.max_age` | `1h` | Mirror age after which a read goes to the remote while it is reachable |
| `db.pool.max_open` | `25` | Max open connections |
| `db.pool.max_idle` | `5` | Max idle connections |
| `db.pool.max_lifetime` | `5m` | Max connection lifetime |
| `db.pool.max_idle_time` | `1m` | Max idle time before close |
| `db.ssl_ca` | `""` | Private CA (not used by `libsql`) |
| `db.ssl_cert` | `""` | Client certificate path (mutual TLS; not used by `libsql`) |
| `db.ssl_key` | `""` | Client key path (mutual TLS; not used by `libsql`) |

#### `log.*`: Logging

| Key | Default | Description |
|-----|---------|-------------|
| `log.dir` | `{log_dir}` | Log directory (`--log`, then `LOG_DIR`, then this key) |
| `log.level` | `""` | `debug`, `info`, `warn` or `error`; empty follows the mode |
| `log.access.type` | `apache` | Access log layout: `apache` (Combined), `apache_common`, `nginx` (Combined-style), `json` or `custom` |
| `log.access.file` | `access.log` | Access log file name inside `log.dir` |
| `log.error.file` | `error.log` | Error log file name inside `log.dir` |
| `log.custom` | `""` | Format string of the ACCESS log when `log.access.type` is `custom` (`custom` is accepted for the access log only; every other kind keeps the formats of its own row in "Log Files", and a `type: custom` set on another kind is invalid and ignored with one warning, the kind keeping its default). `log.access.custom` wins over this key. When the type is `custom` and both are empty, the access log uses its default layout, `apache`, with ONE warning; a configuration is never rejected for it ("Startup Never Fails") |
| `log.access.custom` | `""` | The access log's own format string, used when `log.access.type` is `custom`; it wins over `log.custom`; an empty value falls back to `log.custom`, and when both are empty the access log uses `apache` with ONE warning |
| `log.rotate` | `weekly,50MB` | Rotation policy for every log: any combination the "Rotation Options" table lists (`never`, `daily`, `weekly`, `monthly`, `yearly`, a size alone such as `50MB` or `1GB`, or a time and a size joined by a comma, whichever comes first) |
| `log.keep` | `none` | Rotated files kept: `none` deletes each file right after rotation, `N` keeps N files, `Nd`, `Nw` and `Nm` keep files for N days, weeks or months, `forever` never deletes ("Retention Options") |
| `log.compress` | `false` | Compress rotated files of every log kind with gzip (only useful when `log.keep` is not `none`); `log.audit.compress` is the only per-kind override (when it is `true` or `false` it wins for the audit log; the other kinds always follow `log.compress`) |
| `log.access.rotate` | `monthly` | Rotation policy of the access log, overriding `log.rotate` |
| `log.server.type` | `text` | Server log format |
| `log.error.type` | `text` | Error log format |
| `log.audit.enabled` | `true` | Write the audit log |
| `log.audit.type` | `json` | Audit log format |
| `log.audit.rotate` | `daily` | Rotation policy of the audit log |
| `log.audit.compress` | `""` | `true` or `false` for the audit log; empty follows `log.compress` (only useful when `log.audit.keep` is not `none`) |
| `log.security.type` | `fail2ban` | Security log format |
| `log.debug.enabled` | `false` | Debug log has an enabled flag since it's for troubleshooting only |
| `log.debug.type` | `text` | Debug log format |
| `log.protocol.dict.access.file` | `dict-access.log` | Safe basename for DICT transaction records inside `log.dir` |
| `log.protocol.dict.access.type` | `json` | JSON Lines DICT transaction format |
| `log.protocol.dict.error.file` | `dict-error.log` | Safe basename for DICT protocol errors inside `log.dir` |
| `log.protocol.dict.error.type` | `json` | JSON Lines DICT error format |
| `log.syslog.enabled` | `false` | requires a valid address when enabled |
| `log.syslog.forward_debug` | `false` | true also forwards the debug stream to this sink only |
| `log.syslog.address` | `""` | Syslog target: `host`, `host:port` (an IPv6 literal in brackets, `[::1]:514`) or an absolute Unix socket path; a missing port takes the default of `log.syslog.transport` (UDP and TCP 514, TLS 6514); empty = no syslog |
| `log.syslog.transport` | `udp` | `udp`, `tcp` or `tls` |
| `log.syslog.app_name` | `"{project_name}"` | Syslog APP-NAME |
| `log.syslog.facility` | `user` | Syslog facility |
| `log.syslog.tls_verify_peer` | `true` | Verify the syslog server certificate (TLS only) |
| `log.syslog.tls_ca_file` | `""` | CA bundle for the syslog server |
| `log.syslog.tls_client_cert_file` | `""` | Client certificate for mutual TLS to syslog |
| `log.syslog.tls_client_key_file` | `""` | Client key for mutual TLS to syslog |
| `log.audit.file` | `audit.log` | Audit log file name inside `log.dir`: 1–64 characters of `[A-Za-z0-9._-]`; a name that ends in `.anchor` or equals another log file of the server (`server.log`, `access.log`, `error.log`, `security.log`, `debug.log`) is invalid, because the anchor `{stem}.anchor` or the other stream would share the file |
| `log.audit.keep` | `none` | none, N, Nd, Nw, Nm, or `forever` (never deleted) ("Audit Log Retention") |
| `log.audit.group` | `""` | System mode: an existing group that may read the audit log; empty = none |
| `log.audit.include_user_agent` | `true` | Add `actor.user_agent` to audit entries that come from a request ("Audit Log Format") |

#### `output.*`: Terminal output

| Key | Default | Description |
|-----|---------|-------------|
| `output.color` | `auto` | Color of the server's own terminal output: `auto`, or any truthy or falsey value (`--color`, `{PROJECT_NAME}_OUTPUT_COLOR`); a non-empty `NO_COLOR` overrides it (PART 8) |
| `output.emoji` | unset | Truthy or falsey forces emojis on or off; unset is automatic (`{PROJECT_NAME}_OUTPUT_EMOJI`); a non-empty `NO_COLOR` overrides it (PART 8) |

#### `metrics.*`: Metrics and Loki

| Key | Default | Description |
|-----|---------|-------------|
| `metrics.loki.url` | `""` | Full Loki push URL, which MUST end in `/loki/api/v1/push` ("Loki sink"); empty = no Loki forwarding |
| `metrics.loki.token.push` | `""` | Bearer token sent to Loki on every push (secret, set by the operator, never generated) |
| `metrics.loki.token.pull` | `""` | Token that protects `/server/metrics/loki` (secret, generated into `secrets.yml` when unset) |
| `metrics.loki.enabled` | `false` | Forward logs to Loki; requires a valid `metrics.loki.url` |
| `metrics.loki.debug` | `false` | true also forwards the debug stream to this sink only |
| `metrics.loki.tenant` | `""` | Loki tenant ID (`X-Scope-OrgID`) |
| `metrics.loki.username` | `""` | secret for Basic authentication |
| `metrics.loki.password` | `""` | secret for Basic authentication |
| `metrics.loki.environment` | `""` | Value of the `environment` label |
| `metrics.enabled` | `true` | Serve the metrics endpoint |
| `metrics.root.enabled` | `true` | Also serve metrics at the root path |
| `metrics.allow_unauthenticated` | `false` | Skip metrics token checks, for firewalled internal networks only |
| `metrics.prometheus.token` | `""` | Per-service bearer tokens - generated into secrets.yml when unset |
| `metrics.grafana.token` | `""` | Bearer token for Grafana scrapes (secret) |
| `metrics.include_system` | `true` | Include system metrics (CPU, memory, disk) |
| `metrics.include_runtime` | `true` | Include runtime metrics |
| `metrics.duration_buckets` | `[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10]` | Histogram buckets for request duration (seconds) |
| `metrics.size_buckets` | `[100, 1000, 10000, 100000, 1000000, 10000000]` | Histogram buckets for request size (bytes) |

#### `ssl.*`: TLS

| Key | Default | Description |
|-----|---------|-------------|
| `ssl.enabled` | `false` | Serve HTTPS directly (false: plain HTTP behind a reverse proxy) |
| `ssl.letsencrypt.enabled` | `false` | Obtain and renew certificates from Let's Encrypt |
| `ssl.cert` | `""` | Manual certificate path (PEM, full chain; user managed, no auto-renewal); when set and loadable the pair is used INSTEAD of auto-detection |
| `ssl.key` | `""` | Manual private-key path (PEM); empty means the key is in the `ssl.cert` file; a key without `ssl.cert` is ignored with ONE warning; a pair that cannot be loaded is ONE warning and auto-detection applies ("Startup Never Fails") |
| `ssl.min_version` | `"TLS1.2"` | TLS1.2, TLS1.3 |
| `ssl.letsencrypt.email` | `""` | ACME account e-mail; empty uses `contact.admin.email` |
| `ssl.letsencrypt.challenge` | `http-01` | http-01, tls-alpn-01, dns-01 |
| `ssl.letsencrypt.staging` | `false` | Use staging server for testing |
| `ssl.letsencrypt.domains` | `[]` | Certificate domains |
| `ssl.letsencrypt.dns_provider` | `""` | DNS provider ID; used by the `dns-01` challenge only |
| `ssl.letsencrypt.dns_credentials` | `{}` | ONE flat map of the provider's lego environment variable names to string values (secrets, kept in `secrets.yml`; the one exception is the key file path `DNSUPDATE_TSIG_FILE`, which stays in `server.yml` or a drop-in), for example `DNSUPDATE_TSIG_KEY: "acme"` |

#### `limit.*`: Limits

| Key | Default | Description |
|-----|---------|-------------|
| `limit.read.requests` | `120` | per minute per IP (per token when authenticated) |
| `limit.read.window` | `60` | Window in seconds of the `read` class |
| `limit.write.requests` | `10` | per minute per IP (per token when authenticated) |
| `limit.write.window` | `60` | Window in seconds of the `write` class |
| `limit.health.requests` | `120` | per minute per IP (per token when authenticated) (health/status endpoints) |
| `limit.health.window` | `60` | Window in seconds of the `health` class |
| `limit.strict.requests` | `10` | Token issue, reveal, rotate and revoke: requests per window |
| `limit.strict.window` | `900` | Window in seconds of the `strict` class |
| `limit.auth_failures.requests` | `5` | Failed authentications per IP before lockout |
| `limit.auth_failures.window` | `900` | Window in seconds of the `auth_failures` class |
| `limit.auth_failures.prefix_requests` | `20` | Failed comparisons against one token prefix, all IPs together |
| `limit.auth_failures.global_requests` | `1000` | failed attempts server-wide |
| `limit.global_burst` | `240` | per minute per IP (per token when authenticated) (absolute ceiling across all endpoint types) |
| `limit.max_body_size` | `10MB` | Largest accepted request body |
| `limit.max_active_requests` | `CPU-scaled` | Optional override; omitted, it is `max(32, min(4096, logical CPUs × 64))` |
| `limit.read_timeout` | `30s` | HTTP read timeout |
| `limit.write_timeout` | `30s` | HTTP write timeout |
| `limit.idle_timeout` | `120s` | HTTP keep-alive idle timeout |

#### `compression.*`: Compression

| Key | Default | Description |
|-----|---------|-------------|
| `compression.enabled` | `true` | Compress responses (gzip, brotli) when the client accepts it |
| `compression.level` | `5` | Compression level 1-9 |
| `compression.types` | `[text/html, text/css, text/javascript, application/json, application/xml]` | MIME types to compress |

#### `web.*`: Web

| Key | Default | Description |
|-----|---------|-------------|
| `web.cors` | `"*"` | `*` (default: every origin allowed, credentials not allowed, no allow-list is built), `fqdn`, `remote`, an origin list or a mix; empty = no CORS |
| `web.hsts.enabled` | `true` | Send the `Strict-Transport-Security` header |
| `web.hsts.max_age_seconds` | `63072000` | HSTS lifetime in seconds (2 years, preload-list eligible) |
| `web.hsts.include_subdomains` | `true` | Add `includeSubDomains` to the HSTS header |
| `web.hsts.preload` | `true` | Add `preload` to the HSTS header |
| `web.reports.rate_limit_per_minute` | `60` | Public reports endpoints: refill rate per IP |
| `web.reports.rate_limit_per_ip_burst` | `10` | Token-bucket capacity per IP |
| `web.headers.coop` | `"unsafe-none"` | Modern / privacy / cross-origin headers — see subsections below |
| `web.headers.coep` | `"unsafe-none"` | Cross-Origin-Embedder-Policy |
| `web.headers.corp` | `"cross-origin"` | Cross-Origin-Resource-Policy |
| `web.headers.origin_agent_cluster` | `true` | Send the `Origin-Agent-Cluster` header |
| `web.headers.cross_domain_policies` | `"none"` | X-Permitted-Cross-Domain-Policies |
| `web.headers.dns_prefetch_control` | `""` | "" = omit (browser default) |
| `web.headers.honor_sec_gpc` | `true` | Treat a `Sec-GPC: 1` request as an opt-out of sale and sharing |
| `web.headers.honor_dnt` | `false` | DNT is dead in modern browsers — off by default |
| `web.headers.sec_fetch_validation` | `true` | Reject cross-site state-changing requests on frontend routes only (a CSRF defense layer) |
| `web.headers.server_timing_in_debug_only` | `true` | `true`: Server-Timing is emitted in debug mode only; `false`: it is never emitted, not even in debug mode. The production prohibition is absolute and no value of this key lifts it ("Server-Timing (Debug Mode Only)") |
| `web.headers.clear_site_data_on_consent_withdrawal` | `true` | Send `Clear-Site-Data` when consent is withdrawn |
| `web.headers.clear_site_data_execution_contexts` | `false` | `true`: token-revocation responses also send `executionContexts`, which reloads open SPA tabs (Forget, which revokes nothing, never does) |
| `web.headers.nel_enabled` | `true` | Send Network Error Logging headers |
| `web.headers.nel_max_age_seconds` | `2592000` | NEL `max_age` in seconds (30 days) |
| `web.headers.nel_include_subdomains` | `true` | NEL covers subdomains |
| `web.headers.nel_sample_rate` | `1.0` | 0.0..1.0 — sample failures to control volume |
| `web.csp.enabled` | `true` | Send the `Content-Security-Policy` header |
| `web.csp.mode` | `enforce` | enforce \| report-only |
| `web.csp.reports_enabled` | `true` | Accept and store CSP violation reports |
| `web.csp.reports_sample_rate` | `1.0` | Share of CSP violation reports that are stored, `0.0` to `1.0` |
| `web.robots.allow` | `- / - /api` | `robots.txt` Allow lines |
| `web.robots.deny` | `[]` | `robots.txt` Disallow lines |
| `web.security.report_url` | `"https://github.com/{project_org}/{project_name}/security/advisories/new"` | Primary contact — GitHub private vulnerability reporting |
| `web.security.keyservers` | `- keys.openpgp.org` | PGP keyservers the security key is published to |
| `web.security.expires` | `"{1year}"` | Auto-calculated 1 year from generation |
| `web.llms.include_endpoints` | `true` | Auto-generate endpoint list from routes |
| `web.llms.include_schemas` | `false` | Include request/response schemas (verbose) |
| `web.llms.custom_sections` | `[]` | Sections appended after the generated ones, in this order |
| `web.custom_domains.enabled` | `true` | Accept any name whose DNS points at the server (PART 8 "Custom Domains (DNS Only)") |
| `web.custom_domains.max` | `50` | Most accepted names at once; `0` is unlimited |
| `web.ui.theme` | `dark` | Default theme for visitors without a theme cookie |
| `web.ui.accent` | `""` | Brand color `#RRGGBB`; empty = built-in |
| `web.announcements.enabled` | `true` | Show announcement banners |
| `web.announcements.messages` | `[]` | List of announcement messages |
| `web.csrf.enabled` | `true` | CSRF protection; disable only for an API-only deployment with no browser forms |
| `web.csrf.secure` | `auto` | `Secure` flag of the CSRF cookie: `auto` follows the scheme |
| `web.csrf.exempt_paths` | `[]` | Frontend paths exempt from CSRF (globs); `/api/**` never needs one |
| `web.headers.clear_site_data_on_token_revocation` | `true` | Send `Clear-Site-Data` when a token is revoked |
| `web.security.policy` | `""` | Disclosure policy page body (Markdown); empty uses the built-in safe-harbor text |

#### `security.*`: Security

| Key | Default | Description |
|-----|---------|-------------|
| `security.encryption_key` | `""` | Base64 key (32 bytes) for data at rest; empty = generated at first run (secret) |
| `security.encryption_key_version` | `1` | Version of the at-rest key, raised by each rotation; kept in `secrets.yml` next to the key (not a secret itself) |
| `security.blocklists.enabled` | `true` | Master enable/disable for all blocklist enforcement |
| `security.blocklists.extra_sources` | `[]` | Blocklist sources the operator adds (the built-in firehol_level1 is always on) |
| `security.allowlist` | `[]` | A YAML list of IPs and CIDR ranges that bypass blocklists and country blocking. Each entry is an object with a required `cidr` (an IP or a CIDR) and an optional `description`, as in "Allowlist" of PART 12; a bare string entry is accepted as the `cidr` of an entry with no description. An entry whose `cidr` does not parse is invalid and skipped with one warning. The entries of the configuration example are illustrative, never defaults |
| `security.reports.retention_days` | `365` | Days closed security reports are kept |
| `security.blocked_ips` | `[]` | IPs and CIDR ranges blocked at start (list) |

#### `import.*`: Archive import

| Key | Default | Description |
|-----|---------|-------------|
| `import.max_archive_size` | `1G` | Largest archive accepted by a user-facing import (only when IDEA.md declares one) |
| `import.max_expanded_size` | `4G` | Largest total expanded size of an import |
| `import.max_files` | `10000` | Most files in an import archive |
| `import.max_file_size` | `512M` | Largest single extracted file |
| `import.max_ratio` | `100` | Largest expanded-to-compressed ratio (100 = 100:1) |

#### `restore.*`: Restore

| Key | Default | Description |
|-----|---------|-------------|
| `restore.max_archive_size` | `20GB` | Largest disaster-recovery archive file |
| `restore.max_expanded_size` | `50GB` | Largest total size of the expanded base plus incremental |
| `restore.max_files` | `1000000` | Most entries in the expansion |
| `restore.max_path_length` | `4096` | Longest entry path in bytes |

#### `proxy.*`: Proxy

| Key | Default | Description |
|-----|---------|-------------|
| `proxy.trusted` | `[]` | Additional IPs/CIDRs to trust (the always-trusted ranges are never listed here) |
| `proxy.ip_header` | `auto` | Header that carries the client IP |

#### `url_detection.*`: URL detection

| Key | Default | Description |
|-----|---------|-------------|
| `url_detection.learning` | `true` | Enable smart domain learning |
| `url_detection.min_samples` | `3` | Trusted-proxy requests before a learned host counts (an integer from 1 to 1000; an invalid value is handled like every invalid configuration value, "Unset, empty and invalid values") |
| `url_detection.sample_window` | `5m` | Time window for pattern analysis (a duration from `1m` to `24h`; an invalid value is handled like every invalid configuration value, "Unset, empty and invalid values") |
| `url_detection.log_changes` | `true` | Log domain changes to application log |
| `url_detection.live_reload` | `true` | Allow live reload without restart |

#### `token.*`: Tokens

| Key | Default | Description |
|-----|---------|-------------|
| `token.cookie_max_age` | `1y` | Owner cookie lifetime; sliding, refreshed on use |
| `token.idle_purge_days` | `0` | Delete owners with no resources after this many idle days; 0 = never |
| `token.max_linked` | `25` | Most active linked tokens per owner |

#### `notify.*`: Notifications

| Key | Default | Description |
|-----|---------|-------------|
| `notify.email.smtp_host` | `""` | SMTP host; empty autodetects a local server |
| `notify.email.smtp_port` | `587` | SMTP port |
| `notify.email.smtp_username` | `""` | SMTP user |
| `notify.email.smtp_password` | `""` | SMTP password (secret) |
| `notify.email.smtp_tls` | `auto` | `auto`, `starttls`, `tls` or `none` |
| `notify.email.from_name` | `""` | Sender name; empty = the application title |
| `notify.email.from_email` | `""` | Sender address; empty = `no-reply@{fqdn}` |
| `notify.email.reply_to` | `""` | Reply-To address of outgoing e-mail; empty = none |
| `notify.database_error.enabled` | `true` | Notify on repeated database errors |
| `notify.database_error.failures` | `3` | Failures before notifying |
| `notify.database_error.repeat` | `24h` | Minimum time between repeats |
| `notify.disk_low.enabled` | `true` | Notify when free disk space is low |
| `notify.disk_low.threshold_percent` | `85` | Used-space percent that triggers it |
| `notify.disk_low.repeat` | `24h` | Minimum time between repeats |
| `notify.webui.position` | `top-right` | Toast position |
| `notify.webui.duration` | `3` | Success and info toast seconds (0 = manual) |
| `notify.webui.warning_duration` | `5` | Warning toast seconds (0 = manual) |
| `notify.email.events_startup` | `false` | E-mail on startup |
| `notify.email.events_shutdown` | `false` | E-mail on shutdown |
| `notify.email.events_backup_complete` | `false` | E-mail on backup complete |
| `notify.email.events_backup_failed` | `true` | E-mail on backup failed |
| `notify.email.events_ssl_expiring` | `true` | E-mail on ssl expiring |
| `notify.email.events_ssl_renewed` | `false` | E-mail on ssl renewed |
| `notify.email.events_ssl_renewal_failed` | `true` | E-mail on ssl renewal failed |
| `notify.email.events_security_alert` | `true` | E-mail on security alert |
| `notify.email.events_scheduler_error` | `true` | E-mail on scheduler error |
| `notify.email.events_update_available` | `false` | E-mail on update available |
| `notify.email.events_update_installed` | `true` | E-mail on update installed |
| `notify.email.events_update_failed` | `true` | E-mail on update failed |
| `notify.email.events_update_staged` | `true` | E-mail on update staged |
| `notify.email.events_ip_blocked` | `false` | E-mail on an IP block other than the abuse-detection block, which always emails (through the `security_alert` template) |

#### `contact.*`: Contacts

| Key | Default | Description |
|-----|---------|-------------|
| `contact.admin.email` | `"webmaster@{fqdn}"` | Server-internal recipient (RFC 2142 role mailbox, never public); empty is the same as unset. |
| `contact.admin.webhooks_telegram` | `""` | Telegram webhook URL for admin contact messages |
| `contact.admin.webhooks_discord` | `""` | Discord webhook URL for admin contact messages |
| `contact.admin.webhooks_slack` | `""` | Slack webhook URL for admin contact messages |
| `contact.admin.webhooks_generic` | `""` | Generic webhook URL for admin contact messages |
| `contact.security.email` | `"security@{fqdn}"` | RFC 2142 standard role mailbox |
| `contact.security.webhooks_telegram` | `""` | Telegram webhook URL for security contact messages |
| `contact.security.webhooks_discord` | `""` | Discord webhook URL for security contact messages |
| `contact.security.webhooks_slack` | `""` | Slack webhook URL for security contact messages |
| `contact.security.webhooks_generic` | `""` | Generic webhook URL for security contact messages |
| `contact.abuse.email` | `""` | RFC 2142 standard role mailbox is abuse@{fqdn} — opt in explicitly |
| `contact.abuse.webhooks_telegram` | `""` | Telegram webhook URL for abuse contact messages |
| `contact.abuse.webhooks_discord` | `""` | Discord webhook URL for abuse contact messages |
| `contact.abuse.webhooks_slack` | `""` | Slack webhook URL for abuse contact messages |
| `contact.abuse.webhooks_generic` | `""` | Generic webhook URL for abuse contact messages |
| `contact.dpo.name` | `""` | Data protection officer name |
| `contact.dpo.email` | `""` | Data protection officer e-mail |
| `contact.general.email` | `""` | General contact e-mail; empty means there is no PUBLIC general address (`{api_contact}` is omitted and the privacy page's DPO fallback shows no address) while delivery to the `general` recipient still goes to `contact.admin.email` ("Resolution Order Per Role") |
| `contact.general.webhooks_telegram` | `""` | Telegram webhook URL for general contact messages |
| `contact.general.webhooks_discord` | `""` | Discord webhook URL for general contact messages |
| `contact.general.webhooks_slack` | `""` | Slack webhook URL for general contact messages |
| `contact.general.webhooks_generic` | `""` | Generic webhook URL for general contact messages |

#### `scheduler.*`: Scheduler

| Key | Default | Description |
|-----|---------|-------------|
| `scheduler.geoip_update.enabled` | `true` | Run the geoip update task |
| `scheduler.geoip_update.schedule` | random minute on Sunday from 03:00 to 05:59, saved at first run ("Randomized start time") | Cron expression or `@every {duration}` |
| `scheduler.geoip_update.retry_on_fail` | `true` | Retry the geoip update task after a failure |
| `scheduler.geoip_update.retry_delay` | `1h` | Wait before the retry |
| `scheduler.blocklist_update.enabled` | `true` | Run the blocklist update task |
| `scheduler.blocklist_update.schedule` | random minute from 03:00 to 05:59, saved at first run ("Randomized start time") | Cron expression or `@every {duration}` |
| `scheduler.blocklist_update.retry_on_fail` | `true` | Retry the blocklist update task after a failure |
| `scheduler.blocklist_update.retry_delay` | `1h` | Wait before the retry |
| `scheduler.cve_update.enabled` | `true` | Run the cve update task |
| `scheduler.cve_update.schedule` | random minute from 03:00 to 05:59, saved at first run ("Randomized start time") | Cron expression or `@every {duration}` |
| `scheduler.cve_update.retry_on_fail` | `true` | Retry the cve update task after a failure |
| `scheduler.cve_update.retry_delay` | `5m` | Wait before the retry |
| `scheduler.log_rotation.enabled` | `true` | Run the log rotation task |
| `scheduler.log_rotation.schedule` | `"0 0 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.token_cleanup.enabled` | `true` | Run the token cleanup task |
| `scheduler.token_cleanup.schedule` | `"@every 15m"` | Cron expression or `@every {duration}` |
| `scheduler.backup_daily.enabled` | `true` | Run the backup daily task |
| `scheduler.backup_daily.schedule` | `"0 2 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.ssl_renewal.enabled` | `true` | Run the ssl renewal task |
| `scheduler.ssl_renewal.schedule` | `"0 3 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.healthcheck_self.enabled` | `true` | Run the healthcheck self task |
| `scheduler.healthcheck_self.schedule` | `"@every 5m"` | Cron expression or `@every {duration}` |
| `scheduler.tor_health.enabled` | `true` | Run the tor health task |
| `scheduler.tor_health.schedule` | `"@every 10m"` | Cron expression or `@every {duration}` |
| `scheduler.timezone` | `America/New_York` | Timezone of scheduled tasks |
| `scheduler.catch_up_window` | `1h` | Catch-up window |
| `scheduler.cookie_key_rotation.schedule` | `"20 3 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.update_check.schedule` | random minute from 03:00 to 05:59, saved at first run ("Randomized start time") | Cron expression or `@every {duration}` |
| `scheduler.update_check.enabled` | `true` | Run the update check task |
| `scheduler.public_ip_refresh.schedule` | `"@every 12h"` | Cron expression or `@every {duration}` |
| `scheduler.public_ip_refresh.enabled` | `true` | Run the public ip refresh task |
| `scheduler.keyserver_retry.schedule` | `"@every 15m"` | Cron expression or `@every {duration}` |
| `scheduler.keyserver_retry.enabled` | `true` | Run the keyserver retry task |
| `scheduler.backup_hourly.schedule` | `"@hourly"` | Cron expression or `@every {duration}` |
| `scheduler.backup_hourly.enabled` | `false` | Run the backup hourly task |
| `scheduler.database_check.schedule` | `"@every 1m"` | Cron expression or `@every {duration}` |
| `scheduler.disk_check.schedule` | `"@every 5m"` | Cron expression or `@every {duration}` |
| `scheduler.security_cleanup.enabled` | `true` | Run the security cleanup task |
| `scheduler.security_cleanup.schedule` | `"30 3 * * *"` | Cron expression or `@every {duration}` |
| `scheduler.ip_block_cleanup.enabled` | `true` | Run the ip block cleanup task |
| `scheduler.ip_block_cleanup.schedule` | `"@every 1m"` | Cron expression or `@every {duration}` |
| `scheduler.health_probe.enabled` | `true` | Run the health probe task |
| `scheduler.health_probe.schedule` | `"@every 30s"` | Cron expression or `@every {duration}` |
| `scheduler.i2p_health.enabled` | `true` | Run the i2p health task |
| `scheduler.i2p_health.schedule` | `"@every 10m"` | Cron expression or `@every {duration}` |
| `scheduler.disk_check.enabled` | `true` | Run the disk check task |
| `scheduler.database_check.enabled` | `true` | Run the database check task |

#### `maintenance.*`: Maintenance

| Key | Default | Description |
|-----|---------|-------------|
| `maintenance.self_healing.retry_interval` | `30s` | Time between recovery attempts |
| `maintenance.self_healing.max_attempts` | `0` | Attempts before giving up; 0 = unlimited |
| `maintenance.cleanup.disk_threshold` | `90` | Start cleanup above this used-disk percent |
| `maintenance.cleanup.log_retention_days` | `7` | Days of logs kept by cleanup |
| `maintenance.notify.on_enter` | `true` | Email when maintenance mode starts (the `maintenance_entered` template, to `contact.admin.email`; needs email configured) |
| `maintenance.notify.on_exit` | `true` | The one switch of the `maintenance_recovered` email, sent to `contact.admin.email` when the server leaves maintenance mode (needs email configured); it gates no other notification, and the `server.maintenance_exited` audit event is written either way |

#### `backup.*`: Backup

| Key | Default | Description |
|-----|---------|-------------|
| `backup.dir` | `{backup_dir}` | Backup directory (`--backup`, then `BACKUP_DIR`, then this key) |
| `backup.encryption.password` | `""` | Backup password (secret, kept in `secrets.yml`); when set, backups are encrypted with it |
| `backup.encryption.enabled` | `false` | Derived and read-only: `true` exactly when a backup password is set, so it is `false` until the operator sets one (the password is optional) |
| `backup.retention.max_backups` | `1` | Most backups kept (1-365) |
| `backup.retention.keep_weekly` | `0` | Weekly backups kept (0-52) |
| `backup.retention.keep_monthly` | `0` | Monthly backups kept (0-12) |
| `backup.retention.keep_yearly` | `0` | Yearly backups kept (0-10) |
| `backup.retention.max_total_size` | `"10%"` | Hard cap on the total size of all backups |

#### `cli.*`: CLI distribution

| Key | Default | Description |
|-----|---------|-------------|
| `cli.binary_download.dir` | `{data_dir}/cli` | Directory holding the release files the server distributes (a directory: a change needs a restart) |
| `cli.binary_download.require_auth` | `false` | `true`: the CLI binary download needs an `Authorization: Bearer` token; `false`: it is public |

#### `update.*`: Updates

| Key | Default | Description |
|-----|---------|-------------|
| `update.branch` | `stable` | Release channel |
| `update.auto_install` | `false` | Install updates the update check finds (false: notify only) |
| `update.defer_days` | `0` | Adopt a release only after it is this many days old (0-365) |
| `update.cli_min_version` | `""` | Lowest CLI version the server accepts; empty = no minimum |

#### `tor.*`: Tor

| Key | Default | Description |
|-----|---------|-------------|
| `tor.enabled` | `true` | Truthy or falsy: start the hidden service when the `tor` binary exists; false never starts Tor |
| `tor.contact_email` | `""` | E-mail shown on Tor responses; empty = none |
| `tor.binary` | `""` | Path to Tor binary (auto-detected if empty) Leave empty for auto-detection (recommended) |
| `tor.expose` | `false` | Publish the `.onion` address in `/api/autodiscover` |
| `tor.use_network` | `false` | Send outbound requests through Tor |

#### `i2p.*`: I2P

| Key | Default | Description |
|-----|---------|-------------|
| `i2p.enabled` | `false` | Truthy or falsy; the default is true in an application container and false elsewhere |
| `i2p.expose` | `false` | Publish the `.b32.i2p` address in `/api/autodiscover` |
| `i2p.binary` | `""` | Path of `i2pd`; empty = detect |
| `i2p.sam_address` | `""` | External SAM bridge `host:port`, used only when no `i2pd` binary exists |

#### `geoip.*`: GeoIP

| Key | Default | Description |
|-----|---------|-------------|
| `geoip.deny_countries` | `[]` | Block these ISO country codes |
| `geoip.allow_countries` | `[]` | Allow only these ISO country codes (wins over deny) |
| `geoip.unknown_behavior` | `allow` | `allow` or `block` for a request whose successful lookup finds no country (`UNKNOWN`); independent of the country allowlist, so `allow` keeps those requests unrestricted even when an allowlist is set |
| `geoip.tor_behavior` | `allow` | `allow` or `block` for Tor requests: the requests classified by "Tor Request Detection" (the `Host` matches `tor.onion_address`); no exit-node list is used |
| `geoip.content_restrictions` | `{}` | Map of ISO country code to restricted content IDs |
| `geoip.presets` | `{}` | Named country lists reused in allow and deny |

#### `privacy.*`: Privacy

| Key | Default | Description |
|-----|---------|-------------|
| `privacy.data.sold` | `false` | Declare that user data is sold (true selects the sale notice) |
| `privacy.data.stored_on_server` | `true` | Where is user data stored? All data on this server (not third-party cloud) |
| `privacy.data.sharing` | `[{condition: analytics, when: "Tracking configured (tracking.type set) AND user consents", data: "Page views, browser type, country; the provider also receives the visitor's IP address, because the visitor's browser contacts it"}, {condition: email, when: "SMTP configured for sending emails", data: "Email address, message content"}, {condition: user_initiated, when: "User explicitly shares content (social buttons, exports)", data: "Whatever user chooses to share"}]` | When data MAY be shared with third parties |
| `privacy.retention.period` | `""` | How long user data is kept (shown on the privacy page; empty = the translated built-in text) |
| `privacy.retention.export_available` | `true` | Can users export their data? |
| `privacy.retention.deletion_available` | `true` | Can users delete their account? |
| `privacy.consent.show_until_acknowledged` | `true` | Show the banner until the visitor acts |
| `privacy.consent.message` | `"In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold."` | Non-essential cookies and tracking are OPT-IN |
| `privacy.consent.message_if_sold` | `"In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy."` | Banner message when `privacy.data.sold` is `true` (dynamic) |
| `privacy.consent.policy_text` | `"Privacy Policy"` | Privacy policy link |
| `privacy.consent.policy_url` | `"/server/privacy"` | Privacy policy URL |
| `privacy.consent.policy_version` | `"1"` | Policy version recorded with every consent event |
| `privacy.consent.buttons_decline` | `"Decline"` | Decline button text |
| `privacy.consent.buttons_accept` | `"I Agree"` | Accept button text |
| `privacy.consent.show_preferences` | `true` | Show "Manage Preferences" link for granular control |
| `privacy.consent.preferences_text` | `"Manage Preferences"` | Preferences link text |
| `privacy.cookies.preferences_enabled` | `true` | Offer the preferences cookie category |
| `privacy.cookies.analytics_enabled` | `true` | Offer the analytics cookie category |
| `privacy.third_party.services` | `[]` | Third-party services declared to visitors (list) |

#### `compliance.*`: Compliance

| Key | Default | Description |
|-----|---------|-------------|
| `compliance.gdpr` | `false` | All disabled by default - enable individually |
| `compliance.ccpa` | `false` | Declare CCPA compliance |
| `compliance.hipaa` | `false` | Declare HIPAA compliance |
| `compliance.soc2` | `false` | Declare SOC2 compliance |
| `compliance.pci_dss` | `false` | Declare PCI_DSS compliance |
| `compliance.iso27001` | `false` | Declare ISO27001 compliance |
| `compliance.fedramp` | `false` | Declare FEDRAMP compliance |
| `compliance.lgpd` | `false` | Declare LGPD compliance |
| `compliance.pipeda` | `false` | Declare PIPEDA compliance |
| `compliance.appi` | `false` | Declare APPI compliance |
| `compliance.pdpa` | `false` | Declare PDPA compliance |

The `compliance.*` keys are exactly the switches above. An option of one standard, such as a GDPR region allow-list or a FedRAMP impact level, is not a template key: a project that needs one declares it in IDEA.md `## Business logic` with its schema, default, validation, consumer and reload behavior ("Closed catalogue"), and a project that already implements one keeps it.

#### `tracking.*`: Tracking

| Key | Default | Description |
|-----|---------|-------------|
| `tracking.type` | `""` | `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, `cloudflare` or `none` |
| `tracking.id` | `""` | Tracking/Site ID (format depends on type) |
| `tracking.url` | `""` | Self-hosted analytics URL (required for matomo, piwik, owa, umami) |

#### `third_party.*`: Third-party services

| Key | Default | Description |
|-----|---------|-------------|
| `third_party.maps.enabled` | `false` | The project's source sets the default |
| `third_party.maps.provider` | `openstreetmap` | openstreetmap or custom |
| `third_party.maps.tile_url` | `"https://tile.openstreetmap.org/{z}/{x}/{y}.png"` | Map tile URL template |
| `third_party.maps.attribution` | `"© OpenStreetMap contributors"` | Map attribution text |
| `third_party.maps.proxy` | `false` | `true`: the server fetches the tiles and no browser contacts the provider (required for Tor and I2P visitors) |
| `third_party.maps.geocoder_url` | `"https://nominatim.openstreetmap.org"` | Geocoder URL |

#### `branding.*`: Branding

| Key | Default | Description |
|-----|---------|-------------|
| `branding.title` | `{app_name}` | The application name shown everywhere (brand, page titles, About, email `{app_name}`): the IDEA.md project variable `app_name` (the display name, for example `Jokes API`; `project_name` when `app_name` is absent), never the lowercase slug unless that is the display name; setting the key overrides it |
| `branding.tagline` | `""` | Short slogan: one string, or a map of language tag to string |
| `branding.description` | `""` | Longer description for page metadata (meta and OpenGraph description, manifest, `llms.txt`, health); it never replaces the visible About content, which comes from IDEA.md |
| `branding.favicon` | `""` | https URL, data |
| `branding.logo` | `""` | https URL, data |
| `branding.content.{name}.format` | `md` | `md` (default), `html` or `txt`; `header` and `footer` are `html` only. `{name}` is `header`, `about`, `privacy`, `terms` or `footer` ("Page Content") |
| `branding.content.{name}.body` | (empty) | One string for every language, or a map from language code to string with an optional `default` key (`{ default: ..., fr: ... }`); empty or absent means no entry: the built-in content alone |

#### `seo.*`: SEO

| Key | Default | Description |
|-----|---------|-------------|
| `seo.keywords` | `[]` | Meta keywords (list) |
| `seo.author` | `""` | Author/organization name |
| `seo.og_image` | `""` | OpenGraph image URL for social sharing |
| `seo.twitter_handle` | `""` | Twitter @handle for cards |
| `seo.title_separator` | `" - "` | Separator between the title and the tagline in <title> |
| `seo.meta_tags` | `{}` | Extra <meta name="..." content="..."> tags |
| `seo.canonical` | `""` | Absolute https URL that replaces the request origin in canonical and og:url links |
| `seo.noindex` | `false` | true = every page is marked noindex,nofollow (a private instance) |
| `seo.opengraph.enabled` | `true` | false = no og:* tags |
| `seo.opengraph.type` | `website` | og:type |
| `seo.opengraph.site_name` | `""` | og:site_name |
| `seo.twitter.enabled` | `true` | false = no twitter:* tags |
| `seo.twitter.card` | `summary_large_image` | summary or summary_large_image |
| `seo.twitter.creator` | `""` | @handle of the content creator |
| `seo.verification.google` | `""` | Google Search Console verification code |
| `seo.verification.bing` | `""` | Bing Webmaster Tools |
| `seo.verification.yandex` | `""` | Yandex Webmaster |
| `seo.verification.baidu` | `""` | Baidu Webmaster |
| `seo.verification.pinterest` | `""` | Pinterest verification |
| `seo.verification.facebook` | `""` | Facebook domain verification |
| `seo.verification.custom` | `[]` | Custom meta tags (see below) |
| `seo.sitemap.max_urls` | `50000` | Sitemap protocol limit |
| `seo.sitemap.include_images` | `false` | Add <image:image> entries for each page's images (see "Sitemap images") |
| `seo.feed.max_items` | `50` | Entries per feed |
| `seo.feed.title` | `""` | Channel/feed title |

#### `page.*`: Pages

| Key | Default | Description |
|-----|---------|-------------|
| `page.contact.enabled` | `true` | Enable the report form (security, abuse, DMCA, privacy) |
| `page.contact.captcha` | `simple` | Captcha type: `simple`, `recaptcha` or `hcaptcha` |
| `page.contact.captcha_site_key` | `""` | Provider keys, required only for recaptcha and hcaptcha (ignored for simple) |
| `page.contact.captcha_secret_key` | `""` | Captcha secret (secret) |
| `page.contact.success_message` | `"Thank you for your message. We'll respond soon."` | Success message after form submission |
| `page.help.content` | `""` | Help page content (markdown supported) Project-specific - must be defined per application |
| `page.help.mcp` | `""` | MCP help section (#project), appended after the base MCP help sections |

#### `i18n.*`: Languages

| Key | Default | Description |
|-----|---------|-------------|
| `i18n.default_language` | `en` | Language used when the visitor has no preference |
| `i18n.available_languages` | `[en, es, fr, de, it, ar]` | Languages offered in the language picker (enabled languages); the shown default is the required minimum, and every extra locale the project embeds and registers is added to it |

#### `debug.*`: Debug

`debug` is its own top-level section of `server.yml`, never nested under `server` (`server.*` is process identity only), so the path of every key is `debug.{key}`.

| Key | Default | Description |
|-----|---------|-------------|
| `debug.pprof` | `true` | Serve pprof under `/debug/pprof/` in debug mode |
| `debug.log_queries` | `true` | Log SQL queries in debug mode |
| `debug.log_cache` | `true` | Log cache operations in debug mode |
| `debug.log_bodies` | `false` | Log request and response bodies in debug mode |
| `debug.max_body_log_size` | `10KB` | Largest body logged |
| `debug.block_profile_rate` | `1` | Block profile rate (0 = off) |
| `debug.mutex_profile_fraction` | `1` | Mutex profile fraction (0 = off) |
| `debug.runtime_endpoints` | `true` | Serve runtime endpoints in debug mode |

#### `healthz.*`: Health

| Key | Default | Description |
|-----|---------|-------------|
| `healthz.root.enabled` | `false` | Also mount `/healthz` on the same handler as `/server/healthz` |

The reference covers the server configuration keys defined by `AI.md`. At
startup and reload, the loader checks known keys against their default types
and applies key-specific range and value validation; unknown keys are ignored
with a warning. Invalid values fall through to the next lower configuration
layer. See `AI.md` PART 5 for the complete merge and validation rules.

When HTTPS is active, the server checks certificates in this order:
`/etc/letsencrypt/live/domain/`, `/etc/letsencrypt/live/{DOMAIN}/`,
`ssl/letsencrypt/{DOMAIN}/`, then `ssl/local/{DOMAIN}/` under the
configuration directory. The certificate must be current and match the
resolved public host. If no valid pair is found, startup requests a certificate
through the configured HTTP-01, TLS-ALPN-01, or DNS-01 challenge when enabled. HTTP-01
answers are served on the existing HTTP listener while startup requests the
certificate. TLS-ALPN-01 uses the existing HTTPS listener for its challenge
handshake. The built-in daily `ssl_renewal` task renews app-managed
certificates when 30 days or fewer remain. RFC 2136 TSIG files in BIND
`tsig-keygen`
format and certbot `dns-rfc2136` format are imported at startup; the file must
be a regular file and stays unchanged. Imported key material is encrypted in
`secrets.yml`, and an explicit `DNSUPDATE_NAMESERVER` keeps precedence. DNS credential
values configured under `ssl.letsencrypt.dns_credentials` are moved to
`secrets.yml` and encrypted at rest; `DNSUPDATE_TSIG_FILE` stays as a path in
the operator configuration. When HTTPS and DNS-01 are configured, startup
constructs the selected lego provider with credentials scoped to construction
and restores the process environment immediately afterward. A successful
DNS-01 issuance records its UTC validation time in the database; changing the
provider, TSIG key-file path, or DNS credential values clears that record on
startup or configuration reload. Imported settings are audited by changed key
name and system actor without recording credential values.
| `limit.read.requests` | integer | `120` | Read requests allowed in the configured window per resolved client IP, or per valid configured operator Bearer credential. Valid range: `1`–`1000000`. |
| `limit.read.window` | integer | `60` | Read rate-limit window in seconds (`1`–`86400`). |
| `limit.write.requests` | integer | `10` | Write requests allowed in the configured window per resolved client IP, or per valid configured operator Bearer credential. Valid range: `1`–`1000000`. |
| `limit.write.window` | integer | `60` | Write rate-limit window in seconds (`1`–`86400`). |
| `limit.health.requests` | integer | `120` | Health and status requests allowed in the configured window per resolved client IP, or per valid configured operator Bearer credential. Valid range: `1`–`1000000`. |
| `limit.health.window` | integer | `60` | Health rate-limit window in seconds (`1`–`86400`). |
| `limit.global_burst` | integer | `240` | Absolute request ceiling per resolved client IP or valid configured operator Bearer credential across endpoint classes per minute. Valid range: `1`–`1000000`. |
| `limit.strict.requests` | integer | `10` | Limit for sensitive auth and selected owner/token operations, including primary issuance, reveal, rotation, and revoke. The full AI.md strict-operation route coverage remains incomplete. Valid range: `1`–`1000000`. |
| `limit.strict.window` | integer | `900` | Strict rate-limit window in seconds (`1`–`86400`). |
| `limit.auth_failures.requests` | integer | `5` | Failed MCP authentication attempts allowed per resolved client IP in the configured window; after the limit, requests from that IP are rejected until the window falls below the limit. Valid range: `1`–`1000000`. |
| `limit.auth_failures.window` | integer | `900` | Authentication failure window in seconds (`1`–`86400`). |
| `limit.auth_failures.prefix_requests` | integer | `20` | Failed comparisons allowed per existing operator-token prefix across all IPs. Valid range: `1`–`1000000`. |
| `limit.auth_failures.global_requests` | integer | `1000` | Failed MCP authentication attempts allowed server-wide. Valid range: `1`–`1000000`. |
| `i18n.default_language` | string | `en` | Default interface locale. For server CLI output, `--lang` wins; an explicitly configured value then wins over `LC_ALL` and `LANG`. |
| `i18n.available_languages` | list | `en`, `es`, `fr`, `de`, `it`, `ar` | Shipped interface locales. |
| `branding.title` | string | `dict` | Application title. |
| `branding.tagline` | string | `Self-hosted lexical reference` | Application tagline. |
| `branding.content.{header,about,privacy,terms,footer}.format` | string | `md` (`html` for header/footer) | Operator content format: Markdown, HTML fragment, or plain text. Header and footer accept HTML only. |
| `branding.content.{header,about,privacy,terms,footer}.body` | string or language map | empty | Sanitized operator-authored page content. A language map may include a `default` entry; each body is limited to 256 KiB. About and privacy extend built-in content; terms overrides it. |

Content maps select the resolved request language, then `default`, then the
built-in body. The `header` and custom `footer` render on public and health
pages; About and Privacy content extend their built-in page sections, while
Terms replaces them. Bodies support the footer placeholders documented in
`AI.md`; scripts, forms, frames, unsafe links, and unsupported markup are
removed before rendering. On onion and I2P hosts, external clearnet links are
rendered as text. The About and Terms API responses carry the configured source
in one of `markdown`, `html`, or `text`; the Privacy API returns only its
sanitized `extension` HTML.

When `branding.content.terms.body` is empty, the Terms page renders the
localized built-in sections for acceptance, acceptable use, liability, changes,
and governing law. The acceptance text uses the configured application title;
the built-in governing law is the United States unless the operator supplies
different terms. Non-empty operator terms replace the built-in sections.

| `db.driver` | string | `sqlite` | SQLite is the only available driver in this build; configured libSQL, PostgreSQL, MySQL/MariaDB, or MSSQL drivers are rejected at startup. |
| `db.url` | string | empty | Optional SQLite file path or local `file:` URL; empty selects the default file under the data directory. |
| `cli.binary_download.dir` | string | `{data_dir}/cli` | Operator-provisioned CLI release files served by the API. Relative paths resolve below the data directory. The server validates each binary against `sha256.txt` before publishing or serving it. |
| `cli.binary_download.require_auth` | boolean | `false` | Require the configured operator Bearer token to download CLI binaries. |
| `update.cli_min_version` | string | empty | Minimum accepted CLI version in the same stable, beta, or devel format as the published CLI release. Invalid or mismatched values are omitted from autodiscovery. |
| `db.token` | string | empty | libSQL authentication token; store in `secrets.yml`. |
| `db.pool.max_open` | integer | `25` | Maximum open SQLite connections. |
| `cache.url` | string | empty | Optional cache connection URL. |
| `cache.type` | string | `memory` | Cache type: `memory`, `none`, `valkey`, or `redis`. |
| `cache.host` | string | empty | Cache host or address. |
| `cache.port` | integer | `6379` | Cache TCP port. |
| `cache.db` | integer | `0` | Cache database index. |
| `cache.username` | string | empty | Cache ACL username. |
| `cache.password` | string | empty | Cache credential; store in `secrets.yml`. |
| `cache.tls` | boolean | `false` | Enable cache TLS. |
| `cache.tls_skip_verify` | boolean | `true` | Accept an unverified cache certificate when TLS is enabled. |
| `cache.tls_ca` | string | empty | CA file under the configuration `ssl/` directory. |
| `cache.tls_cert` | string | empty | Client certificate file under the configuration `ssl/` directory. |
| `cache.tls_key` | string | empty | Client key file under the configuration `ssl/` directory. |
| `cache.pool_size` | integer | `10` | Maximum Redis/Valkey connections in the pool. |
| `cache.min_idle` | integer | `2` | Minimum idle Redis/Valkey connections. |
| `cache.timeout` | duration | `5s` | Redis/Valkey connection and operation timeout. |
| `cache.prefix` | string | `dict:` | Namespace for cache keys. |
| `cache.ttl` | duration | `1h` | Default TTL for cache entries without a content-specific TTL. Public API response entries use the fixed 30-second TTL. |
| `notify.email.smtp_host` | string | empty | SMTP host. |
| `notify.email.smtp_port` | integer | `587` | SMTP port. |
| `notify.email.smtp_username` | string | empty | SMTP username. |
| `notify.email.smtp_password` | string | empty | SMTP credential; store in `secrets.yml`. |
| `notify.email.smtp_tls` | string | `auto` | SMTP TLS mode. |
| `notify.email.from_name` | string | `dict` | Email sender name. |
| `notify.email.from_email` | string | empty | Email sender address. |
| `notify.email.reply_to` | string | empty | Optional outgoing-message Reply-To address. |
| `notify.email.events_startup` | boolean | `false` | Send the startup event email. |
| `notify.email.events_shutdown` | boolean | `false` | Send the shutdown event email. |
| `notify.email.events_backup_complete` | boolean | `false` | Send a successful-backup email. |
| `notify.email.events_backup_failed` | boolean | `true` | Send a failed-backup email. |
| `notify.email.events_ssl_expiring` | boolean | `true` | Send urgent certificate-expiry emails 7, 3, and 1 day before expiry; 30- and 14-day warnings are log-only. |
| `notify.email.events_ssl_renewed` | boolean | `false` | Send a successful certificate-renewal email. |
| `notify.email.events_ssl_renewal_failed` | boolean | `true` | Send a failed certificate-renewal email. |
| `notify.email.events_security_alert` | boolean | `true` | Send security-alert emails. |
| `notify.email.events_ip_blocked` | boolean | `false` | Send emails for configured or manual IP blocks. |
| `notify.email.events_scheduler_error` | boolean | `true` | Send scheduler-failure emails without a dedicated event. |
| `notify.email.events_update_available` | boolean | `false` | Send an update-available email. |
| `notify.email.events_update_installed` | boolean | `true` | Send an update-installed email. |
| `notify.email.events_update_failed` | boolean | `true` | Send an update-failed email. |
| `notify.email.events_update_staged` | boolean | `true` | Send an update-staged email. |
| `notify.database_error.enabled` | boolean | `true` | Enable repeated database-failure notifications. |
| `notify.database_error.failures` | integer | `3` | Consecutive failed probes before a database notification. |
| `notify.database_error.repeat` | duration | `24h` | Minimum interval between repeated database notifications. |
| `notify.disk_low.enabled` | boolean | `true` | Enable low-disk checks and notifications. |
| `notify.disk_low.threshold_percent` | integer | `85` | Used-space percentage that triggers a low-disk notification. |
| `notify.disk_low.repeat` | duration | `24h` | Minimum interval between repeated low-disk notifications. |
| `notify.webui.position` | string | `top-right` | Toast corner: `top-right`, `top-left`, `bottom-right`, or `bottom-left`. |
| `notify.webui.duration` | integer | `3` | Success and info toast display duration in seconds. |
| `notify.webui.warning_duration` | integer | `5` | Warning toast display duration in seconds. |
| `privacy.data.sold` | boolean | `false` | Whether the instance reports personal-data sales as enabled. |
| `privacy.data.sharing` | list | empty | Configured data-sharing disclosures. |
| `privacy.data.stored_on_server` | boolean | `false` | Whether personal data is stored on the instance. |
| `privacy.retention.period` | string | empty | Operator retention disclosure. |
| `privacy.retention.export_available` | boolean | `false` | Export availability setting. |
| `privacy.retention.deletion_available` | boolean | `false` | Deletion availability setting. |
| `privacy.cookies.preferences_enabled` | boolean | `true` | Offer the optional preference-cookie category. |
| `privacy.cookies.analytics_enabled` | boolean | `true` | Offer the optional analytics-cookie category. |
| `privacy.consent.show_until_acknowledged` | boolean | `true` | Show the consent banner until the visitor makes a choice. |
| `privacy.consent.message` | string | localized fallback | Banner message when data is not sold; at most 2000 characters. |
| `privacy.consent.message_if_sold` | string | localized fallback | Banner message when data is sold; at most 2000 characters. |
| `privacy.consent.policy_url` | string | `/server/privacy` | A local path or HTTPS privacy-policy URL. |
| `privacy.consent.policy_text` | string | localized fallback | Privacy-policy link label; at most 80 characters. |
| `privacy.consent.policy_version` | string | `1` | Policy revision identifier. |
| `privacy.consent.buttons_decline` | string | localized fallback | Decline button label; at most 40 characters. |
| `privacy.consent.buttons_accept` | string | localized fallback | Accept button label; at most 40 characters. |
| `privacy.consent.show_preferences` | boolean | `true` | Show the granular preference link. |
| `privacy.consent.preferences_text` | string | localized fallback | Granular preference link label; at most 40 characters. |
| `privacy.third_party.services` | list | empty | Third-party service disclosures. |
| `contact.general.name` | string | empty | Public operator name. |
| `contact.general.email` | string | empty | Legacy public operator email; `contact.general.email` takes precedence. |
| `contact.admin.email` | string | `webmaster@{fqdn}` | Private operator recipient. Never shown to visitors. |
| `contact.abuse.email` | string | empty | Public abuse contact address; falls back to `contact.general.email` on the report chooser. |
| `contact.dpo.name` | string | empty | Data protection officer name. |
| `contact.dpo.email` | string | empty | Data protection officer address. |
| `contact.general.email` | string | empty | Public general contact address. |
| `contact.security.email` | string | `security@{fqdn}` | Security report recipient. |
| `security.encryption_key` | secret base64 string | generated on first run | 32-byte AES-256-GCM key stored in `secrets.yml`; legacy `server.security.encryption_key` values migrate here. |
| `security.encryption_key_version` | integer | `1` | Version of the at-rest encryption key, stored in `secrets.yml`. |
| `security.reports.retention_days` | integer | `365` | Days to keep closed security reports before the daily cleanup task deletes them. Open reports are not purged. |
| `page.contact.enabled` | boolean | `true` | Enable the security, abuse, DMCA, and privacy report form. When false, its HTML and API routes return 404. |
| `page.contact.captcha` | string | `simple` | `simple`, `recaptcha`, or `hcaptcha`. External providers are not used for onion or I2P requests. |
| `page.contact.captcha_site_key` | string | empty | Public widget key for reCAPTCHA or hCaptcha; ignored for `simple`. |
| `page.contact.captcha_secret_key` | secret string | empty | Provider verification key stored in `secrets.yml`; ignored for `simple`. |
| `page.contact.success_message` | string | localized fallback | Confirmation shown after an accepted contact report. |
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
| `web.security.report_url` | HTTPS URL | GitHub private vulnerability reporting | Primary security-report channel shown in security.txt and the public security overview. Invalid values use the project GitHub security advisory URL. |
| `web.security.expires` | RFC 3339 timestamp or ISO date | One year from response generation | Expiration written to generated security.txt. |
| `web.security.policy` | Markdown string | Built-in coordinated-disclosure policy | Replaces the policy returned by the security policy API and shown on its public page. |
| `web.headers.nel_enabled` | boolean | `true` | Emit Network Error Logging headers when an absolute reporting URL resolves. |
| `web.headers.nel_max_age_seconds` | integer | `2592000` | NEL policy lifetime in seconds. |
| `web.headers.nel_include_subdomains` | boolean | `true` | Include subdomains in NEL policy. |
| `web.headers.nel_sample_rate` | number | `1.0` | NEL failure sampling fraction, from `0.0` through `1.0`. |
| `web.reports.rate_limit_per_minute` | integer | `60` | Refill rate for the in-process token bucket shared by browser-report endpoints, per resolved client IP. Valid range: `1`–`100000`. The bucket resets on restart and is not shared between server instances. |
| `web.reports.rate_limit_per_ip_burst` | integer | `10` | Capacity for the in-process browser-report token bucket, per resolved client IP. Valid range: `1`–`100000`. |
| `seo.sitemap.max_urls` | integer | `50000` | Maximum URL entries in each sitemap file; valid range: `1`–`50000`. Larger sitemaps use the sitemap index and numbered child files. |
| `seo.sitemap.include_images` | boolean | `false` | Add the page's absolute Open Graph image URL to each sitemap entry and declare the sitemap image namespace. |
| `seo.canonical` | HTTPS origin | empty | Replaces the request origin in canonical and `og:url` metadata; a path, query, fragment, or non-HTTPS origin is ignored. |
| `seo.noindex` | boolean | `false` | Marks every HTML page `noindex,nofollow` and emits the matching `X-Robots-Tag` header. Public pages otherwise use `index,follow`; private and internal pages fail closed. |
| `seo.keywords` | list of strings | empty | Emits a comma-separated keywords meta tag when nonempty. |
| `seo.author` | string | empty | Emits an author meta tag when nonempty. |
| `seo.meta_tags` | map | empty | Emits up to 20 validated extra `name` meta tags; generated and reserved names are ignored. |
| `seo.verification.*` | provider codes and custom tags | empty | Emits validated Google, Bing, Yandex, Baidu, Pinterest, Facebook, and custom verification tags. Invalid values are logged and skipped. |
| `seo.opengraph.enabled` | boolean | `true` | Controls the generated Open Graph tag group. |
| `seo.opengraph.type` | string | `website` | Sets `og:type`. |
| `seo.opengraph.site_name` | string | application name | Sets `og:site_name`; empty uses the application name. |
| `seo.twitter.enabled` | boolean | `true` | Controls the generated Twitter Card tag group. |
| `seo.twitter.card` | string | `summary_large_image` | Accepts `summary` or `summary_large_image`. |
| `seo.twitter_handle` | string | empty | Sets `twitter:site` when nonempty. |
| `seo.twitter.creator` | string | empty | Sets `twitter:creator` when nonempty. |
| `seo.title_separator` | string | ` - ` | Separates the localized page title from the application name; values over 8 characters use the built-in separator. |
| `seo.og_image` | HTTPS URL | embedded app icon | Uses a valid HTTPS image URL for Open Graph, Twitter, and image sitemaps; unsupported source forms fall back to the embedded icon. |
| `proxy.trusted` | list | empty | Additional trusted proxy IP addresses or CIDRs; hostnames are rejected. Loopback, private, link-local, and the configured listener's local subnet are trusted implicitly. Forwarded headers from other peers are ignored. |
| `proxy.ip_header` | string | `auto` | Client-IP header policy: `auto` tries `X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, then `X-Client-IP`; a valid header name pins resolution to only that header. `X-Forwarded-For` and RFC 7239 `Forwarded` chains are walked right to left until the first untrusted hop; other headers provide one address. Invalid auto headers fall through to the next header, while an invalid pinned header falls back to the TCP peer. IPv4-mapped IPv6 addresses are normalized. |
| `url_detection.learning` | boolean | `true` | Learn forwarded origins only from trusted proxy peers. |
| `url_detection.min_samples` | integer | `3` | Trusted requests for a host required before the forwarded origin is learned; valid range `1`–`1000`. |
| `url_detection.sample_window` | duration | `5m` | Time window for trusted host samples; valid range `1m`–`24h`. |
| `url_detection.log_changes` | boolean | `true` | Log when a trusted-proxy host is learned. |
| `url_detection.live_reload` | boolean | `true` | Apply learned origins to request-time CORS decisions without restart. |
| `dictd.address` | string | `[::]` | DICT listener address. |
| `dictd.port` | integer | `2628` | DICT listener port. |
| `dictd.enabled` | boolean | `true` | Enable the native DICT TCP listener; disabling it requires a restart. |

HTTP read, write, health, and global-burst limits are active except for
`OPTIONS` and the browser-report endpoints. The limiter uses weighted sliding
windows and HMAC-derived keys based on the persistent installation secret.
Redis and Valkey provide shared enforcement for the general and failed-auth
budgets when configured; after a backend failure, the server switches to
SQLite-seeded local counters for the remainder of that process. Counters flush
every 30 seconds and on shutdown. A valid configured operator Bearer
credential selects a token-scoped counter; other requests use the resolved
client IP. Failed MCP authentication also uses token-prefix and server-wide
budgets. Browser-report endpoints bypass the general limiter and use their
separate per-IP in-process token bucket. Strict limits cover selected owner and
token operations, with additional strict-route coverage still unfinished.
Non-report requests rejected by the general limiter receive the canonical JSON
`429` error, including requests to HTML pages. SQLite uses bounded read and
write handles and stores application secrets, account and token state,
security reports, audit state, limiter counters, and server statistics. SQLite
is the local default. Remote primary drivers are available for libSQL,
PostgreSQL, MySQL/MariaDB, and MSSQL, with a local SQLite mirror required for
remote operation. Driver compatibility checks run separately when their
corresponding `DICT_TEST_*_URL` environment variables are configured. Database
and cache health are served from periodic cached probes.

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
unrelated content and comments. Remaining configuration mutations still need
to use that source-aware writer.
