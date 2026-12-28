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
| `APPLICATION_NAME` | `server.branding.title` in `server.yml` |
| `APPLICATION_TAGLINE` | `server.branding.tagline` in `server.yml` |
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
| `/debug/components` | Authenticated component and UI state catalog. |

Debug mode does not disable authentication or other security checks. The debug
flag has no `server.yml` setting and must be enabled per run.

## Implemented configuration defaults

The following settings currently have built-in defaults and type validation.
Unlisted keys may be accepted by YAML parsing but are not yet covered by the
complete schema validation required by `AI.md`.

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `server.address` | string | `[::]` | HTTP bind address. |
| `server.port` | integer or `HTTP,HTTPS` string | Random unused port from `64000`–`64999` on hosts; `80` in application containers | One HTTP port, or an HTTP and HTTPS pair such as `8080,8443`. In dual mode HTTP redirects to HTTPS except for ACME challenges, loopback peers, and overlay hosts. The first-run selection is written to `server.yml` and reused on later starts. |
| `ssl.enabled` | boolean | `false` | Serve HTTPS on a single configured port. Port `443` enables HTTPS even when this is false. Dual-port mode always serves HTTPS on its second port. A valid host certificate must be available in the configured SSL search paths. |
| `ssl.cert` | string | empty | Manual PEM certificate path. Relative paths resolve inside the configuration `ssl/` directory; absolute paths are supported. A valid manual pair takes precedence over certificate discovery. |
| `ssl.key` | string | empty | Optional manual PEM private-key path. Empty uses the private key in `ssl.cert`; a key without a certificate is ignored with a warning. |
| `ssl.min_version` | string | `TLS1.2` | Minimum TLS version: `TLS1.2` or `TLS1.3`. |
| `ssl.letsencrypt.enabled` | boolean | `false` | Enables Let's Encrypt use. When HTTPS is active and no valid certificate is found, DNS-01 issuance is supported. |
| `ssl.letsencrypt.email` | string | empty | Contact email for the ACME account. |
| `ssl.letsencrypt.challenge` | string | `http-01` | Challenge selection: `http-01`, `tls-alpn-01`, or `dns-01`. When HTTPS is active and `dns-01` is selected, startup constructs the configured lego provider. |
| `ssl.letsencrypt.staging` | boolean | `false` | Selects the Let's Encrypt staging directory for certificate requests. |
| `ssl.letsencrypt.domains` | list | empty | Additional requested certificate names. |
| `ssl.letsencrypt.dns_provider` | string | empty | lego DNS provider name, such as `cloudflare` or `rfc2136`. |
| `ssl.letsencrypt.dns_credentials` | map of strings | empty | Flat map of lego environment-variable names to values. Credential values move to encrypted `secrets.yml`; `DNSUPDATE_TSIG_FILE` stays as a path in the operator configuration. |
| `server.pid` | boolean | `true` | Create and check the server PID file at startup. Containers and Windows skip PID-file management. |
| `server.mode` | string | `production` | Application mode. |
| `i2p.enabled` | boolean | `false` outside application containers; `true` inside | Starts the I2P eepsite provider. Disabled startup contacts no provider and allocates no I2P ports. This value is initialized from `I2P_ENABLED` only when the config file is first created. |
| `i2p.expose` | boolean | `false` | Publishes the running `.b32.i2p` address in autodiscovery and health output. The local `--status` command can still read the address from the data directory. |
| `i2p.binary` | string | empty | Optional i2pd binary path. The application manages a dedicated i2pd process when a binary is available. |
| `i2p.sam_address` | string | empty | Explicit external SAM bridge address used only when no i2pd binary is available, such as `127.0.0.1:7656`. The application manages the SAM session and destination key, not the external router. |
| `metrics.enabled` | boolean | `true` | Mount metrics endpoints. |
| `metrics.root.enabled` | boolean | `true` | Mount the root `/metrics` aliases. |
| `metrics.allow_unauthenticated` | boolean | `false` | Skip metrics bearer checks; use only behind a trusted firewall. |
| `metrics.include_system` | boolean | `true` | Expose CPU, memory, and data-filesystem metrics. |
| `metrics.include_runtime` | boolean | `true` | Expose Go runtime metrics; changes apply on configuration reload. |
| `metrics.loki.enabled` | boolean | `false` | Forward server, audit, and security log events asynchronously to Loki. Requires a full push URL ending in `/loki/api/v1/push`; HTTP is accepted only for loopback or private-network hosts. |
| `metrics.loki.url` | string | empty | Full Loki push endpoint. Public hosts require HTTPS; URL credentials and query parameters are rejected. |
| `metrics.loki.debug` | boolean | `false` | Forward debug log events to Loki when enabled. |
| `metrics.loki.tenant` | string | empty | Loki tenant sent in `X-Scope-OrgID`. |
| `metrics.loki.token.push` | secret | empty | Bearer token for Loki push authentication; stored in `secrets.yml`. Mutually exclusive with Basic credentials. |
| `metrics.loki.username` | secret | empty | Loki Basic authentication username; stored in `secrets.yml` and requires `metrics.loki.password`. |
| `metrics.loki.password` | secret | empty | Loki Basic authentication password; stored in `secrets.yml` and requires `metrics.loki.username`. |
| `metrics.loki.environment` | string | empty | Optional low-cardinality `environment` label on pushed streams. |
| `metrics.duration_buckets` | list of numbers | `[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10]` | Request-duration histogram boundaries; changes apply on reload. |
| `metrics.size_buckets` | list of numbers | `[100, 1000, 10000, 100000, 1000000, 10000000]` | Request and response-size histogram boundaries; changes apply on reload. |
| `tracking.type` | string | empty | Consent-gated analytics provider: `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, `cloudflare`, or `none`. |
| `tracking.id` | string | empty | Provider site ID or token. Required by configured providers except `simple`. |
| `tracking.url` | string | empty | HTTPS endpoint for self-hosted providers; required by Matomo, Piwik, OWA, and Umami, optional for Fathom and Plausible. |
| `log.dir` | string | platform default | Directory for server, audit, and security log files; `--log` and `LOG_DIR` take precedence. |
| `log.rotate` | string | `weekly,50MB` | Shared rotation triggers for ordinary and security logs: `never`, a time boundary, a size (`NMB` or `NGB`), or a comma-separated combination. |
| `log.keep` | string | `none` | Shared retention for ordinary and security log archives: `none`, a count, an age (`Nd`, `Nw`, `Nm`), or `forever`. |
| `log.compress` | boolean | `false` | Compress retained ordinary and security log archives. |
| `log.security.type` | string | `fail2ban` | `fail2ban`, `syslog` (RFC 5424), `cef`, `json`, or `text` for `security.log`. |
| `log.syslog.enabled` | boolean | `false` | Enable asynchronous remote syslog delivery. Requires a valid address. |
| `log.syslog.forward_debug` | boolean | `false` | Forward debug events to syslog only when debug mode is producing them. |
| `log.syslog.address` | string | empty | Syslog host, host and port, or an absolute Unix socket path. UDP/TCP default to port 514 and TLS to 6514. |
| `log.syslog.transport` | string | `udp` | Remote transport: `udp`, `tcp`, or `tls`. Unix sockets support UDP and TCP. |
| `log.syslog.app_name` | string | `dict` | RFC 5424 APP-NAME value. |
| `log.syslog.facility` | string | `user` | RFC 5424 facility name or number from 0 through 23. |
| `log.syslog.tls_verify_peer` | boolean | `true` | Verify the remote TLS certificate and hostname. |
| `log.syslog.tls_ca_file` | string | empty | Optional CA bundle path relative to `{config_dir}/ssl/`. |
| `log.syslog.tls_client_cert_file` | string | empty | Optional mutual TLS client certificate relative to `{config_dir}/ssl/`. Requires the client key. |
| `log.syslog.tls_client_key_file` | string | empty | Optional mutual TLS key relative to `{config_dir}/ssl/`; the app enforces mode `0600`. Requires the client certificate. |
| `log.audit.enabled` | boolean | `true` | Enable the authoritative append-only audit log. |
| `log.audit.file` | string | `audit.log` | Audit JSONL filename inside the configured log directory. |
| `log.audit.type` | string | `json` | Audit entry format. JSON is required by AI.md. |
| `log.audit.rotate` | string | `daily` | Rotate on the UTC daily, weekly, monthly, or yearly boundary, a size limit (`NMB` or `NGB`), or the first trigger in a comma-separated combination. |
| `log.audit.keep` | string | `none` | Keep no archives, the latest N archives, archives by age (`Nd`, `Nw`, `Nm`), or `forever`. Enabled GDPR, CCPA, HIPAA, SOC 2, PCI DSS, and ISO 27001 settings raise age or count retention to their strictest audit minimum (365, 2,190, or 1,095 days); `forever` remains unchanged. |
| `log.audit.compress` | boolean or empty | empty | Compress retained archives; empty follows `log.compress`. |
| `log.audit.group` | string | empty | Existing system-mode group for read access. Group ownership handling is not yet implemented. |
| `log.audit.include_user_agent` | boolean | `true` | Include sanitized request user-agent values for request-originated audit events. |
| `compliance.gdpr` | boolean | `false` | Enable the GDPR controls; requires at least 365 days of audit retention. |
| `compliance.ccpa` | boolean | `false` | Enable the CCPA controls; requires at least 365 days of audit retention. |
| `compliance.hipaa` | boolean | `false` | Enable the HIPAA controls; requires at least 2,190 days of audit retention. |
| `compliance.soc2` | boolean | `false` | Enable the SOC 2 controls; requires at least 365 days of audit retention. |
| `compliance.pci_dss` | boolean | `false` | Enable the PCI DSS controls; requires at least 365 days of audit retention. |
| `compliance.iso27001` | boolean | `false` | Enable the ISO 27001 controls; requires at least 1,095 days of audit retention. |
| `compliance.fedramp` | boolean | `false` | Enable the FedRAMP controls. |
| `compliance.lgpd` | boolean | `false` | Enable the LGPD controls. |
| `compliance.pipeda` | boolean | `false` | Enable the PIPEDA controls. |
| `compliance.appi` | boolean | `false` | Enable the APPI controls. |
| `compliance.pdpa` | boolean | `false` | Enable the PDPA controls. |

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
| `server.i18n.default_language` | string | `en` | Default interface locale. For server CLI output, `--lang` wins; an explicitly configured value then wins over `LC_ALL` and `LANG`. |
| `server.i18n.available_languages` | list | `en`, `es`, `fr`, `de`, `it`, `ar` | Shipped interface locales. |
| `server.branding.title` | string | `dict` | Application title. |
| `server.branding.tagline` | string | `Self-hosted lexical reference` | Application tagline. |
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
| `server.contact.general.email` | string | empty | Legacy public operator email; `contact.general.email` takes precedence. |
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
write handles and stores configuration secrets, account and token state,
security reports, audit state, limiter counters, and server statistics. Remote
database drivers and complete schema validation remain unfinished; database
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
