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
| `DOMAIN` | Override the public host name. |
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
| `server.pidfile` | boolean | `true` | Enable PID-file management. |
| `server.mode` | string | `production` | Application mode. |
| `server.i18n.default_language` | string | `en` | Default interface locale. |
| `server.i18n.available_languages` | list | `en`, `es`, `fr`, `de`, `it`, `ar` | Shipped interface locales. |
| `server.branding.title` | string | `dict` | Application title. |
| `server.branding.tagline` | string | `Self-hosted lexical reference` | Application tagline. |
| `server.branding.content.privacy` | string | empty | Additional privacy-page text. |
| `server.branding.content.terms` | string | empty | Operator terms-page text. |
| `server.database.driver` | string | `sqlite` | Database driver selection. |
| `server.database.url` | string | empty | Optional database connection URL. |
| `server.database.token` | string | empty | libSQL authentication token; store in `secrets.yml`. |
| `server.cache.url` | string | empty | Optional cache connection URL. |
| `server.cache.type` | string | `memory` | Cache type: `memory`, `none`, `valkey`, or `redis`. |
| `server.cache.host` | string | empty | Cache host or address. |
| `server.cache.port` | integer | `6379` | Cache TCP port. |
| `server.cache.db` | integer | `0` | Cache database index. |
| `server.cache.username` | string | empty | Cache ACL username. |
| `server.cache.password` | string | empty | Cache credential; store in `secrets.yml`. |
| `server.cache.tls` | boolean | `false` | Enable cache TLS. |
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
| `server.privacy.cookies.essential` | string | `language preference` | Essential-cookie disclosure. |
| `server.privacy.cookies.preferences` | string | `none` | Preference-cookie disclosure. |
| `server.privacy.cookies.analytics` | string | `none` | Analytics-cookie disclosure. |
| `server.privacy.third_party.services` | list | empty | Third-party service disclosures. |
| `server.privacy.consent.enabled` | boolean | `false` | Cookie-consent feature setting. |
| `server.contact.general.name` | string | empty | Public operator name. |
| `server.contact.general.email` | string | empty | Public operator email. |
| `server.pages.contact.enabled` | boolean | `true` | Contact-page setting. |
| `server.pages.contact.captcha` | boolean | `false` | Contact CAPTCHA setting. |
| `server.pages.contact.success_message` | string | `Your message has been sent.` | Contact form success text. |
| `server.forms.submit_cache_limit` | integer | `10000` | Maximum number of processed form submit IDs retained for ten-minute replay; `0` disables the cap. When full, new state-changing submissions receive `503` until expired entries are removed. |
| `dictd.address` | string | `[::]` | DICT listener address. |
| `dictd.port` | integer | `2628` | DICT listener port. |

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
