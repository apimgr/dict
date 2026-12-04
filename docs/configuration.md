# Configuration

The server reads configuration files from its configuration directory. Use
`--config` or `CONFIG_DIR` to select a different directory.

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
| `DATABASE_DRIVER` | `server.database.driver` when `DATABASE_URL` is unset |
| `DATABASE_URL` | `server.database.url`; credential-bearing URLs go to `secrets.yml` |
| `CACHE_URL` | `server.cache.url`; credential-bearing URLs go to `secrets.yml` |
| `I2P_ENABLED` | `server.i2p.enabled` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS` | SMTP connection settings in `server.yml` |
| `SMTP_PASSWORD` | `server.notifications.email.smtp.password` in `secrets.yml` |
| `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Sender settings in `server.yml` |

Secrets are never copied into `server.yml`. Credentials in the database or
cache URL user information or credential query parameters are written to
`secrets.yml`. The server does not log these values.

## Every-start environment variables

These values are read each time the process starts and are not written to a
file:

| Variable | Purpose |
|----------|---------|
| `CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `LOG_DIR`, `BACKUP_DIR` | Select runtime directories; a corresponding command-line flag takes precedence. |
| `PID_FILE` | Select the PID file path. |
| `DOMAIN` | Override the public host name. |
| `LISTEN`, `PORT` | Override the HTTP bind address and port. |
| `MODE`, `DEBUG` | Select application mode and debug behavior. |
| `NO_COLOR`, `TERM` | Control terminal color and terminal capabilities. |
| `TZ` | Select the server's time zone for user-facing timestamps. |

Command-scoped variables are read only by their documented command. The
server does not apply generic environment overrides to arbitrary config keys.

## Implemented configuration defaults

The following settings currently have built-in defaults and type validation.
Unlisted keys may be accepted by YAML parsing but are not yet covered by the
complete schema validation required by `AI.md`.

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `server.address` | string | `[::]` | HTTP bind address. |
| `server.port` | integer | `64580` | HTTP bind port. |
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
| `server.cache.url` | string | empty | Optional cache connection URL. |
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
| `dictd.address` | string | `[::]` | DICT listener address. |
| `dictd.port` | integer | `2628` | DICT listener port. |

## Permissions and reload

The configuration directory, `server.d/`, and private configuration files use
owner-only permissions. Read-only files and mounts are accepted when they are
not group- or world-writable; unsafe writable files are rejected. Changes to
`server.yml`, drop-ins, `secrets.yml`, and configured assets are detected and
reloaded without restarting when the affected setting supports reload.

Listener address and port changes require a restart. The server never creates
drop-ins. Configuration writes must preserve unrelated file content and
comments and target the file supplying the value; that source-aware writer is
not yet implemented for this project.
