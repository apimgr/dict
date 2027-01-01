# Command-line client

`dict-cli` is the companion client for the running server. It can discover a
server, list available dictionaries, search definitions and matches, and
retrieve a selected entry. The client does not include or modify corpus data.

## Server binary

The `dict` server binary accepts `--help`, `--version`, and `--status`, plus
configuration flags for mode, config/data/cache/log/backup/PID paths, the HTTP
and DICT listeners, and the URL base path. `--service` controls the platform
service manager, `--update` checks or applies a server update, and `--daemon`
detaches a manual Unix start. Run `dict --help` for the installed binary's
complete flag list.

Server maintenance commands use this form:

```sh
dict --maintenance COMMAND [arguments]
```

The command groups are `backup`, `restore`, `update`, `mode`, `setup`, `pgp`,
`security`, `secret`, `token`, `data`, `compliance`, `scheduler`, `config`,
`email`, and `tor`. Run `dict --maintenance --help` to display the maintenance
command list. Operator-only actions accept `--token` or require root
privileges, as described by each command's output and the
[security guide](security.md).

Operator token commands list masked token metadata and revoke a token by its
printed prefix. Revoking a primary token removes its owner and linked tokens;
revoking a linked token affects only that token. Both actions require typing
the requested identifier unless `--yes` is supplied for automation. Owner data
commands use `--owner PREFIX`; exports can be written to stdout with
`--output -` or to a new mode `0600` file. The compliance report prints
aggregate counts and effective retention settings without personal data.

## Security PGP key

The server keeps one project security keypair. Generate it with
`dict --maintenance pgp generate`; use `rotate` to replace it and re-encrypt
stored PGP-encrypted reports. Generation and rotation publish the public key
to configured `web.security.keyservers`; `dict --maintenance pgp publish`
retries publication manually. `dict --maintenance pgp export public [path]`
prints the public key when no path is supplied, or writes a new file when a
path is supplied. The public key is also served at `/.well-known/pgp-key.asc`.

Private-key export requires a path, a reason, typed confirmation, and a
second operator-token check when authorized by `server.operator_token`. The output file
is created with mode `0600`; the operator and reason are recorded in the audit
log, and each operating-system user may export it once per hour. Import an
existing private key with
`dict --maintenance pgp import FILE`; the command warns if its identity differs
from the configured project identity and requires typing `IMPORT ANYWAY` to
continue. `dict --maintenance pgp delete` warns that stored and in-flight
encrypted reports will become unreadable, requires typing `DELETE PGP KEY`,
deletes both keys, and removes the `Encryption:` line from security.txt while
retaining the fingerprint in metadata. Rotation keeps the previous encrypted
private key for 30 days. These key management commands require the operator
token or root privileges. Keep private-key exports and backups protected
because deleting or losing the key makes retained PGP-encrypted reports
unreadable.

Human-readable CLI timestamps use the selected interface language and the
machine timezone (`TZ` when set, otherwise the operating-system timezone).
API, log, and audit timestamps remain RFC 3339 UTC values.

## Quick start

```sh
dict-cli --server http://127.0.0.1:64580 dictionaries
dict-cli --server http://127.0.0.1:64580 define hello
dict-cli --server http://127.0.0.1:64580 match --strategy prefix hel
```

The exact server address depends on the deployment and any reverse proxy.
Without `--server`, the client uses saved configuration or its first-run
setup flow. A selected server is checked through `/api/autodiscover` before
the URL is saved.

## Commands

Run `dict-cli --help` for the complete current usage text. The primary
commands are:

- `dictionaries` (also `list`) to list source databases.
- `define TERM` (also `search`) to find definitions.
- `match TERM` to find headwords with a DICT matching strategy.
- `entry DATABASE HEADWORD` to fetch an exact entry.

Use `--database` to scope lexical requests and `--strategy` with `match` to
select the matching behavior. `--language` filters dictionary listing.

## Flags

| Flag | Purpose |
|---|---|
| `--server URL` | Select a server for this run; the client verifies it with `/api/autodiscover`. |
| `--token TOKEN`, `--token-file FILE` | Supply a Bearer token. The built-in lexical commands are public. |
| `--config NAME` | Select a configuration profile or file. |
| `--format table\|json\|plain` | Choose the response format. |
| `--language CODE` | Filter dictionary listings by language. |
| `--lang CODE` | Select the interface language; `auto` uses `LC_ALL`, then `LANG`. `C`, `POSIX`, and unsupported values fall back to English. |
| `--color auto\|on\|off` | Set terminal color behavior; `NO_COLOR` disables it. |
| `--debug` | Enable diagnostic output. |
| `--update check\|yes` | Report an available update or install it for this run. |
| `--shell completions [SHELL]`, `--shell init [SHELL]` | Print shell completions or an eval-ready wrapper. |
| `--help`, `--version` | Show usage or build metadata without contacting a server. |

`DICT_OUTPUT_COLOR` and `DICT_OUTPUT_EMOJI` override their `cli.yml` settings
when set. Color and emoji output follows the shared TTY, `TERM`, and
`NO_COLOR` policy. `cli.yml` uses AI.md's Client Configuration Key Reference:
`server.url`, `server.api_version`, `server.timeout`, `auth.*`, `output.*`,
`terminal.*`, `tui.*`, `display.mode`, `logging.*`, `cache.*`, `update.*`,
`debug`, and `defaults.*`. Unknown or obsolete keys are removed from a
writable config file after a byte-for-byte `cli.yml.bak` copy; malformed YAML
is left untouched. If the file cannot be written, unknown keys are ignored.
Removed settings are not converted, so operators must reconfigure them.

The first run creates the complete default file with user-only permissions:

```yaml
server:
  url: ""
  api_version: v1
  timeout: 30s
auth:
  token: ""
  token_file: ""
output:
  format: table
  quiet: false
  verbose: false
terminal:
  color: auto
  pager: auto
tui:
  enabled: true
  mouse: true
  unicode: true
  theme: dark
display:
  mode: auto
logging:
  level: warn
  file: ""
  rotate: weekly,50MB
  retention: none
cache:
  response_expiry: 5m
  max_size: 100MB
update:
  auto_install: false
debug: false
defaults:
  lang: auto
```

For a single run, `DICT_OUTPUT_FORMAT` overrides the saved output format,
`DICT_SERVER_URL` supplies the server URL, and `DICT_SERVER_TIMEOUT` sets
the request timeout. If `DICT_SERVER_URL` is unset, `DOMAIN` and `PORT`
can provide a server candidate. `DICT_TOKEN` supplies a token; `TOKEN` is the
fallback when `DICT_TOKEN` is unset. These environment values are not saved
to `cli.yml`. With `--lang auto`, the client checks `LC_ALL` before `LANG`.

When paging is enabled, the client uses `PAGER` when it is set and non-empty,
then falls back to `less` or `more`. It runs the pager without a shell. When
the selected pager is `less` and `LESS` is unset, the client supplies
`LESS=FRX`; an existing `LESS` value is preserved. Paging applies only to
eligible terminal output and is skipped for JSON, streams, prompts, and the
TUI.

The client also provides an interactive terminal interface when launched
without a command in an interactive terminal. Set `display.mode` to `tui` to
require it, or `auto` to use it when available. It does not silently enter a
terminal interface when standard input or output is not a terminal.

## Updates and credentials

The client can check and apply supported releases using its update options.
Downloads are checked against the published SHA-256 checksum before the
binary is replaced. A token is stored only when the server validates it; do
not put tokens in shell history or shared command output.

See `dict-cli --help` for command and flag details for the installed version.

## Client state reset

While `SPEC.md` enables the project reset, a client with a missing or stale
`app.spec_version` record resets its user-scoped configuration, profiles,
tokens, data, cache, and logs before doing work. It keeps the `ssl/`, `tor/`,
and `i2p/` directories and the CLI audit log. Shared server configuration and
server log entries are left alone. The client does not migrate or back up
settings; after a reset, configure its server connection and credentials again.
