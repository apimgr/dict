# Command-line client

`dict-cli` is the companion client for the running server. It can discover a
server, list available dictionaries, search definitions and matches, and
retrieve a selected entry. The client does not include or modify corpus data.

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
| `--lang CODE` | Select the interface language; `auto` follows the locale environment. |
| `--color auto\|on\|off` | Set terminal color behavior; `NO_COLOR` disables it. |
| `--debug` | Enable diagnostic output. |
| `--update check\|yes` | Report an available update or install it for this run. |
| `--shell completions [SHELL]`, `--shell init [SHELL]` | Print shell completions or an eval-ready wrapper. |
| `--help`, `--version` | Show usage or build metadata without contacting a server. |

`DICT_OUTPUT_COLOR` and `DICT_OUTPUT_EMOJI` override their `cli.yml` settings
when set. Color and emoji output follows the shared TTY, `TERM`, and
`NO_COLOR` policy. The configuration guide covers the other client settings.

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
