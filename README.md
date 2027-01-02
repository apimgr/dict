# dict

[![Security](https://github.com/apimgr/dict/actions/workflows/security.yml/badge.svg)](https://github.com/apimgr/dict/actions/workflows/security.yml)
[![CI](https://github.com/apimgr/dict/actions/workflows/ci.yml/badge.svg)](https://github.com/apimgr/dict/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/apimgr/dict)](https://github.com/apimgr/dict/releases)
[![License](https://img.shields.io/badge/license-MIT%20source%20%7C%20GPL--3.0%20binaries-blue.svg)](LICENSE.md)
[![Docs](https://img.shields.io/badge/docs-repository-blue)](https://github.com/apimgr/dict/tree/main/docs)

## About

`dict` is a self-hosted dictionary and lexical reference server written in Go.
It provides an RFC 2229 DICT listener, a browser interface, a versioned JSON
API, a query-only GraphQL API, and a companion command-line client. Dictionary
sources are embedded in the server binary so lookups work without an external
service or separately installed database files.

## Features

- Read-only lexical lookups over DICT, HTTP, JSON, GraphQL, and the CLI.
- Browser interface translated into English, Spanish, French, Arabic, German,
  and Italian, with right-to-left Arabic layout and dark, light, and automatic
  themes.
- Offline browser recovery for previously cached public pages.
- An embedded corpus of 322 reviewed FreeDict dictionaries covering 52
  languages, Apertium Arabic, English, French, Portuguese, and Spanish
  morphological lexicons, and Open English WordNet 2026 definitions and
  synonym sets. Source files
  remain unchanged and read-only; their licenses and attribution are documented in
  [LICENSE.md](LICENSE.md).
- Operator-configurable HTTP and DICT listeners, database, cache, and security
  settings.

## Production

### Docker Compose

Run from a dedicated deployment directory. The Compose file publishes HTTP on
`172.17.0.1:64580` and DICT on port `2628` by default.

```sh
mkdir -p dict-deployment
cd dict-deployment
curl -q -LSsf -o docker-compose.yml \
  https://raw.githubusercontent.com/apimgr/dict/main/docker/docker-compose.yml
docker compose up -d
```

Configuration and data are persisted under `./volumes/config` and
`./volumes/data`. See [docs/configuration.md](docs/configuration.md) before
changing deployment settings.

## Client

The companion client is built as `dict-cli`. With the default Docker Compose
port mapping, list the dictionaries and look up a term with:

```sh
dict-cli --server http://172.17.0.1:64580 dictionaries
dict-cli --server http://172.17.0.1:64580 define hello
```

Use `dict-cli --help` for the complete command and option list. If the
deployment uses different published ports or a reverse proxy, pass that
instance's reachable URL with `--server`.

## Configuration

The server reads `server.yml`, ordered `server.d/` drop-ins, and `secrets.yml`
from its configuration directory. On first run it creates an operator token in
`secrets.yml` and displays the token once in the startup banner. Malformed
configured tokens are preserved and fail operator authentication closed.

The HTTP listener accepts the `LISTEN` and `PORT` environment overrides. Set
the DICT listener with `DICT_PORT`, `--dict-address`, `--dict-port`, or
`dictd.address` and `dictd.port`; the flag takes precedence over the
environment variable. The full implemented settings and precedence rules are
in the [configuration guide](docs/configuration.md).

Duration and size units are case-insensitive. A bare number uses the unit
documented for its setting; `m` means minutes and `mo` means months.

This build enables the reset override recorded in `SPEC.md`, with effective
cutoff `202701010828` UTC. An existing database holding application tables, or
an existing node, is reset when its version record is missing or older than
the cutoff. A first run records the later of the `AI.md` title version and the
reached cutoff. The database reset clears application contents and cache keys; a
node reset also clears application-owned configuration, data, cache, log, and
backup paths. The configuration keeps only database and cache connection settings;
operators must configure all other settings again. A current SQLite database,
TLS files, Tor and I2P data, and the audit log are kept. Reset has no
confirmation prompt or backup to restore. A first-start configuration with no
prior application database state or other node data is kept.

## API

`GET /api/v1/homepage` returns the localized homepage data used by `/`. Public
lookup routes include `/api/v1/dictionaries`, `/api/v1/definitions`,
`/api/v1/matches`, `/api/v1/entries`, and `/api/v1/sources?source={key}`.
Source records return provenance and licensing metadata; archives are
available at `/api/v1/sources/{source}/archive`. Server content routes expose the
localized About, Help, Privacy, Terms, and contact-form data. The OpenAPI
interface is available at `/server/docs/swagger`, and GraphQL is available at
`/api/v1/server/graphql` with the `/api/graphql` alias.

MCP Streamable HTTP is available at `/api/v1/server/mcp`, `/api/mcp`, and
`/mcp`. It requires a valid REST Bearer token (owner primary, linked, or
operator) and exposes the eligible API operations through `tools/list` and
`tools/call`. Use a named linked token for an integration; its scope limits
the tools available to it.
`/api/v1/server/help/mcp` documents its connection requirements.

## Other

The source catalog and project scope are documented in [IDEA.md](IDEA.md).
Source provenance, checksums, licenses, and original archives are listed in
[src/data/freedict/catalog.json](src/data/freedict/catalog.json),
[src/data/apertium/catalog.json](src/data/apertium/catalog.json),
[src/data/oewn/catalog.json](src/data/oewn/catalog.json), and
[LICENSE.md](LICENSE.md). Source families are added only after their exact
files and redistribution terms have been reviewed.

## Development

Go commands run in the maintained Docker toolchain. From the repository root:

```sh
make help
make build
make test
```

Builds and test output are written outside the checkout. Docker is required for
the project toolchain and container builds. Translation contributors can use
the [translation guide](docs/translating.md).

## Disclaimer

This software and its bundled reference data are provided "as is" without
warranty of any kind. Evaluate the software and each source's terms before
production use.

- **No warranty:** The project authors do not guarantee uninterrupted,
  error-free, or vulnerability-free operation.
- **Source terms:** Dictionary contents remain subject to the license and
  attribution requirements of each upstream source.
- **No professional advice:** Search results and reference content are not
  legal, medical, financial, or other professional advice.
- **Operational responsibility:** Operators are responsible for deployment
  security, backups, and compliance with the applicable source licenses.

By using the software, you acknowledge these limitations.

## License

Project code is licensed under the MIT License. Bundled reference data and
third-party dependencies retain their respective licenses and notices, listed
in [LICENSE.md](LICENSE.md).
