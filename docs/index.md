# dict documentation

`dict` is a self-hosted lexical reference service. It serves bundled,
read-only dictionaries through a browser, an RFC 2229 DICT listener, a JSON
API, GraphQL, and the `dict-cli` command-line client. Lookups do not depend on
an external dictionary service.

## Quick start

```sh
mkdir -p dict-deployment
cd dict-deployment
curl -q -LSsf -o docker-compose.yml \
  https://raw.githubusercontent.com/apimgr/dict/main/docker/docker-compose.yml
docker compose up -d
```

The Compose deployment publishes HTTP on `172.17.0.1:64580` and the DICT
protocol on port `2628` by default. See the [installation guide](installation.md)
before exposing either listener beyond the host.

## Features

- Search embedded, read-only dictionaries in the browser or with `dict-cli`.
- Query the versioned JSON and query-only GraphQL APIs, or connect with an
  RFC 2229 DICT client.
- Inspect each source's provenance, license, attribution, and original archive.
- Use the public MCP integration with an owner or operator Bearer token.

## Start here

- [Install the server](installation.md) with Docker Compose or a release
  binary.
- [Configure the service](configuration.md), its listeners, storage, security,
  and optional integrations.
- [Use the API](api.md) from an application or automation.
- [Use the command-line client](cli.md) for dictionary and entry searches.
- Review the [security model](security.md) before exposing a deployment.
- [Integrate with DICT, HTTP, GraphQL, and MCP](integrations.md).
- [Contribute](development.md) or [translate the interface](translating.md).

## Use the browser

The public browser interface works without an account. Start at `/` to search
the bundled reference collection. `/search` shows matching definitions,
`/dictionaries` browses sources by language and content type, and `/entry`
opens an entry with its source attribution. Each source page at
`/dictionaries/{database}/source` explains provenance and licensing and links
to the original archive.

Other public pages include About, Help, Privacy, Terms, and the report-only
Contact form. `/server/preferences` stores guest display, language,
and consent choices; its token and sync pages are public but token-management
actions require a valid owner credential. The theme control switches among
dark, light, and automatic modes. A configured `server.base_path` prefixes these
routes.

After a public page has loaded once, its eligible page and static assets can be
used offline. Private pages and pages with their own forms are not cached. If a
reachable server does not answer a navigation within the worker's 8-second
budget, the page offers translated links to return or retry the requested URL.

The source collection is embedded in the server and remains unchanged and
read-only. Per-source provenance, licenses, and attribution are in the
repository's [LICENSE.md](https://github.com/apimgr/dict/blob/main/LICENSE.md),
[FreeDict catalog](https://github.com/apimgr/dict/blob/main/src/data/freedict/catalog.json),
the [Apertium catalog](https://github.com/apimgr/dict/blob/main/src/data/apertium/catalog.json),
and the [Open English WordNet catalog](https://github.com/apimgr/dict/blob/main/src/data/oewn/catalog.json).

## Documentation

- [Installation](installation.md) — deploy the server or client.
- [Configuration](configuration.md) — files, precedence, and settings.
- [API reference](api.md) — HTTP, GraphQL, and MCP interfaces.
- [CLI reference](cli.md) — server maintenance and client commands.
- [Security](security.md) — authentication, reporting, and public endpoints.
- [Integrations](integrations.md) — discovery and protocol integrations.
- [Development](development.md) — build and contribution workflow.
- [Translation](translating.md) — locale format and review requirements.

## Links

- [Repository](https://github.com/apimgr/dict)
- API documentation route: `/server/docs/swagger` (available on a running
  deployment).
- GraphiQL route: `/server/docs/graphql` (available on a running deployment).

These routes are shown without links because the documentation site is hosted
separately from each running server.

## License

Project source is MIT licensed. Binaries are GPL-3.0-or-later. Bundled data
and dependencies retain their own licenses and notices; see
[LICENSE.md](https://github.com/apimgr/dict/blob/main/LICENSE.md).
