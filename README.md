# dict

`dict` is a self-hosted dictionary and lexical reference server written in Go.
It provides an RFC 2229 DICT listener on TCP 2628, a server-rendered browser
interface, a versioned JSON API, and a query-only GraphQL API. The UI supports
English, Spanish, French, Arabic, German, and Italian, with dark, light, and
system-matched themes. Compatible clients can identify the server through
`GET /api/autodiscover`. Arabic pages use
right-to-left direction. Outside an application container, the HTTP listener
selects and persists an unused port in the 64000–64999 range; in an application
container it listens on port 80. It can be configured independently from the
DICT listener.
Previously visited public browser pages remain available during network loss or
brief service interruptions when a cached copy exists; otherwise the interface
shows a localized recovery page.

Bundled sources are intended to remain unchanged and read-only. Each source is
included only after its exact file, provenance, redistribution terms, and
required notices have been reviewed. Source data keeps its own license; the
project's MIT license applies to project code.

## Project status

The embedded corpus contains 322 individually reviewed FreeDict dictionaries
covering 52 languages: Afrikaans, Arabic, Asturian, Bulgarian, Breton, Catalan,
Central Kurdish, Czech, Welsh, Danish, German, Greek, English, Esperanto,
Spanish, Estonian, Finnish, French, Irish, Scottish Gaelic, Hindi, Croatian,
Hungarian, Indonesian, Icelandic, Italian, Japanese, Khasi, Northern Kurdish,
Kurdish, Latin, Lithuanian, Malagasy, Macedonian, Norwegian Bokmål, Dutch,
Norwegian Nynorsk, Norwegian, Occitan, Polish, Portuguese, Romany, Russian,
Sanskrit, Slovak, Slovenian, Serbian, Swedish, Swahili, Turkish, Wolof, and
Chinese. Each source's license,
provenance, checksums, attribution, and original archive are listed in
[LICENSE.md](LICENSE.md) and `src/data/freedict/catalog.json`. The corpus is
read-only and included in the binary. Two FreeDict editions with combined GPL
and AGPL conversion histories are excluded. Additional source families remain
under review until their exact files and terms are cleared. See
[IDEA.md](IDEA.md) for product scope and source review, [PLAN.AI.md](PLAN.AI.md)
for implementation phases, and [AI.md](AI.md) for implementation requirements.

## Requirements

- Go version specified by `AI.md`
- Docker for the maintained Go toolchain and container builds

## Development

Run the project targets from the repository root:

```sh
make help
make build
make test
```

Builds and tests run in the Go toolchain container as required by `AI.md`.
Generated binaries and test output are written outside the source tree.

## Configuration

The server reads `server.yml`, optional ordered `server.d/` drop-ins, and
`secrets.yml` from its configuration directory. See the
[configuration guide](docs/configuration.md) for precedence, first-run
environment values, permissions, and the settings currently implemented.
The guide also covers the database/cache environment variables, symlinked
configuration paths, and terminal output policy.
On first run, `server.token` is generated into `secrets.yml` and shown once as
`token: … (shown once)` inside every startup banner layout; malformed
configured tokens are preserved and fail operator authentication closed.
Interactive server starts print a responsive, localized banner; redirected
output remains plain text.
The HTTP listener accepts the `LISTEN` and `PORT` environment overrides;
configure the DICT listener with `--dict-address`, `--dict-port`, or the
`dictd.address` and `dictd.port` settings.

## HTTP API

`GET /api/v1/homepage` returns the localized homepage title, description,
badge, lead component, actions, stats, and section data used by `/`. Other
read-only lookup routes are listed in [IDEA.md](IDEA.md#api-routes) and the live
OpenAPI document at
`/api/v1/server/swagger`. The `/api/v1/server/about`, `/help`, `/privacy`,
`/terms`, and `/contact` routes return the localized content used by their
matching pages; GraphQL exposes them as `aboutPage`, `helpPage`, `privacyPage`,
`termsPage`, and `contactPage`.

MCP Streamable HTTP is available at `/api/v1/server/mcp`, `/api/mcp`, and
`/mcp`. It requires the server Bearer token and exposes eligible read-only API
operations through `tools/list` and `tools/call`. `/server/help/mcp` documents
the connection headers and lists the live tools; its JSON mirror is
`/api/v1/server/help/mcp`.
GraphQL exposes the same connection data as `mcpHelp`.

## License

Project code is licensed under the MIT License. Bundled reference data and
third-party dependencies retain their respective licenses and notices, listed
in [LICENSE.md](LICENSE.md).
