# dict documentation

`dict` is a self-hosted lexical reference service. It serves bundled,
read-only dictionaries through a browser, an RFC 2229 DICT listener, a JSON
API, GraphQL, and the `dict-cli` command-line client. Lookups do not depend on
an external dictionary service.

## Start here

- [Install the server](installation.md) with Docker Compose or a release
  binary.
- [Configure the service](configuration.md), its listeners, storage, security,
  and optional integrations.
- [Use the API](api.md) from an application or automation.
- [Use the command-line client](cli.md) for dictionary and entry searches.
- Review the [security model](security.md) before exposing a deployment.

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
dark, light, and automatic modes. A configured `server.baseurl` prefixes these
routes.

The source collection is embedded in the server and remains unchanged and
read-only. Per-source provenance, licenses, and attribution are in the
repository's [LICENSE.md](https://github.com/apimgr/dict/blob/main/LICENSE.md),
[FreeDict catalog](https://github.com/apimgr/dict/blob/main/src/data/freedict/catalog.json),
the [Apertium catalog](https://github.com/apimgr/dict/blob/main/src/data/apertium/catalog.json),
and the [Open English WordNet catalog](https://github.com/apimgr/dict/blob/main/src/data/oewn/catalog.json).
