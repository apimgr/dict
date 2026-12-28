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

The source collection is embedded in the server and remains unchanged and
read-only. Per-source provenance, licenses, and attribution are in the
repository's [LICENSE.md](https://github.com/apimgr/dict/blob/main/LICENSE.md)
and [source catalog](https://github.com/apimgr/dict/blob/main/src/data/freedict/catalog.json).
