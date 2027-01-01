# Integrations

`dict` exposes public lexical data through standard HTTP and DICT interfaces.
It does not require a remote dictionary, translation, or thesaurus provider.

## HTTP and JSON

Use the versioned JSON API under `/api/v1`; discovery is available at
`/api/autodiscover`. See the [API reference](api.md) for routes, query
parameters, response formats, and content negotiation. OpenAPI is available
at `/api/v1/server/swagger` and `/server/docs/swagger`.

## DICT protocol

The TCP listener implements RFC 2229 for native DICT clients. The `dict` and
`all` virtual databases are available alongside the bundled physical source
databases. `SHOW DB`, `SHOW SERVER`, `HELP`, `DEFINE`, and `MATCH` expose the
supported protocol behavior. Configure the listener address and port with
`dictd.enabled`, `dictd.address` and `dictd.port` or the corresponding server
flags. The DICT listener is enabled by default because it is a core interface;
changing its enabled state requires a restart.

## GraphQL and MCP

GraphQL is a query-only endpoint at `/api/v1/server/graphql`, with an
interactive page at `/server/docs/graphql`. MCP Streamable HTTP is available
at `/api/v1/server/mcp` and its `/api/mcp` and `/mcp` aliases. MCP requires the
same valid Bearer credentials as the REST API: an owner primary or linked
token, or the operator token. Use a named linked token for a client; its scope
determines which eligible tools are exposed. A `read` token can invoke only
read-only tools.

## Feeds and overlay addresses

`/robots.txt` publishes the configured crawl allow and deny rules and an
absolute `Sitemap:` URL resolved for each request. `/sitemap.xml` is always
available and lists public HTML pages that those same rules allow; it omits
API, private, contact, feed, and file routes. If the page count exceeds the
configured limit, it serves an index that links to `/sitemap-{n}.xml` child
files. Sitemap URLs use the accepted request host and scheme.

The public Atom and RSS feeds are `/feed.xml` and `/rss.xml`. This corpus has
no public per-entry permalink and creation timestamp, so both feeds are valid
but empty; the service does not invent entry history. The configured feed
title and item limit are described in the [configuration guide](configuration.md).
Both feeds support `GET`, `HEAD`, ETags, `Last-Modified`, and conditional
`304 Not Modified` responses. Their absolute self URLs are resolved per
request.

When enabled and healthy, the server can expose an app-managed Tor onion
service or I2P eepsite. Their addresses are included in public discovery only
when the corresponding `tor.publish_address` or `i2p.publish_address` setting is enabled. Tor
and I2P status and configuration are described in the
[configuration guide](configuration.md).

## Other integrations

The project does not currently provide OAuth/OIDC, federation, public
webhooks, or native application association files. Contact, abuse, DMCA,
privacy, and security report handling is available through the contact form,
not as a general support or inquiry service.
