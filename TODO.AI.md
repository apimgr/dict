# Implementation Tasks

Tasks follow `PLAN.AI.md` dependency order. Completed source catalog, core
lookup, HTTP/DICT listener baseline, initial web pages, source attributions,
and the first test/lint/build gates are not listed as unfinished work.

## 1. Complete product and protocol contracts

- [ ] Audit every `IDEA.md` route against `AI.md`; complete missing routes,
  request/response schemas, localized errors, and OpenAPI/GraphQL parity. The
  `### Page routes` table now uses the required method, auth, purpose, form-field,
  and paired-API columns; it lists the lexical pages and form actions and no
  longer misstates the template-owned preferences POST contract. Tests now
  validate every declared page/action and paired API route against the router,
  and every declared API route against the router and OpenAPI. The complete
  AI.md methoded-table parser now validates optional paths and method lists and
  rejects `{base}` paths because this API template defines no Scoped Agents
  inventory. Registered API
  routes are now checked in reverse against `IDEA.md` and the AI.md methoded
  inventory. Registered page and form-action routes now receive the same
  reverse check against both inventories; static assets, generated discovery
  text, tracking JavaScript, service-worker and manifest routes remain covered
  by their specific AI.md contracts and dedicated conformance tests.
  The AI.md forward-parity test now checks template routes against the runtime
  registry and validates `ALL` prefixes with an absolute-path fixture.
  Registered generated `.txt` aliases under `ALL` prefixes are accepted when
  their source route is inventoried, except the explicitly inventoried
  healthz.txt route. Security PGP fallback and announcement dismissal are
  registered. Preference sync now has stateless cookie export/import, code
  decoding, consent-gated writes, and API mirror routes. Preference saves now
  use the spec's root redirect default, carry a validated destination into the
  Save and Cancel controls, and reject save/import loops with the configured
  base path. Sync POST bodies are bounded, and preference cookies use the
  resolved HTTPS scheme behind trusted proxies. Regression coverage now
  includes empty web submissions, additive imports, oversized codes, control
  field exclusion, CSRF rejection, bodyless no-store redirects, exact form
  counts and controls, redirect targets, and secure proxy cookies. The sync
  page has one export/import form with two non-submit copy controls and one
  Import submit; the preferences page has one Save form, a validated Cancel
  link, and a native Reset popover with one reset submit. Reset clears the
  guest preference, consent, CCPA, build, app preference, announcement and
  flash cookies while preserving credential and CSRF cookies, and sends
  `Clear-Site-Data: "storage"`. HEAD requests to both web and API
  import routes now preserve GET status and headers without applying cookies.
  Non-string JSON preference values now appear in the API `ignored` list.
  OpenAPI and the IDEA route inventory now document the optional `security_id`
  parameter on the contact descriptor, including valid-ID security mode and
  invalid-ID fallback behavior.
  The served OpenAPI POST schema now describes optional partial fields and the
  app-specific cookie-key pattern rather than requiring the GET response shape.
  `/debug/components` is now mounted
  behind operator-token authentication and renders catalog and feature
  component examples, size/state fixtures, and both themes and directions.
  Browser coverage now checks the four previews across the full declared
  viewport matrix, plus native popover and modal states. Native modal opening,
  initial focus, Tab and Shift+Tab wrapping, Escape closure, return focus, and
  backdrop dismissal are covered. The broader catalog size/state matrix remains
  open.
  Security thanks now read from the database through the public page
  and API. The report status page hashes and compares its token in constant
  time, consumes it once per UTC day, leaves it unused for HEAD, and returns
  only public triage fields. The current 48-hour `security_id` is published in
  the security.txt contact URI, its HTML page, and its JSON mirror. A valid
  security id now selects the report form in HTML/API, exposes the localized
  security fields and conditional descriptors, and the confirm step persists
  encrypted body/contact data and returns the tracking id. The response text
  is localized in all six supported locales. HTML inputs carry the
  conditional-required and conditional-length rules from those descriptors,
  and the shared browser script applies them on controller/input changes.
  Invalid ids now produce a privacy-safe `security.security_id_invalid` event
  in both the audit log and `security.log`, with requester IP/user-agent and
  an eight-character SHA-256 prefix; the raw id is excluded.
  The database now has a validated insert operation for report metadata and
  encrypted body/contact payloads; AES ciphertext length, PGP armor, tracking
  IDs, severity, credit fields and token hashes are checked before insertion.
  Server-side report preparation validates required report content and
  agreement, encrypts contact data with AES-256-GCM, derives the validated
  window, and creates a random tracking id and one-time status token whose hash
  is stored. A valid project public key encrypts report bodies with OpenPGP;
  AES-256-GCM is the fallback. The key route serves only validated public
  material, and a malformed configured key fails closed. Pasted researcher
  keys and HTTPS key URLs are validated; private, loopback and other non-public
  URL destinations are rejected, and supplied researcher keys encrypt the
  content-free acknowledgment. Security notifications now use a
  standards-shaped PGP/MIME message when a project PGP key is available;
  project-key lifecycle management remains unfinished. `security update` now
  sends localized, content-free status/CVE notices from encrypted contact data
  when SMTP is available, and encrypts the notice to a supplied researcher
  key. Comment-only updates do not send notices. Webhook summary delivery
  remains unfinished. The daily security cleanup task purges expired closed
  reports and audit mirror rows and removes a retired PGP private key after 30
  days. A dedicated
  security logger now supports fail2ban, RFC 5424 syslog, CEF, JSON and text,
  with the shared rotation, retention and compression settings. Request
  security events plus report received, exported and updated events are sent
  to `security.log` as well as their audit records. Authenticated
  `security list`, `show`, and `export` now
  use metadata-only reads, keep export bytes encrypted, create new files with
  mode `0600`, and refuse to overwrite existing files. `security update` now
  validates forward-only status changes, comment/date/severity/CVE fields,
  creates the hall-of-fame row transactionally on disclosure, and logs only
  tracking id and status metadata. Researcher notifications carry only the
  tracking id, status and assigned CVE; they read no report body and are
  skipped when SMTP or contact data is unavailable.
  The Tor process manager now generates a private torrc, uses an automatic
  loopback control port, reserves a dedicated PROXY backend, authenticates and
  waits for bootstrap asynchronously, and exposes the backend to the app with
  per-circuit context for audit and rate-limit identity. Internal status,
  validation, restart, regeneration, vanity start/stop/apply, and key-import
  routes now require loopback plus the operator token and stay out of public
  discovery. Runtime key replacement rolls back on failed startup; vanity keys
  are generated in-process, validated, and stored in private atomic candidate
  directories. The maintenance CLI now sends these operations to the internal
  server endpoints and supports offline status/config validation. Remaining Tor
  work includes complete operator confirmation and exit-code localization,
  PID-based server discovery and internal-only loopback binding, persistence of
  vanity progress metadata across server restarts, and lifecycle tests against
  a real Tor process. Tor health reports the fixed four-state contract
  and hides the hostname unless `tor.expose` is enabled.
  The
  operator-provisioned CLI binary route and discovery metadata
  are implemented, including optional bearer auth and the download audit event.
  CLI discovery parsing, release-format validation, stable/beta/devel version
  comparison, minimum-version comparison, and `update.auto` configuration are
  implemented with focused tests. Normal startup now checks the published CLI,
  enforces a valid minimum, prompts interactive users, honors non-interactive
  `update.auto`, and implements `--update check|yes` with HTTPS download,
  SHA-256 verification, same-directory replacement, and re-exec. The client
  test package passes and all eight release targets cross-compile. The three
  CLI update audit events now write audit-format lines to `cli.log` and stderr;
  update messages are localized in all six supported locales. Runtime
  verification of Windows replacement and CLI log rotation remain unfinished.
  The template route inventory now filters the optional `/healthz` alias by
  `healthz.root.enabled`, filters metrics routes by `metrics.enabled`, and
  filters root metrics aliases by `metrics.root.enabled`. Regression coverage
  checks the disabled, enabled, and root-alias-disabled mount states; other
  debug-only routes now appear in the active registry only when debug is
  enabled, and route inventory coverage checks debug-off and debug-on states.
  Other optional feature mount conditions may still need matching inventory
  filters.
  about, help, privacy, terms, and contact pages share localized data through
  matching REST routes and route-derived GraphQL fields. The DPO HTML and JSON
  endpoints now apply the configured name and email fallback chain, include
  request-resolved privacy URLs, and expose the DPO read through GraphQL.
  Security overview, policy, and acknowledgments reads now have typed GraphQL
  fields matching their OpenAPI operations; request-host-dependent fields use
  private no-store caching, and a regression test covers the request-resolved
  security data. Remaining route/schema parity is still open.
  Homepage has its
  required REST schema and GraphQL field. GraphQL errors carry canonical codes
  and statuses. Dictionary REST, GraphQL, and OpenAPI share an allowlisted
  provenance model that excludes embedded file paths and checksum internals.
  RFC 2229 `STATUS` now counts the `dict` and `all` virtual databases alongside
  physical sources, matching the entries returned by `SHOW DB`; wire-response
  coverage checks the count with a physical source present. Empty-catalog
  `SHOW DB` coverage also confirms both virtual databases remain available.
  RFC 2229 `HELP` and `SHOW SERVER` now both disclose the supported commands,
  matching strategies, project identity, and HTTP about-page pointer.
  Autodiscovery, the versioned API root, the unversioned health alias, the
  plain-text health route, GraphQL at the canonical versioned path with only
  its documented unversioned alias, OpenAPI aliases, and canonical archive
  errors are documented.
  The machine-only `/api/v1/server/auth/check` now checks operator and owner
  bearer credentials without updating token-use timestamps or returning the
  credential; the route is strict-rate-limited and has handler coverage.
  MCP Streamable HTTP, bearer gating for operator, primary-owner, and linked
  owner tokens, OpenAPI-derived read tools, aliases, and help routes are
  implemented. Route-aware CORS now supports wildcard,
  disabled, explicit, DOMAIN, and trusted-proxy-learned origins, route-derived
  preflight methods, the specified browser headers and credentials behavior,
  and validated policy, proxy, and sampling settings. CSP `connect-src` now
  includes configured DOMAIN origins and validated trusted-proxy learned
  origins on the shared response policy, health page, and API documentation.
  CSP resource directives now follow AI.md's baseline, with conditional
  `upgrade-insecure-requests` for TLS and trusted HTTPS proxy requests. The
  MCP own-origin check matches configured public HTTPS origins, direct listener
  scheme and port, exact trusted-proxy learned origins, inferred wildcard
  scheme and port, node identity only when `DOMAIN` is empty, and explicit CORS
  origins; it never accepts request Host as proof of ownership. Autodiscovery
  and llms.txt reject untrusted request Host values and permit configured,
  learned, or node-identity hosts only. The shared URL resolver now builds request-aware
  and startup URLs, validates trusted-proxy host/proto/port/prefix data, strips
  default ports, and feeds OpenAPI, MCP help, llms.txt, and the startup banner.
  Configured base-path dispatch updates on configuration reload and the page
  shell, health, Swagger, GraphiQL, forms, assets, discovery URLs, and service
  worker use the resolved prefix. DOMAIN entries now normalize and deduplicate
  before runtime use. Trusted-proxy learning skips multiple explicit DOMAIN
  entries and, for one configured domain, learns only subdomains after the
  sample threshold. Public-suffix-aware wildcard inference now applies to
  configured and trusted-proxy-learned hosts for own-host URL resolution and
  MCP own-origin checks; inferred wildcards remain excluded from CORS.
  Production and development `DOMAIN` FQDN validation now follows the public
  suffix and dev-only TLD rules. Own-origin checks for any future WebSocket
  routes and Tor/I2P origin coverage remain unfinished.
  Configurable CSP directives,
  enabled and report-only modes, CSP report routing, and the Reporting-Endpoints,
  Report-To, and NEL headers are now wired to the configured base URL and
  trusted request resolver. NEL sampling and policy settings apply at runtime.
  Development mode now forces CSP report-only even when configuration requests
  enforcement. Browser-report endpoints have a separate per-IP in-process
  token bucket; shared cache storage and cross-instance coordination are not
  implemented. The general read, write, health, and global-burst rate limiter
  is wired into the HTTP middleware. Counters restore from SQLite at startup
  and flush every 30 seconds and on shutdown. Shared Redis/Valkey counters now
  enforce the general read, write, health, global, and failed-authentication
  limits; browser-report buckets remain local. Selected strict-operation routes
  use the shared backend, but complete AI.md route coverage is unfinished.
  Strict limits now cover primary issue/revoke, browser restore,
  primary and linked reveal/rotate, and their web form routes. A rule-named
  regression test enumerates these routes and checks ordinary writes stay in
  the write class. Route
  authorization beyond token management and audit middleware remain
  incomplete. Client IP resolution trusts AI.md's implicit loopback, private,
  link-local, and configured-listener subnet ranges plus explicitly configured
  proxies. It follows the configured pinned header or AI.md's auto header
  order, walks X-Forwarded-For and RFC 7239 Forwarded chains from the nearest
  hop, and normalizes addresses with netip (including IPv4-mapped IPv6, ports,
  brackets, and zones). Proxy trust and client resolution share this code
  across URL/CORS, reporting, and rate limiting. Required client-IP vectors
  now pass; shared external-cache enforcement is implemented for ordinary and
  failed-authentication limits, while scheduled/shared retention remains
  unfinished. The general limiter prunes stale counters only when its map
  exceeds 100,000 entries, and the report limiter prunes only when its map
  reaches 10,000 entries.
  Health now returns
  ordered project/build/runtime metadata,
  status, feature and data-check shapes, live process-local request counters,
  compact uptime, localized HTML/text/JSON/GraphQL output, formatted frontend
  check/stat sections, and the 30-second refresh countdown with pause control.
  Health negotiation now follows AI.md's exact explicit-media-type priority,
  including q=0 and quality-order edge cases, and applies the documented
  browser, CLI, text-browser, and HTTP-tool fallbacks. Ordinary JSON API routes
  now share text negotiation, generated `.txt` aliases, and an ordered JSON text
  serializer; GraphQL and MCP stay protocol-native and binary archives reject
  `.txt`. A validated `Route` registry now mounts standard and debug routes,
  generates eligible `.txt` API aliases, supplies llms.txt endpoint inventory,
  and provides method/message/primary metadata to text negotiation. Trailing
  slash paths now redirect with 301 and stay out of the route inventory and
  OpenAPI. Autodiscovery and the versioned API root, both JSON health routes,
  dictionary list/definition/match/entry routes, homepage, and localized
  about/help/privacy/terms/contact and MCP-help APIs now declare typed
  request and response models in the registry; their JSON OpenAPI
  query/response schemas derive from those models. Binary archive media type
  and response schema also derive from its route declaration. Other route
  models and primary-value declarations are not yet owned by route definitions,
  and the full OpenAPI inventory is not generated from the registry.
  Both required llms.txt aliases now serve a sorted endpoint inventory from
  the route registry, capabilities, MCP Bearer requirements, and configured public
  and security contacts. `web.llms.include_endpoints`, `include_schemas`, and
  validated `custom_sections` control output; custom HTML is escaped, unsafe
  links are removed, and HTTPS and relative links remain. Schema details still
  come from OpenAPI; OpenAPI route metadata has registry parity coverage but
  OpenAPI schemas and filtering are not yet generated from route definitions.
  The optional `/healthz` alias now follows
  `healthz.root.enabled` (default false). Remaining health work includes
  live cache reload. Hourly request buckets
  are filtered against the rolling 24-hour window when a health snapshot is
  built, so no separate rolling-window refresh task is needed. Memory, Redis,
  and Valkey clients now initialize from the
  connection and TLS settings. Cache configuration now uses the AI.md
  `cache.*`, `db.*`, and `notify.*` keys and translates legacy
  `server.cache.*`, `server.database.*`, and current SMTP/toast
  `server.notifications.*` settings during load, including legacy webhook
  secrets, with canonical values taking precedence. Legacy application secrets
  are imported transactionally into `app_secrets` before source-file removal;
  regular config files are backed up and rewritten, while read-only symlink
  targets are translated in memory without modification. Remote SQL driver
  connectors are present; end-to-end behavior and the six-driver compatibility
  matrix remain under verification. Notification defaults now include
  the AI.md per-event switches, database and disk thresholds/repeat intervals,
  email reply-to, and toast position; the template and delivery behavior is
  still unfinished. Cache entries written without an explicit TTL now expire
  using configured `cache.ttl` (default one hour). Owner-token lookups now use
  the shared cache with SHA-256 token-hash keys, expiry checks, token-level
  pre-mutation barriers, owner-level barriers for merge/revoke, and invalidation
  across rotation, expiry/name changes, revocation, owner merge, and idle purge.
  Linked-token creation checks owner barriers before and within its write
  transaction; cache reads and writes check the owner barrier carried by the
  cached or loaded token. Cache misses, malformed values, and backend
  errors fall back to the database. Live cache reload remains unfinished. Cache health probes
  run every 30 seconds and
  outages report degraded status without exposing backend details. Ordinary
  request rate limits now use atomic Redis/Valkey weighted-window updates, and
  a cache outage switches them to SQLite-seeded local counters while exposing
  `features.cache.fallback` and degraded health. The fallback stays local until
  restart to avoid resuming against stale shared counters. Failed-authentication
  counters also use the atomic shared backend. Public API GET and HEAD responses
  now cache for 30 seconds by method, path, sorted query, negotiated format,
  and language; authorization, owner/session cookies, binary and protocol
  routes, errors, and private/no-store responses are excluded. Cache recovery
  without restart remains unfinished. The
  data-volume check now creates/removes a private
  probe file, checks available space against 64 MiB, refreshes every 30 seconds,
  and exposes only cached status. Request totals and hourly 24-hour buckets
  restore from SQLite and flush every 30 seconds and on shutdown. Database
  health queries both SQLite handles every 30 seconds with per-query deadlines
  and serves the cached public status without probing from requests.
  Maintenance state now publishes retry progress; restart-required config
  changes are compared with startup settings and reported with safe translated
  reason groups in JSON, GraphQL, API text, frontend text, and HTML. Graceful
  shutdown has health status precedence. Browser-level coverage for refresh and
  pause behavior remains unfinished.
  Server-wide Request ID handling now validates UUID v4 IDs from
  `X-Request-ID`, `X-Correlation-ID`, or `X-Trace-ID` in priority order,
  generates a secure UUID v4 when absent or invalid, and returns it on every
  response. GET routes now answer HEAD with matching status and representation
  headers while suppressing the body and cookies. Request/response and error
  parity across the route inventory remains open. The shared API error writer
  now maps all standard HTTP error statuses to canonical codes and marks
  required-term, entry, and matching validation errors as `VALIDATION_FAILED`.
  Router-level unknown API paths and unsupported API methods now use localized
  canonical error envelopes; method errors include the route's `Allow` methods
  and include `HEAD` wherever `GET` is supported. OpenAPI's canonical error
  schema now declares the complete standard error-code set and is covered by a
  parity assertion. Every generated OpenAPI HTTP operation now documents
  canonical `405` method errors and `500` server errors unless it already has
  an explicit response definition, with test coverage across the route
  inventory. The four lexical list endpoints now use the AI.md pagination
  contract (`page`, `limit`, `total`, `pages`), enforce its defaults and
  bounds, localize invalid-parameter errors, and declare the same contract in
  OpenAPI with runtime and schema coverage. Lexical lists now also expose
  documented per-resource `sort` fields and `order=asc|desc`, apply stable
  case-insensitive ordering before pagination, and reject unsupported sort
  requests with localized validation errors. Error parity for protocol-specific
  operations and the remaining API filtering and rate-limit contracts remains
  unfinished.

## 2. Expand the verified lexical corpus

- [ ] Continue expanding the verified lexical corpus with additional eligible
  Apertium language repositories, per-file LibreOffice/Aspell dictionaries,
  and other dictionary, thesaurus, and reference datasets. The pinned
  `apertium-eng` revision `70255f5324992ed14922a3cc6d194581cd9145e6` is
  embedded unchanged with its original source archive, GPL-3.0-or-later
  attribution, metadata, and runtime lookup support. Open English WordNet's
  pinned 2026 edition is now embedded unchanged with both CC BY 4.0 and
  Princeton WordNet notices retained in its original archive, catalog
  metadata, and runtime definition/synset lookup support. Other exact
  resources still require independent terms and notice verification before
  inclusion. The Portuguese `apertium-por` revision
  `ef7d280f1e16b4ec5727418d04e2f9f9a3e71620` is now embedded unchanged with
  its original source archive, GPL-3.0-only notice, catalog metadata, and
  Portuguese lemma lookup coverage.

## 3. Complete the mandatory server baseline

- [ ] Complete file-backed configuration per `AI.md`: validate every
  spec-defined key and secret key, finish legacy-key migration (including the
  `server.security.installation_secret*` and
  `server.security.encryption_key_previous*` import into database
  `app_secrets`), verify Windows ACL and private-path enforcement at runtime,
  apply symlink rules to every app-owned path, and
  connect source-aware writes to remaining configuration mutations. The
  operator guide's complete configuration key reference and its documented
  runtime defaults are implemented; Windows runtime verification remains
  open. Startup now enforces the private config root before a narrow early
  peek, handles pending/staged update recovery at step 7b before service-account
  and path setup, resolves and prepares data/cache/log/backup and `DATABASE_DIR`, applies
  audit group/file permissions, imports the DNS TSIG file once before system
  privilege drop, prebinds enabled privileged HTTP(S) and DICT sockets, drops
  privileges, initializes logging and PID state, and only then performs the
  complete file-backed config load. Empty-install and previous-release startup
  order coverage is present. Startup repairs the config root,
  `server.yml`,
  `secrets.yml`, `server.d/`, `yaml.d/`, and regular YAML drop-ins before the
  first config load; nested drop-in symlinks remain untouched. Dangling
  symlinked config directories are created at their targets. `Paths.Ensure`
  recursively repairs `assets/`, `security/`, `tor/`, `ssl/` and `i2p/`,
  skipping nested symlinks. Windows system mode recognizes the service
  identity and elevated administrator token, then applies protected ACLs to
  system paths; live Windows runtime verification remains open.
- [ ] Complete remaining server flags and workflows: daemon mode, first-run
  setup, and maintenance/update
  commands, including the internal updater-only `DICT_UPDATE_ATTEMPT` marker.
  Process flags and resolved paths now flow through `config.Load` and
  `config.ServerConfig`; startup and Windows service cancellation run through
  `app.Run`, and `src/main.go` is the thin process wrapper required by AI.md
  Part 28. The app lifecycle test uses a cancelable context, injected loopback
  listeners, a readiness signal, one request, and clean cancellation.
  Mode/debug precedence and aliases, directory flags and precedence,
  Unix PID creation/stale detection/identity checks/cleanup, container and
  Windows PID skips, and the health-only local HTTP status probe are implemented. PID
  enablement now uses AI.md's canonical `server.pid` key, and legacy
  `server.pidfile` values are rewritten with an exact `.bak` backup while
  preserving canonical-key precedence. The `--status` command reads the
  versioned local health API and returns an error for degraded, unhealthy, or
  unreachable health state; its exit result does not probe the DICT listener.
  Service-manager install definitions and dispatch are now present for
  systemd, OpenRC, SysVinit, runit, s6, BSD rc.d, macOS launchd, and Windows
  SCM. User installs dispatch to systemd --user, a launchd LaunchAgent, or a
  Windows Task Scheduler ONLOGON task; unsupported non-root platforms print
  localized no-user-service guidance and exit successfully. User-service
  control and removal are wired through the app. A root-owned private record
  tracks only service-created Unix accounts and groups so uninstall preserves
  pre-existing identities. Remaining work includes runtime verification
  across init systems and operating systems, plus the remaining server flags
  and workflows.
  the first-run HTTP port now selects and persists an unused 64000–64999 port
  outside application containers (port 80 inside them), including valid
  first-run `--port` and `PORT` overrides. `server.port` and `--port` now accept
  single and dual HTTP,HTTPS values; the `server.https_port` migration preserves
  a backup, HTTPS honors manual `ssl.cert`/`ssl.key` precedence and
  `ssl.min_version`, then loads host-validated certificates from the AI.md
  lookup paths. Invalid manual pairs warn and fall through to discovery. Dual
  mode redirects safely with ACME, loopback, and overlay bypasses.
  URL, banner, status, and MCP origin handling recognize both listener ports.
  Operator-set Let's Encrypt DNS credentials now move from `server.yml` and
  drop-ins into `secrets.yml`, use AES-256-GCM `enc:v1:` values at rest, and
  decrypt only in loaded settings; `DNSUPDATE_TSIG_FILE` remains a plain path
  in the operator file. Startup now constructs the configured lego DNS-01
  provider with credentials applied under a mutex and immediately restored;
  lego provider errors do not expose credential values. In-memory HTTP-01 and
  TLS-ALPN-01 provider adapters now answer only active
  challenges for matching hosts and protocol handshakes, and are composed with
  the existing HTTP and TLS listeners. For a missing/invalid certificate,
  enabled DNS-01 now creates or reuses a private persistent lego account,
  requests a certificate for the resolved host and configured extra domains,
  and saves the managed certificate/key with `0600` permissions. The
  non-skippable `ssl_renewal` task renews app-managed certificates inside the
  fixed 30-day window and refreshes the active live certificate. HTTP-01 and
  TLS-ALPN-01 issuance
  serve challenges on their bound listeners during startup and retain those
  listeners for app traffic after certificate acquisition.
  The active TLS certificate served by this process now logs the 30/14-day
  warning thresholds and sends 7/3/1-day expiry alerts, including manually
  provisioned certificates; successful renewal and dedicated renewal
  failure events follow their configured switches. The four embedded defaults
  for SSL expiry, renewal success, renewal failure, and scheduler failure use
  all six locale files. Operator template overrides are loaded on send,
  reject symlinks and invalid variables, and fall back to embedded defaults.
  Scheduled task notifications wait until retries are exhausted, use a
  per-task 24-hour repeat limit, reset after success, and suppress the generic
  scheduler event when the SSL-specific event is enabled. The
  `--maintenance email test --dry-run` command now previews every embedded
  template, validates overrides without sending, reports per-template errors,
  and exits 65 on validation failure. Three localized maintenance templates
  now notify the configured admin on entry, self-healing exhaustion, and
  recovery; recovery records `server.maintenance_exited` even when its email
  switch is off. Maintenance retry, cleanup, and notification defaults now
  match `AI.md` and accept file overrides. The embedded inventory now has
  eleven templates, including the localized `test` message. The real
  `--maintenance email test [--to ADDRESS]` path now requires operator auth,
  SMTP, and an available audit log; it sends the `[TEST]`-prefixed sample,
  records `email.test_sent`, and confirms recipient, template, and subject.
  It does not require a database. A private atomic `maintenance.json` marker preserves the
  reason, start time, retry count, and exhausted state across process restarts;
  a healthy operator restart now records recovery and clears the marker.
  State persistence, symlink rejection, both recovery causes, the exit-email
  switch, admin-only routing, and localized recovery values have unit coverage;
  an end-to-end server restart lifecycle test remains.
  Remaining email work includes the full AI.md inventory, complete preview
  sample contract, override validation on reload, and the other configured
  event delivery paths. Scheduled failures, manual runs, and enable/disable
  actions now write audit events; duplicate suppression for subsystem-specific
  backup failures remains pending with scheduled backup implementation.
  DNS-01 issuance now writes `app_secrets.dns_validated_at`; reloads clear it
  when the DNS provider, key-file path, or credential values change. RFC 2136
  BIND and certbot TSIG key-file parsing now runs during
  startup, rejects symlinks and unsupported algorithms, preserves explicit
  nameservers, imports secrets through the encrypted configuration path, and
  leaves the source file unchanged. Changed settings are written only when
  their values differ, and the durable `config.updated` audit record contains
  the changed key names and system actor without values.
  Finish PID ownership/platform status
  details, persistent migration of legacy config keys, child-process shutdown,
  and buffered log flushing. Shutdown now closes both listeners before draining,
  waits for active DICT connections within the 30-second deadline, force-closes
  HTTP connections on timeout, flushes rate counters within five seconds, closes
  the database before removing the PID file, and logs failures in order. Unix
  termination handling includes SIGTERM, SIGINT, SIGQUIT,
  Linux SIGRTMIN+3, SIGHUP ignore, and SIGUSR1/SIGUSR2 hooks; health checks
  return 503 after shutdown begins, and HTTP shutdown drains for the specified
  30-second request timeout. `server.baseurl` configuration,
  the `--baseurl` override, trusted forwarded-prefix URL generation, and
  request-time route dispatch are implemented.
- [ ] Complete security, logging, health, limits, database/cache connection
  handling, maintenance behavior, time-zone handling, and
  operator documentation required by `AI.md`. Human-readable health and footer
  timestamps now use the locale layout and server `TZ`, with UTC on onion and
  I2P hosts. Other application timestamp surfaces remain to be audited. Common HTTP middleware now
  emits the specified default frame, XSS, isolation, cross-domain, origin-agent,
  and permissions policy headers, plus HSTS for TLS and trusted HTTPS proxy
  requests. HSTS is now configured by `web.hsts.enabled`,
  `web.hsts.max_age_seconds`, `web.hsts.include_subdomains`, and
  `web.hsts.preload`, and changes apply on configuration reload. CSP directives,
  enforce/report-only mode, CSP report routing, Reporting API response headers,
  and NEL sampling now apply at runtime. The canonical
  `/api/v1/server/reports/{name}` POST route now validates report names and
  media types, caps bodies at 1 MiB, silently discards malformed bodies,
  returns empty 204 responses for accepted media, sanitizes CSP blocked URIs,
  logs sanitized violation fields, and applies a shared per-IP in-process
  token bucket with bounded identity state. Configured sampling and limits
  apply on reload. Ordinary HTTP requests now use an always-on HMAC-keyed
  weighted-window limiter by client and endpoint class, with configurable
  read, write, health, and global limits; standard 429 responses include
  `Retry-After`, a localized canonical error, and OpenAPI coverage. The
  counters restore from SQLite and flush every 30 seconds and on shutdown; the
  HMAC key uses the persistent `installation_secret` in SQLite `app_secrets`.
  Read/write/health/global and failed-authentication limits use atomic shared Redis/Valkey
  counters; on cache failure they use the SQLite-seeded local counters and
  remain degraded until restart. Cache recovery without restart and
  strict-operation budgets remain unfinished. The MCP
  endpoint now enforces per-IP failed-authentication
  lockout and shared token-prefix/server-wide failure budgets. The
  `Clear-Site-Data` token-revocation and consent-withdrawal switches now follow
  AI.md defaults, and token revocation can opt into `executionContexts`; the
  server header middleware now maps a supplied profile to COOP, COEP, CORP,
  and Referrer-Policy for child, financial, HIPAA, PCI-DSS, FERPA, and
  shared-memory declarations; strictest combined values win and explicit
  effective settings override the map. The headless-browser test checks the
  default response headers, those profile combinations, and Chromium's
  `Permissions-Policy` feature warnings. The current IDEA.md has no Header
  profile and therefore keeps default values. First-run profile application,
  its audit event and operator override persistence remain unfinished. The
  server now applies GPC/DNT request opt-outs, strips optional cookies and
  tracking, prevents preference imports/API saves from setting optional
  cookies, emits compliance audit events, and shows the received signal on
  privacy/preferences pages. App wiring for `honor_sec_gpc`/`honor_dnt` and
  translated notice strings across all locale catalogs are now implemented;
  end-to-end verification remains unfinished, as do per-feature Permissions-Policy
  declarations and payment-page-only framing.
  The `DB_*` and `CACHE_*`
  first-run seed values and credential-only `secrets.yml` filtering are in
  place; Unix-socket `CACHE_HOST` is stored separately from its username,
  password, and database, and ignores `CACHE_PORT`; the DB_HOST/DB_TOKEN
  mapping is aligned. DICT database operations now receive a command-scoped
  timeout context, and the timeout response gets a fresh bounded write
  deadline. The SQLite store now provides bounded read/write handles, WAL,
  transaction retries, idempotent creation of `server_state`, `rate_limits`,
  and `app_secrets`, and persistent `installation_secret` storage. The complete
  AI.md schema and post-2038 timestamp round-trip remain unimplemented. A
  low-level `OpenDatabase` Store
  now has connector and dialect foundations for SQLite, libSQL/Turso,
  PostgreSQL, MySQL/MariaDB, and MSSQL, with connection pools, ping and
  migration deadlines, table-prefix/placeholder rewrites, and remote schema
  adaptation. This does not provide end-to-end remote operation: app startup
  still must pass the configured driver/URL/host/port/database/user/password/
  token/pool values and wrap the remote primary with the required local
  `cache.db` SQLite mirror. The mirror must keep encrypted `app_secrets`,
  cache metadata and the write journal locally authoritative during outages,
  replay acknowledged writes with remote-wins reconciliation, resynchronize
  after recovery, and integrate startup, shutdown, restore and health alerts.
  Until that app-owned mirror/replay path is implemented, remote direct Store
  use is not a supported application mode. Malformed
  `server.token` and unreadable `secrets.yml` now keep startup available and
  fail operator authentication closed; health reports `server_token_invalid`
  and `secrets_unreadable`, including unreadable secrets after reload.
  Operator-token changes now
  apply to debug authentication on hot reload. `/debug/vars`, `/debug/routes`,
  `/debug/config`, `/debug/cache`, `/debug/db`, and `/debug/error500` require
  the operator token. The route inventory omits handler internals, the config
  view refreshes from merged settings with credentials redacted, cache
  counters report response-cache activity and health, and database statistics
  report reader/writer pool counts and health. Generated operator, metrics,
  encryption, and configured contact-webhook secrets now emit key-name-only
  `config.secret_generated` events to the audit file and database mirror.
  HTTP access/error streams now use the selected Apache Combined, Apache
  Common, Nginx-compatible, JSON Lines, or custom access format, with request
  IDs, credential-redacted custom query fields, health suppression, safe
  filenames, and shared rotation/retention. The DICT listener now writes
  separate term-free JSON Lines access and error streams through the shared
  rotation/retention pipeline; request outcomes and safe failure categories
  are recorded without raw commands or credentials. Status output uses the
  shared terminal semantic palette and color/emoji gates, and startup records
  migrated legacy secret key names in the audit log. Exact runtime behavior
  and the wider logging contract still need the primary verification gates.
  Contact webhook URLs and generated signing secrets are migrated to
  `secrets.yml`, persisted with private permissions, and retained on reload.
  IDEA.md names no inbound webhook providers. Every-start
  environment precedence, the
  scheduler package now parses the specified five-field cron forms, common
  descriptors, and `@every` intervals and calculates the next run in a chosen
  time zone, including the specified spring-forward gap and fall-back overlap
  behavior. SQLite now syncs configured task definitions, loads durable task
  state, acquires task leases with one conditional update, marks stale leases
  interrupted, and atomically records completion plus history for the lease
  holder while retaining only the latest 100 runs per task. Scheduler defaults
  for all AI.md task IDs and the timezone/catch-up
  settings are present and tested. The panic-isolated loop runs the configured
  database health and token cleanup tasks, persists next-run times, catches up
  recent missed runs, and stops with the server lifecycle. Token cleanup deletes
  expired one-use token-view records and purges idle owners with no recent token
  use when `token.idle_purge_days` is positive; it preserves the operator's
  system owner and active owners. `security_cleanup` removes reports after the
  configured closed-report retention, prunes the audit mirror using its
  specified horizon, and deletes the retired PGP private key after 30 days. The
  internal operator-authenticated
  `/debug/scheduler` endpoint reports persisted task state. The maintenance CLI
  now provides read-only `scheduler list`, `show`, and `history` views over
  persisted state and runs enabled tasks under the same durable lock and history
  contract as the server, refusing to overlap an active holder. Health now
  reports a scheduler check from the runner's atomic heartbeat and fails when
  the loop is absent, stale, or stopped. The CLI's `enable`/`disable` commands
  write the winning `server.yml` or `server.d/` source and update durable task
  state; the running task loop applies those changes on config reload. Remaining
  scheduler work includes the remaining required built-in
  handlers beyond database checks, token cleanup, `healthcheck_self`,
  `security_cleanup`, and `ssl_renewal`: `geoip_update`, `blocklist_update`,
  `keyserver_retry`, `cve_update`, `log_rotation`, `backup_daily`,
  `backup_hourly`, `cookie_key_rotation`,
  `ip_block_cleanup`, `health_probe`,
  `tor_health`. These handlers need their specified feature stores and
  services; they are not represented as successful no-ops. The `i2p_health`
  task now registers only while I2P is enabled and delegates probe/recovery to
  the I2P runtime; mode changes add or remove it from the live scheduler. The
  `disk_check` handler validates the configured data volume's writability and
  minimum free space and is also available through scheduler maintenance runs.
  `scheduler.Runner` now exposes completion callbacks after persisted success
  and terminal failure; it does not notify for interrupted runs, unpersisted
  completions, or failures with a retry still scheduled. Terminal scheduled
  failures now use localized `scheduler_error` email, with 24-hour per-task
  suppression and reset after success; SSL renewal uses its dedicated event
  when enabled and otherwise falls back to `scheduler_error`. Dataset-task
  notifications now wait for the third consecutive failed scheduled run;
  their task log level stays WARN, and a successful run resets the count.
  The new audit
  writer appends synced JSONL entries with ULIDs and a SHA-256 previous-line
  chain; scheduler terminal failures and manual run/enable/disable actions are
  appended before their database mirror rows. Manual runs invoke their audit
  callback only after durable completion. Startup DNS key-file imports append
  `config.updated` with changed key names and no credential values. UTC
  time and size rotation, retained-file count/age pruning, optional gzip, and
  the mode-0600 chain anchor are now implemented, including recovery if the
  process stops between archive rename and new-file creation. `server.started`
  and `server.stopped` also append audit entries. Full audit event routing
  remains unfinished. Audit actors can now include sanitized request
  User-Agent values when `log.audit.include_user_agent` is enabled; consent
  updates and `security.rate_limit_exceeded` events populate it, while other
  event sources are not wired yet. General, authentication, browser-report,
  and contact-form rate-limit rejections record client identity, endpoint, and
  limit. Browser reports also write sanitized `security.csp_violation` and
  `security.browser_report` audit entries without raw report bodies or paths.
  CSRF token failures on preferences, consent, contact submissions, and owner
  token forms now write `security.csrf_failure` with client identity, endpoint,
  and a credential-free reason.
  Compliance audit retention now enforces the strictest enabled minimum for
  GDPR, CCPA, HIPAA, SOC 2, PCI DSS, and ISO 27001, while retaining longer
  configured values and `forever`. The SQLite audit mirror is created by the
  normal schema and refills as new authoritative file events arrive. Configured-
  group permissions and backup/subsystem failure events remain unfinished. The
  `healthcheck_self` task now
  probes the API health route on the bound listener, respects the configured
  base path, disables proxy use, accepts healthy and maintenance statuses, and
  uses a fixed 10-second timeout. Config reload now applies
  task enablement, schedule, and timeout to future runs while in-flight runs
  retain their original timeout. Retry-enabled tasks now persist up to three
  exponential retries through `next_run`, deriving the consecutive attempt
  count from retained history; interruptions do not trigger retries.
  Non-skippable `token_cleanup` and `healthcheck_self` cannot be disabled by
  the maintenance CLI or runtime reload. Shutdown
  timeout now atomically clears this
  runner's locks, records interrupted history, and leaves failure counts and
  prior errors unchanged; task deadline expiry uses the same interrupted state.
  Startup now transactionally recovers unlocked, own-node, stale, and dead CLI
  runs, records interrupted history for running tasks, preserves failure state,
  leaves live foreign-node and CLI holders untouched, and normalizes unknown
  legacy statuses only when their lock is recoverable.
  Every-start environment precedence, the
  remaining credential migrations, and the SQLite
  mirror's outage journal, replay, conflict handling, and recovery sync remain.
  SQLite URL resolution to a plain path and query rejection are implemented.
  Full transaction rollback guarantees remain. Root server startup now creates
  the service account, assigns runtime tree ownership and drops privileges;
  root privilege dropping before CLI/maintenance writes remains unimplemented.
  only binary replacement during `--update yes` or the install step of
  `--maintenance update` may stay root; all other update and maintenance work
  must drop to the service user. The SQLite store has a transaction write
  helper, and scheduler maintenance commands plus owner-token persistence
  workflows are implemented. Scheduler maintenance commands now require a
  valid operator token or root, including read-only list/show/history;
  regression coverage checks each action, invalid-token handling, and the
  read-only config-show exception. Remaining application data persistence and
  other maintenance workflows are still required.
  When SQLite cannot open or initialize `installation_secret`, startup now
  continues with both listeners available, marks public health as
  `maintenance`, and reports the database check as `error`; it uses a
  process-local random limiter key while persistence is unavailable. SQLite
  recovery retries at the configured interval (30 seconds by default), honors
  the configured attempt cap, reloads the persistent secret and rate-limit
  counters, and clears maintenance after the database and schema recover.
  Health now includes a fixed public-safe
  maintenance reason, localized message, start time, retry count, and last/next
  retry timestamps across JSON, API text, GraphQL, and the frontend HTML/text.
  Remote-driver recovery, a continuously refreshed database health probe,
  durable request counters, pending-restart guidance, and maintenance audit and
  notification behavior remain unfinished. Invalid `DATABASE_DIR` syntax now
  logs one warning and falls back to the default directory.
  When server logging is added, retain real client
  IPs in server records and never send the raw address to a third party.
- [ ] Complete the owner and token persistence/UI workflow required by
  `AI.md`, including restore-with-link as one database transaction: move the
  current owner's resources, relink its tokens and primary token, resolve
  per-owner uniqueness conflicts, enforce the linked-token limit atomically,
  and write the credential-free `token.merged` audit event. The global
  operator token now generates and persists once, migrates out of legacy
  configuration, fails closed when malformed or unreadable, and is disclosed
  only by its creating startup banner; the token line is inside every banner
  layout. The health endpoint reports `server_token_invalid` and
  `secrets_unreadable` configuration reasons.
  SQLite now creates the AI.md core server-state, rate-limit, app-secret,
  audit-mirror, scheduler, backup, update-check, owner, and token tables with
  their declared indexes and active-primary uniqueness constraint. Owner-token
  primary issuance now generates the required random value, stores its SHA-256
  hash and AES-256-GCM recovery copy, validates and records token use, and can
  reveal the encrypted value for its owner. SQLite linked-token issuance now
  validates scope and name and atomically enforces per-owner active-token
  limits while persisting its hash and encrypted recovery copy. The versioned
  API token-list route now requires a primary Bearer token, rejects linked
  tokens with `403`, returns masked metadata with active/expired/revoked state,
  and never returns raw credentials. Expired and revoked rows remain listed.
  API linked-token creation now validates scope, name, expiry, JSON shape,
  primary-only authorization, and limit/name conflicts; raw credentials are
  returned only in a no-store `201` response. API primary and linked-token
  reveal routes now require the primary token, return the matching token and
  metadata once per explicit request, and use no-store responses.
  API primary and linked-token rotation now replace credentials in place while
  preserving token metadata and other tokens, with strict rate limits and
  no-store responses.
  Linked-token API update now supports validated rename and expiry changes;
  revoke marks a token permanently invalid while retaining its revoked list
  state. Both routes require the primary token and are documented in OpenAPI.
  The confirmed primary-token API revoke validates the last four characters in
  constant time and deletes the owner and token rows in one transaction.
  API token issue, create, reveal, rotate, update, and revoke paths now persist
  credential-free token audit records; primary revocation records its owner
  event in the deletion transaction. Web token actions now use localized
  success/error states in every shipped locale; audit-file integration beyond
  the SQLite mirror remains unfinished.
  SQLite now reserves the `system` owner on open, and `server.token` can list
  that owner's linked tokens and create new linked tokens. Its synthetic
  primary is masked as `adm_`; reveal, rotate, and revoke of that primary are
  rejected. Token audits for the operator's API token-management actions now
  identify `actor: operator`. Operator resource authorization and linked-token
  audit attribution (`operator:{prefix}`) remain unfinished. The
  `/server/preferences/tokens` GET renders the responsive owner-token template
  in the shared page shell, reads valid owner/operator cookies, lists masked
  token metadata, refreshes the sliding cookie, and consumes signed server-side
  one-use reveal cookies. The web POST routes now issue, restore, merge, reveal,
  rotate, create, update, revoke and forget tokens through existing API and
  database logic, with CSRF checks, submit replay suppression, strict rate
  limiting for sensitive actions, PRG redirects and token-free audits. Owner
  merge moves the source primary and linked tokens transactionally, resolves
  name conflicts, enforces the linked-token cap, and writes `token.merged` in
  the same transaction. The dict project has no owner-owned mutable resources,
  so merge and revoke report zero resources. Expired one-use nonce rows are
  pruned by the scheduled `token_cleanup` task and during later token-view
  consumption; the task also purges idle owners with no recent token use when
  configured. The database now creates the AI.md `captcha_challenges` table
  and its expiry index, and `token_cleanup` deletes expired challenges in the
  same transaction as one-use token records. The database API stores only a
  SHA-256 answer hash and atomically consumes each challenge once; server-side
  question generation, form/API issuance and verification wiring, plus contact
  and security form flows, remain unfinished.
  Token labels, notices, and preference copy now have
  translated entries in all shipped locales; user-facing test coverage for
  every web action remains unfinished.
  The versioned API primary-issuance
  route now returns a no-store owner token, rejects an already valid bearer
  credential with `409`, and consumes the strict rate limit. Full auth and
  owner-resource cascade counts and broader feature tables,
  migrations, remote drivers, and the complete database implementation remain
  unfinished.
- [ ] Complete shared terminal output policy: `NO_COLOR` and TTY-aware color
  parsing and `DICT_OUTPUT_*`/config gates are implemented. The client now
  reads `output.emoji` and applies the shared `DICT_OUTPUT_EMOJI`/config/TTY/
  `NO_COLOR` policy to TUI result and error markers. Client command, status,
  result, and error output now use semantic palette roles, gated by the shared
  TTY/NO_COLOR/TERM policy. Server `--status` now uses the same semantic
  palette with the shared TTY/NO_COLOR/TERM gates. The server
  uses the localized shared banner renderer and width-based layouts, including
  tested narrow-terminal wrapping that preserves long URLs; the CLI emits no
  startup banner, as required. Cross-platform terminal-width tracking now
  initializes from stdout, watches SIGWINCH on Unix and polls every 500 ms on
  Windows, and rereads dimensions when the startup banner renders so a resize
  during startup is reflected immediately; cancellation follows the server
  context. Regression tests cover size updates, invalid-size retention, nil
  fallback, and print-time refresh. Banner writes and local console log writes
  now share one lock, while remote log delivery runs outside that lock.
  The startup banner now includes Tor and I2P addresses only when each service
  reports running with a known address. The SMTP banner line displays only a
  configured or detected relay that passed its startup handshake. It now
  includes the effective user/group identity and uses one box without inner
  dividers. The global-IP listener line uses public addresses from an up,
  prioritized network interface. `public_ip_refresh` runs on startup and
  follows its configured scheduler interval.
- [ ] Complete provider CI/test/release workflows after all implementation;
  the required CI, stable release, beta, devel, and Docker workflows now exist
  across GitHub, GitLab, Gitea, Forgejo, and Jenkins, and GitHub has the
  documentation build/Pages workflow plus MkDocs and Read the Docs
  configuration. Provider workflow-policy and syntax validation, hosted CI
  execution, and publisher credentials remain to be verified. README has the
  CI badge and repository-docs link. Expand tests to the new spec-driven
  contract: every observable ordered sequence, checklist behavior, MUST/NEVER
  rule, error, default, limit and UI state needs a rule-named test; current
  tests cover only implemented portions.

## 4. Complete the browser and API experience

- [ ] Complete policy and contact behavior: the privacy page now renders the
  configured data-sharing, storage, cookie, third-party, sale, and retention
  disclosures. Contact now has a localized type chooser and type-specific
  forms, a JavaScript-free self-hosted CAPTCHA with database-backed single-use
  challenges, fresh signed form tokens, and a stateful API GET descriptor.
  CAPTCHA challenge cleanup runs in `token_cleanup`. HTML and API POST routes
  now validate the initial report shape, consume its signed form token and
  CAPTCHA, and issue a field-bound, single-use review token without delivering
  on step one. Report text now rejects markup and off-site links, validates
  reported URLs against registered page routes, and enforces the per-IP,
  per-email and global windows plus the three-strike 24-hour ban. API edit and
  validation retry responses return fresh descriptors; invalid confirmations
  return a replacement review token. Confirmed abuse, DMCA, and privacy reports
  now resolve their internal recipient, send one plain-text-only email with
  the configured sender and submitter Reply-To, and report success only
  after SMTP accepts the message. Normalized duplicate reports use the
  required 10,000-entry LRU and are silently suppressed. Rejections and silent
  drops now emit one privacy-safe `contact.spam_blocked` log for shape,
  fill-time, review-token, and duplicate
  outcomes as well as the previously covered strikes and rate limits. The
  in-memory spam state sweeps expired identities once per minute and caps
  each IP, email, strike, and ban map at 50,000 identities, evicting one
  existing entry when a new identity arrives at capacity. A trusted Tor backend
  context now skips per-IP limits and strike bans while retaining per-email
  and global limits; spoofed overlay Host headers do not receive that bypass.
  Regression tests cover Tor circuit identity, IP-limit bypass, strike bypass,
  retained per-email limits, and an I2P-specific rate-limit identity. The new
  I2P runtime resolves managed i2pd or an explicitly configured SAM bridge,
  persists the destination key privately before session creation, uses
  separate control and forward sockets with `SILENT=true`, and exposes
  lifecycle health, overlay request identity, and gated address publication.
  Runtime configuration reload now restarts the provider, and localized
  `--status` labels show the I2P lifecycle state and provider while reading
  the private-directory public address file even when public health exposure
  is off. Runtime provider recovery now includes SAM liveness probes and
  restart backoff, and the scheduled `i2p_health` task delegates to that
  manager. A loopback/operator-authenticated regeneration endpoint requires
  confirmation, removes only the managed site directory, and restarts with a
  new destination. The Docker basic tier now builds the server and client,
  exercises lexical HTTP/DICT and CLI reads, installs Tor and i2pd, and verifies
  real Tor and I2P Model A bootstrap, health, address, key persistence, and
  generated-router isolation when outbound networking is available. Model B
  still lacks real external-SAM container coverage. Markup validation now rejects
  any closing BBCode tag. The SMTP sender probes configured and autodetected
  relays, checks TLS modes, blocks cleartext authentication, validates header
  inputs, and emits the required message headers. Regression coverage now
  verifies `auto` on ports 25 and 587 starts with plain SMTP and negotiates
  STARTTLS only when advertised, never sends AUTH without TLS, and uses port
  465 implicit TLS. Optional reCAPTCHA v2 and hCaptcha providers now validate
  through their fixed HTTPS endpoints, fail closed, add only their CSP hosts,
  use a simple CAPTCHA fallback for no-JavaScript and API clients, and fall
  back to the self-hosted provider on onion/I2P requests. SMTP default-gateway
  discovery now reads Linux's route table and uses the native route command on
  macOS, FreeBSD, and Windows, preserving the specified candidate order.
  Per-service authenticated Prometheus, Grafana, and Loki-status endpoints,
  token generation/redaction, HTTP/runtime/application metrics, database pool
  gauges, contact rejection counts, and scheduler execution totals, statuses,
  durations, active-task gauges, and last-run timestamps are implemented. Still
  owner-token attempts now include missing credentials and operator-token
  success for owner API, browser, auth-check, and MCP flows; metrics bearer
  checks, CLI binary protection, Tor control, and operator middleware also
  record success and failure outcomes.
  Configurable CPU, memory, and data-filesystem gauges now honor
  `metrics.include_system`, with data-directory labeling and runtime reload.
  SQLite query totals, latency and error classes are captured at the driver
  boundary, while busy retries and write-handle acquisition are recorded from
  the store path. The Grafana dashboard now has panels for all exported metric
  categories and the database, cache, scheduler, system and authentication
  series. Redis cache item and memory-byte statistics now use prefix-scoped
  scans throttled to once per minute; Redis native eviction totals are sampled
  from `INFO stats` and reported as counter deltas, with resets treated as a
  new baseline. Remote syslog now sends RFC 5424 over UDP, octet-counted TCP,
  and verified TLS, with optional CA and mutual TLS files constrained to
  `config_dir/ssl/`; its client key is set to mode `0600`.
  Loki currently forwards standard server, audit, and security events through
  a bounded asynchronous queue with batching, auth, redaction, low-cardinality
  labels, and delivery status. Both remote sinks now receive structured access
  events with request IDs, response status and size, and no query string;
  successful health checks remain suppressed. Reload of both remote sink
  settings now replaces the active sink set and closes retired sinks
  asynchronously, and an end-to-end dual-sink test confirms configured secrets
  are redacted. Browser-level locale resolution and preferences tests now run
  with the pure-Go chromedp harness through `tests/e2e.sh` and GitLab CI. The
  browser layout coverage now checks twenty public pages at fourteen viewports,
  and validates the server-rendered landmarks, skip-link order, inline markup,
  labels, CSRF fields, and table wrappers. The full page/layout conformance
  matrix, vendored axe checks, and security mode remain unfinished. MCP tool
  descriptions and configured `page.help.mcp`
  guidance now render as sanitized Markdown on the browser help page, while
  the MCP API preserves source Markdown. The shared operator-content model
  accepts current `branding.content.{header,about,privacy,terms,footer}`
  format/body keys, applies locale fallback, the 256 KiB body cap, placeholders,
  HTML sanitization, and heading re-leveling. Header/footer content now renders
  on shared public and health shells; About, Privacy, and Terms render their
  configured content and expose the required source or sanitized extension in
  HTTP and GraphQL page APIs. Markdown sanitization now preserves the documented
  definition-list and sup/sub elements. Focused server tests cover rendering,
  fallback, sanitization, and the API fields. Legacy scalar privacy/terms
  settings remain as plain-text compatibility fallbacks. Other configured
  branding and help content, plus the remaining preference and consent
  workflows, remain unfinished.
  Contact
  pages retain `noindex,nofollow` metadata and
  response headers, and shared page and health footers no longer link to the
  form as AI.md requires. RFC 9116 security.txt, the public security overview
  and policy page, the JSON security overview and policy routes, per-request
  absolute URLs, the disabled-contact channel omission, and 48-hour
  security_id generation and two-window validation are now wired. The current
  security_id is published in the security-report Contact line and API
  `contact_form` channel, and API field descriptors preserve explicit null
  limits and conditional-rule properties. A valid id now selects the security
  report form and API descriptor; invalid or expired ids fall back to the
  ordinary report chooser and emit privacy-safe audit and security-log events
  with requester IP, user-agent, and an eight-character SHA-256 prefix. The
  confirm step validates and persists encrypted report/contact data, returns a
  tracking id, and sends encrypted maintainer and researcher notifications
  when configured. The configured public PGP key route and database-backed
  security acknowledgments are implemented. PGP-encrypted maintainer reports
  now use a standards-shaped PGP/MIME message; project-key lifecycle
  management remains unfinished. The policy
  page now uses the shared Goldmark renderer with a bluemonday allow-list;
  external links receive the required `rel` attributes; other Markdown
  surfaces remain unfinished. Sitemap and split-child routes are registered;
  `/sitemap.xml` lists public frontend pages with per-request absolute URLs and
  excludes API, contact, and preference routes. It now emits a sitemap index
  above 50,000 URLs and serves bounded numbered child files. `/robots.txt` is
  generated from the configured allow/deny rules and the sitemap applies the
  same path rules. Public dictionary source pages are included as resource URLs
  with the specified priority. The configured per-file URL limit (capped at
  the protocol maximum) now controls the sitemap index and child routes.
  The source provenance download link now resolves to its versioned archive
  API route; the browser layout suite verifies internal links across its
  covered pages.
  Public pages render the configured image as an absolute Open Graph and
  Twitter image URL; image sitemap entries and their namespace are opt-in
  through `seo.sitemap.include_images`. The sitemap uses each page's configured
  Open Graph image; IDEA.md defines no resource image data. The required
  `/feed.xml` Atom
  and `/rss.xml` RSS routes now return valid empty feeds with per-request
  absolute self URLs because the bundled dictionary corpus has no per-item
  creation timestamps. Both support GET and HEAD with stable ETag and
  Last-Modified validators and conditional 304 responses. The configurable
  `seo.feed.title` and bounded `seo.feed.max_items` setting are wired; the
  title is XML-escaped. No current corpus resource has
  both a public per-item permalink and creation timestamp, so empty feeds are
  the required behavior under AI.md's no-invented-history rule.
  The `page.contact.enabled` default and disabled
  behavior now return 404 from HTML and API reads. The built-in Terms page now
  renders all five sections required by AI.md, substitutes the configured
  application name, and exposes the same section content through its API.
- [ ] Finish search and entry behavior required by `AI.md`. Search now renders
  a localized no-results panel that repeats the term and links to an
  unfiltered search. Search and dictionary-filter empty states include an
  accessible decorative icon, and the dictionary state explains how to change
  or clear filters. Overlong query terms and unsupported match strategies now
  mark the relevant control with `aria-invalid`, link to a localized inline
  alert, and omit the duplicate generic status message. A shared strategy
  normalizer now rejects unsupported values across DICT, REST, GraphQL, and
  browser lookup paths. Browser coverage now checks the inline error’s
  accessibility linkage and viewport bounds at 320, 768, and 1280 pixels;
  missing entry pages now show a localized empty state and a search action.
  The `/entry` page now requires non-empty `database` and `headword` values
  before lookup and shows the localized required-fields error otherwise.
  Regression coverage checks each missing or whitespace-only field.
  Entry provenance now resolves from the canonical database returned by lookup,
  so case-insensitive database names still show the source attribution.
  Search now canonicalizes case-insensitive database names and supported
  matching-strategy aliases before rendering the filter controls, preserving
  the visible selected state for valid URL parameters.
  The current pagination item is an `aria-current="page"` link, and an
  end-to-end browser test with script execution disabled checks result items,
  the current page link, and the empty state.
- [ ] Complete generated SEO metadata and image branding per `AI.md`: canonical
  URLs, descriptions, Open Graph and Twitter fields, route-aware robots
  directives, JSON-LD, and the HTTPS-origin and noindex settings now render on
  public templates. Localized `branding.tagline` now feeds page titles and
  follows the documented language/default/en/first-entry fallback order.
  `branding.title` now reaches the shared header, app title, Swagger and
  GraphQL branding. Logo, favicon, and `seo.og_image` accept validated data
  URIs, asset filenames, and securely fetched HTTPS sources; remote images use
  a 24-hour data-directory cache, SVG active content is rejected, and invalid
  sources use embedded defaults. Shared, health, Swagger, and GraphQL page
  shells render configured logo/favicon assets, while `/favicon.ico` serves
  the favicon. Cached PNG variants now cover 50px and 200px logo widths, 16,
  32, 48, 180, 192, and 512 square favicon sizes, and a center-cropped 1200×630
  Open Graph image. PNG, JPEG, WebP, ICO, and sanitized SVG inputs are decoded
  for scaling; changing a local asset changes the scaled-cache key. The
  configured image is emitted for each public sitemap page when image entries
  are enabled; IDEA.md defines no resource-specific images.
- [ ] Complete the shared template shell and navigation drawer behavior; the
  shared header and drawer copies each mark the current Home, Search or
  Dictionaries link with `aria-current="page"`. The checkbox-driven drawer, mobile overlay,
  close control, desktop overflow enhancement, and matching header structure
  on public, health, and generic error pages are implemented with focused
  markup and order coverage. Swagger and GraphQL documentation pages now use
  the shared page template, header, footer, theme form, navigation drawer,
  branding and page-path handling; tests assert their shared shell. A browser
  test now checks the mobile drawer baseline, keyboard opening, focus entry,
  both focus-trap directions, Escape closing, and focus restoration. Remaining
  browser layout and JavaScript state coverage, preferences/cookie controls,
  and primary verification of the full CSS catalog/token suite remain unfinished. The contact page's
  dependent report-field validation now has its own scoped script and the
  required IDEA.md feature row. Browser coverage checks conditional required
  state and CVE-specific length changes, including restoration of the default
  length. The template conformance test verifies the scoped file is declared,
  loaded only on contact, and ordered after `app.js`. Project
  styles are now split into `common.css`, `components.css`, and `public.css`;
  the parser-backed architecture test checks layer membership, IDs,
  `!important`, component selector limits, logical properties, template class
  styling, and allowed project stylesheet names. The browser's 13 shared
  semantic color roles are compared against the Go dark and light palettes;
  both themes also check primary/on-primary, error/on-error, text, muted, and
  strong-border contrast against the documented surfaces. CSS variable
  references are checked against stylesheet definitions, with the dynamic
  submit-width property verified against its JavaScript setter. Custom-property
  names are checked against the token sections in `AI.md`; component and
  project properties must match their allowed naming form and be consumed.
  Undefined status-border aliases were removed in favor of the documented
  status color tokens. CSS variable alias-cycle checks now guard the contract,
  and the component catalog test checks variants and sizes against their block
  classes.
  Literal nonzero dimensions and durations outside the tokens layer are now
  rejected by the architecture test; fixtures cover component, page, and token
  declarations. Existing stylesheet literals were replaced with scale,
  semantic, or project/component properties. CSS token and catalog tests now
  compare AI.md tokens and component variants/sizes; primary verification
  remains.
  Swagger and GraphiQL now serve generated light, dark and automatic theme CSS
  from the Go palettes with conditional ETags, linked only on their pages.
  Theme generation and HTTP caching have focused tests.
  Responsive stylesheet rules now use only named, mobile-first `min-width`
  breakpoints; owner-token actions use the mobile layout by default and switch
  to the wider layout at `md`. The CSS conformance test rejects `max-width`
  media queries, unnamed widths, and missing breakpoint comments. The browser
  matrix now covers every AI.md viewport for the component gallery, search
  validation, and 24 rendered-route cases, including the root health alias and
  security-report not-found state, and removes the overflow backstop before
  measuring document width. The debug gallery and themed 500 page also run at
  every declared viewport. Primary verification and any resulting fixes remain.
  Shared page containers now use the AI.md
  widths for list/results, content, owner-token, and health page kinds. The
  browser matrix also includes the preferences-sync page and a shared-shell
  404 response. Project
  custom properties must now be consumed, with a regression fixture for unused
  `--dict-*` names.
  A separate conformance test
  rejects inline styles, event handlers, executable inline scripts, forbidden
  dynamic JavaScript APIs, and over-budget frontend files; scoped scripts must
  be declared in IDEA.md and loaded by a page template. CSS token/catalog and
  complete browser-state verification remain unfinished. The router and shared
  page path helper now honor `server.baseurl`; the browser matrix checks 44 px
  control targets, labels, IDs, `lang`/`dir`, and page overflow. The localized
  homepage API/HTML contract now includes the configured search action and an
  empty section list; the
  public-page service-worker cache, retry, variant, fallback, and update
  behavior includes one shared timeout budget for both navigation attempts.
  Registration is limited to installed-app or explicitly required use; ordinary
  tabs remove the app-scoped worker and caches. Update checks run on load,
  visibility return, reconnect, and hourly with updateViaCache disabled. The
  worker is registered and served only at AI.md's canonical `/sw.js` path,
  with `no-cache` and a build-stamp ETag for conditional revalidation. The
  generated `/static/css/` stylesheets now use network-first fetches with a
  cached fallback on network failure; browser coverage verifies repeat online
  fetches reach the server. The
  version-change purge now sets the one-year `dict_build` cookie on successful
  top-level HTML navigations and sends `Clear-Site-Data: "cache", "storage"`
  only when the cookie is stale. A bounded client watchdog retries worker/cache
  cleanup once and shows a translated recovery panel after a second timeout.
  `/manifest.json` now serves app metadata, base-path-aware start/scope URLs,
  no-cache build-stamp ETags, and nine raster sizes plus 192/512 maskable icons.
  Manifest, icon, and splash routes are covered by server tests. Shared,
  health, Swagger, and GraphQL pages link to the two required iPhone startup
  images with matching device media queries.
  The theme preference form now uses CSRF validation, a no-JS POST fallback,
  live theme enhancement, and generated runtime CSS for accent contrast and
  toast durations. The homepage now places the shared GET search form in its
  hero, and search and dictionary filters use the shared form, filter, and
  result patterns; search controls use the cataloged `.search-form-input`
  class and component stylesheet selector. Server-rendered search results now
  use the standard page and limit contract, preserve query filters in localized
  previous/next links, and report the total result count. Pagination now has
  numbered links (up to seven), gap ellipses, current-page state, and disabled
  Previous/Next controls at the boundaries. Lookup no longer truncates shared
  definition results before API or web pagination. API
  pagination is tracked under the API
  contract above. POST handlers remain available for Redirect/GET submissions.
  Submit controls now use the localized busy text and preserve their width
  through the permitted `--btn-hold-width` CSS custom property. The handler
  discovers controls through `form.elements`, including controls associated
  from outside the form; fallback clipboard UI uses a stylesheet class instead
  of inline styles. A browser test covers button and input submit states and
  an externally associated input. Theme forms contain only the CSRF token and
  selected theme; the preferences page has its own control, and JavaScript
  updates the live theme only after a successful same-origin POST. The server
  now keys URL-encoded and multipart form submissions by owner-cookie hash or
  resolved client IP, method, request URI, and body hash; identical requests
  wait for and replay the first response for five seconds. Tests cover
  concurrent and recent duplicates, distinct bodies and clients, expiry, and
  exclusion of JSON protocol POSTs. The shared
  patterns still need their complete state gallery and
  browser-level layout coverage.
  Browser-level tests for JavaScript states remain; an e2e case now asserts ordinary-tab cleanup of a prior worker and its `dict-*` cache. The required previous-build update and 10-second network-recovery scenarios remain uncovered. The preference sync
  endpoints now canonicalize and export the guest cookie set, decode shared
  codes and full URLs, apply direct values over imported values, enforce the
  per-device consent gate, expose the API mirrors, and render a server-side
  sync form. Blocked valid imports now appear in the API `ignored` list, and
  web import redirects carry `consent_required=1`; tests cover both the POST
  form and shared-link GET paths. A consented API export→import round trip now
  verifies that theme, language and app preference cookies return unchanged.
  The web save handler applies independent
  valid fields and resets guest cookies while preserving credentials.
  Remaining preference work includes exact save/reset markup, full redirect
  behavior tests, every control and cookie scope, and response parity. The
  reset contract test now covers application preference, announcement and flash
  cookies, confirms deletion attributes, and verifies owner and one-time-view
  credentials plus CSRF cookies are preserved. The rendered reset popover test
  also requires its warning text and exactly one submit action, the reset
  confirmation.
  Functional homepage component sections are not implemented; the current
  IDEA.md declares none. Credential-safe copy controls now provide localized
  success/failure status and toast feedback. The shared toast API implements
  bounded queuing, dismissal, Escape handling, and configured success/warning
  durations, with browser coverage for copy outcomes, queue behavior, and live
  automatic-theme changes. All
  required HTTP error statuses use the shared themed page, with a constant
  HTML/JSON fallback for panic and template failures; server tests cover the
  status and fallback paths. The responsive page matrix now includes 24
  rendered-route cases plus the debug gallery and themed 500 page, and checks
  the single labeled toast region, AI.md container widths, and interactive
  target sizes. Remaining work is primary verification and resolution of any
  test or lint failures.
  `/debug/components` is mounted behind operator-token authentication and its
  gallery is covered by browser tests. The consent banner now accepts or declines
  optional categories, the privacy page has a no-JavaScript granular form, and
  the handler stores a timestamped consent cookie with CSRF/origin checks.
  Theme preference writes are gated on Preferences consent and show a
  `consent_required=1` notice when blocked. Consent banner text, policy link,
  button labels and offered categories now use validated configuration with
  localized fallbacks. A conditional CCPA opt-out control and CSRF-protected
  writer are present on the privacy page. The `/server/preferences` page now uses one CSRF-protected form for theme, language, granular consent, and the conditional CCPA control, with Save/Cancel and a native Reset popover. Reset clears guest preference, consent, CCPA, and build cookies and sends `Clear-Site-Data: "storage"`; owner and CSRF credentials remain. The language selector now starts with a localized Automatic option, marks each native language with `lang`, clears the override when Automatic is saved, and pins a `?lang=` choice only after preference consent. Shared page and health footers now include the standard About, Privacy, Terms, Help, API, Preferences, and active-language links; the language link targets the preferences section. Built-in footer branding, the localized update stamp, sanitized custom footer HTML, the configured `format`/`body` shape, locale-map fallback, the 256 KiB body limit, footer variables, contact-link suppression, and clearnet-link suppression on overlay hosts are implemented on shared, health, and Swagger pages. The built-in footer rows follow AI.md order. The I2P runtime supplies the address to shared and health footer rows when `i2p.expose` is enabled; provider recovery is implemented, and the Docker basic tier verifies the real i2pd provider path; external SAM Model B container verification remains open. The shared route retains the header theme-toggle contract. `compliance.consent_updated` events now record the granular value, policy version, actor, and client IP in the audit log without touching owner-token last-used metadata. All nine analytics providers now generate CSP-compatible scripts behind granular analytics consent; the same-origin script endpoint returns 404 without consent and on onion/I2P hosts. Provider combinations are validated as a group during config-layer merges; invalid higher-layer settings warn and preserve the previous complete provider configuration. Consent audit identity now substitutes `tor` for loopback on onion-host requests and accepts a transport-attached circuit ID as `tor:{circuit_id}`. The Tor backend listener and PROXY-protocol parser are implemented. Exact runtime onion-host detection now uses the active service address and requires an exact Host match; unrelated `.onion` hosts follow clearnet rules.
- [ ] Complete translation parity for server CLI and client CLI, then audit
  all browser pages and controls for accessibility and mobile behavior. All
  application `http.Error` responses now resolve translated messages from the
  request locale. Embedded locale loading now rejects missing or extra message
  keys, empty messages, incomplete metadata, and mismatched interpolation
  variables; rule-named tests cover those integrity failures. Unsupported
  request locales now fall back to the configured default, with request-level
  regression tests. Client API discovery, token checks, and CLI update requests
  now send the selected locale in `Accept-Language`; localized header tests
  cover discovery requests. The client `--help` output is localized for all six
  shipped languages and honors `--lang`, with a French regression test. The
  pre-parse shell help path also uses the selected language. Client setup
  token-check failures are localized in the interactive wizard and inline
  setup; the wizard's incomplete and invalid-state failures now have localized
  messages in every shipped locale. The no-verified-server error now keeps its
  attempted URL list while using the selected locale. Missing-command,
  command-usage and unknown-command errors now use locale keys and the running
  binary name; read-only setup guidance is localized too. French regression
  tests cover these paths. Server `--help` and pre-parse `--shell --help` now
  use localized messages for all six locales, with English fallback for an
  unsupported language and a French regression test. Client GUI/TUI
  availability, interactive-mode guidance, invalid output format, and debug
  status now use localized messages; unsupported `--lang` also falls back to
  English. Server `--status` queries the versioned health API under the
  configured base URL, uses health alone for the exit result, treats
  `restart_required` as healthy, and adds a localized Unix PID line. Status
  failures are localized. `--status` now formats the health response as
  localized human-readable text with feature, check, statistics, build, and
  degraded-reason sections instead of printing raw JSON. It reads the last
  successful update-check row without making a release request and reports
  available/current only for a matching running version checked within 48
  hours; stale or missing state is unknown, and the latest scheduler failure
  is shown without replacing the prior success. The database read and status
  formatting have regression tests. The database now exposes a validated
  singleton upsert for successful update-check results, with replacement and
  invalid-channel regression coverage. Server update defaults now include
  `branch`, `auto_install`, and bounded `defer_days`, with spec-backed
  validation coverage. The scheduled `update_check` task now fetches GitHub
  releases, applies stable/beta/devel ordering and scheduled per-release
  deferral, and persists successful results while retaining the prior row on
  fetch or parse failure. Tests cover release selection, tag validation,
  deferral, update persistence, and task registration. Manual `--update check`
  and `--maintenance update check` now bypass deferral and persist the result;
  `--update branch` and its maintenance alias persist canonical channel names,
  and shell completions and localized help include `--update`. Startup config
  migration now independently randomizes and saves the four third-party task
  schedules with `crypto/rand`, replacing only missing or legacy fixed
  defaults while preserving custom values. Accepted `update.branch` aliases
  are normalized and persisted as `devel` during startup. The optional
  `update_available`
  operator email now has a localized template in all six supported languages
  and sends once per newly detected version when enabled; it includes a
  localized manual update command with system, per-user and Windows elevation
  guidance. A scheduled
  `auto_install` check on a non-elevated Unix process now keeps the successful
  update result, records `update.install_skipped` with `not_elevated` and the
  version, and leaves the task successful. A Windows service also skips
  automatic installation. The updater now exposes a release asset staging
  primitive that accepts only approved HTTPS GitHub hosts, bounds download
  sizes, verifies the exact platform asset against the release `sha256.txt`,
  and writes the binary, informational checksum and version selector with
  owner-only permissions. An elevated Unix scheduled `auto_install` check now
  stages the selected verified release and records `update.staged`; a regression
  test verifies the selected binary reaches the staging directory. Staging
  failures now record a path-free `update.failed` event with a bounded stage and
  reason, covered by malformed-checksum regression coverage. Checksum failures
  also send the configured localized `update_failed` operator email using the
  version and fixed failure codes; all six locale templates are covered.
  A new verified staging run removes the prior binary, digest, and version
  selector before writing its replacement, and refuses to remove a directory
  or special file at a staged path. On Unix, a successfully staged update now
  requests graceful shutdown with exit 75 when the process has a recognized
  systemd, launchd, runit, s6, or rc.d supervisor parent. Unsupervised starts
  remain running with the release staged and send the localized `update_staged`
  email. Unix root startup now verifies
  and applies staged releases through the protected-copy and pending-update
  flow described below; this currently runs after audit logger startup, and
  verification failures record `update.failed` without the required operator
  notification.
  The server-binary manual `--update yes` path now verifies and replaces an
  owner-writable installation, re-execs on Unix, and supervises readiness on
  Windows. Scheduled Unix updates now request the supervisor restart path;
  service-manager control, cross-identity recovery, and startup failure
  notifications remain unfinished.
  The client
  `--update yes` path is implemented separately under the client updater above;
  it rejects nonlocal HTTP before creating staging files and uses a localized
  error in all shipped locales. Windows `--status` now
  queries the `dict` service through
  SCM, prints its state beside health, and classifies access-denied, missing
  service, RPC-unavailable, and other query failures without changing the
  health exit result. Windows state and failure-class mapping tests are in
  place; an actual Windows SCM runtime check remains outstanding. The remaining
  maintenance/operator output remains open.
  The homepage and search labels are now
  visible; the header/footer sizing avoids `100vw`, the mobile drawer uses safe
  area insets on all edges, and 1024px breakpoints carry the required marker.
  Footer links now meet the 44px tap target minimum, and the fixed consent
  banner respects horizontal safe-area insets. Regression coverage is in place.
  The preference sync page title, export/import labels, and copy controls now
  use complete translations in all six shipped locales; its French rendering
  has a regression test.
  The rest of the browser page, accessibility, and mobile audit remains open.
- [ ] Finish API schemas, error contracts, OpenAPI documentation, and
  GraphQL behavior to match the complete route inventory.

## 5. Complete the client application

- [ ] Implement the required first-run setup and interactive TUI behavior,
  remaining configuration and complete CLI command/flag contract. The client
  now checks candidates through `/api/autodiscover`, falls back through
  configured sources, rejects an explicitly supplied empty `--server` instead
  of silently falling through, prompts interactively when needed, and applies the
  documented request timeout and token environment variables, output format
  flag/environment override, and debug environment override. Its output
  supports table, JSON, and plain modes. `cli.yml` now supplies the server
  timeout, output format and color, and debug defaults under the documented
  precedence. The `--config` profile/file selection now follows the configured
  user config directory rules and keeps externally selected files read-only.
  Writable profiles now receive a complete first-run `cli.yml` with documented
  defaults and `0600` permissions; external read-only selections are not
  created or changed.
  Idempotent API GETs now retry network errors and only the documented
  transient statuses, using configured retry count and exponential jittered
  delay with `Retry-After` and the request deadline. Invalid retry counts,
  retry delays, and request timeouts now fail as configuration errors.
  The configured API version now selects both lookup routes and token checks;
  invalid version syntax fails as a configuration error.
  `defaults.lang` and the `--lang` default now follow the documented automatic
  locale selection, honoring `LC_ALL` before `LANG` and mapping `C`/`POSIX` to
  English. Explicit flag and configured language precedence remain in place.
  `--token`, `--token-file`, and `auth.token_file` selection plus server-side
  validity checks and confirmed-valid `--token` persistence are now wired in.
  The CLI now uses the specified connection, I/O, auth, and configuration exit
  codes, lists those codes in help, and redacts a supplied token from error
  responses. Focused
  tests cover replacement decisions, token-file precedence, auth failures, and
  unreachable servers.
  IDEA.md limits CLI commands to public, read-only lexical lookups, so there is
  currently no CLI operation that can return an issued owner token; the generic
  owner-token capture rule has no triggering operation for this command set.
  The default interactive terminal path now uses the required Bubble Tea v2
  full-screen menu, with views for each current server-facing CLI command and
  keyboard navigation through query fields and results; `/` now opens Search
  directly, and the help screen documents the shortcut in every shipped
  locale. `TERM=dumb` and
  non-terminal test streams retain the line-oriented fallback. TUI submission
  validation rejects missing and oversized lookup fields and unsupported match
  strategies. `display.mode` now validates and honors `auto`, `tui`, and the
  unavailable `gui` mode; `tui.enabled: false` keeps no-argument launches
  CLI-only. The Bubble Tea first-run setup now accepts and checks a server URL,
  optionally validates a token, and offers profile persistence plus setting
  the default server. `TERM=dumb` and terminals narrower than 40 columns now use a
  plain-line setup wizard with hidden token input, server and token validation,
  Save to configuration and Set as default choices, and the same persistence
  rules. Setup labels, prompts, instructions, and validation messages now have
  entries in all six shipped locales. TUI theme, mouse, and Unicode settings
  now follow `cli.yml`, including `NO_COLOR`, terminal and locale capability
  checks, and shared dark/light palettes. The TUI and setup wizard recalculate
  layout on resize; the client menu and setup use compact layouts for small
  terminals, enforce the documented minimum width, and support mouse selection
  where enabled. Lookup results support keyboard and mouse-wheel scrolling. All
  small-screen help now uses the compact localized shortcut guide and fits the
  active viewport; standard and larger terminals retain the full help text.
  Regression coverage checks both compact and micro breakpoints. The `g` and
  `G` keys move menu selection and result scrolling to the top and bottom; the
  full and compact help screens document them in all six locales. Current
  interactive TUI labels and input validation messages have matching
  keys in all six shipped locales. Input fields now validate while users type
  and prevent advancing from an invalid field. CLI color, shell, update-action,
  and interactive-server validation messages now use localized keys in all six
  locales. Server URL validation is localized in discovery and setup paths.
  The response cache now covers lookup, autodiscovery, update-discovery, and
  token-validation GET requests. Pager behavior, quiet/verbose output, stored
  flag defaults, and client log level/rotation/retention settings are wired
  through the CLI. Explicit server-candidate and updater failures now use
  localized message keys. Config/profile I/O and validation, discovery,
  update staging/replacement, and update-audit/log diagnostics now have
  matching keys in all six locales; the remaining client work is a source-wide
  user-facing string audit and completion of unrelated client contracts. The CLI does not print a
  startup banner, as required.
- [ ] Finish required update and service-management workflows for each
  supported operating system, including the Windows per-user updater and
  runtime verification of per-user watchdog and rollback behavior.
  CLI Windows replacement now renames the running image aside, rolls back if
  installing the sibling fails, and removes the previous image on the restarted
  process; Unix keeps atomic replacement. Scheduled server updates now use the
  privilege state captured at process startup, including after config reloads.
  A protected-staging verifier now opens the staged directory and files without
  following symlinks/reparse points, checks owner/type/size, refetches the exact
  official release checksum, and copies verified bytes into an owner-only
  install-directory file. Platform-specific server replacement primitives now
  preserve the current executable as a sibling `.previous`, refuse an existing
  backup, install only a sibling protected file, and restore the backup. The
  swap writes the private pending record before moving the executable and clears
  it only after a successful rollback. Focused Linux behavior tests and Windows
  cross-compilation pass. Unix root startup now calls the verifier before
  applying a staged release: the version selector must match the configured
  channel, release metadata must identify an official newer version, and the
  protected copy must match the independently fetched checksum. It then
  preserves the previous binary, writes pending state, removes staged files,
  and re-executes the candidate with the attempt environment marker. This path
  currently runs after audit logger startup rather than at the earliest
  specified step 7b point, and the system service account lookup is fixed to
  `dict`; Windows per-user runtime behavior remains unverified. Startup
  passes the service-account owner through staged-release, readiness-marker,
  and staging-cleanup validation. It validates the no-follow pending record
  and checks owner, regular-file type,
  private mode on Unix, size, and strict JSON fields. New server updates now
  check for an existing pending record before staging and leave the staged
  release untouched while recovery is
  pending. A candidate accepts only a `DICT_UPDATE_ATTEMPT` matching its
  running release and a matching pending record, starts a 60-second watchdog,
  probes local health after listeners start, and writes an exclusive mode-0600
  `{version}.ready` marker only after the probe passes. Focused tests cover the
  success and deadline paths. The latest full `make test` passes with 68.2%
  coverage, no vulnerabilities, and Docker HTTP/API/DICT integration checks;
  the focused `go test ./src ./src/svcmgr`, `golangci-lint run`, and Windows
  test-binary cross-compilation also pass. Manual
  `--update yes` now stages a selected official release, verifies its
  independently fetched checksum in the install directory, checks install
  ownership and write access, preserves the previous binary, records pending
  state, replaces the executable, and restarts it with the attempt environment
  marker. The Windows service updater now resolves the configured service
  account SID, assigns staged files and the one-shot attempt marker to that
  account, restarts through SCM, waits up to 90 seconds for readiness, and then
  finalizes or stops, rolls back, audits, and restarts the restored service.
  Per-user Windows updates now write a one-shot marker, launch the candidate,
  wait up to 90 seconds for readiness, then finalize or roll back. Unix manual
  updates detect an installed systemd
  user service or launchd agent, write a one-shot attempt marker, restart the
  service, wait up to 90 seconds for readiness, and finalize or roll back;
  without a user manager, they leave the marker for startup recovery. A direct
  user-owned Windows candidate records `update.installed` and removes its
  pending record, attempt marker, readiness marker and `.previous` after a
  successful local health check. Tests cover relaunch argument filtering,
  one-shot marker consumption, staged-file cleanup, and readiness-gated
  finalization. On a later startup, a matching ready marker now records
  `update.installed` and removes the pending record, marker, and `.previous`.
  Without readiness, startup records `update.rollback_started`, restores
  `.previous`, records `update.rolled_back` or `update.rollback_failed`, and
  restarts the restored binary. Windows pending-record reads now rely on the
  service account's effective read permission instead of requiring it to own
  the administrator-created record. Startup skips finalize/rollback unless
  the process is elevated or owns an owner-writable install, so a Windows
  service can consume the one-shot marker without modifying install files.
  The Windows service-management API now uses typed SCM start, stop, and query
  operations rather than parsing localized `sc.exe` output while waiting for a
  service to stop. The manual service updater now uses this control path for
  restart and rollback. A validated service-owned rollback notice is written
  after rollback audit events and before the restored service starts; the
  service consumes it once and sends the localized `update_failed` email with
  both versions, stage, and reason. Real service-manager and Windows per-user
  runtime recovery remain unverified. Startup can
  now consume an exclusive, version-bound `.attempt` marker by atomically
  renaming it to `.attempt.consumed` after validating its pending record; the
  elevated Windows service updater now creates this marker before SCM restart.
  Windows service runtime ACL behavior and per-user runtime recovery remain unverified.
  Only the binary-replacement step of a server
  update may run as root; update checks, branch selection, and state writes run
  as the service user.

## 6. Finish release readiness

- [ ] Complete required build metadata declarations for both server and client
  binaries; server metadata lives in `src/version.go` and client metadata now
  lives in `src/client/version.go`, both deriving RFC 3339 UTC `BuildDate` from
  `BuildEpoch`; both use `N/A` as the unset `CommitID`. Remaining release
  metadata and artifact checks are unfinished.
- [ ] Complete operational/security documentation and embedded asset
  attribution review, packaging and release artifact checks, E2E failure
  artifact collection, GitLab workflow-policy validation, Jenkinsfile
  validation against a configured controller, hosted CI execution, and
  publisher credential configuration.
- [ ] Verify PART 28 binary validation after the latest integration-suite
  changes. `tests/docker.sh` now covers the IDEA public API reads and lexical
  routes with JSON, plain-text, `.txt`, and browser/HTTP-tool negotiation,
  the IDEA server-rendered pages, source archive, contact submission rejection,
  and the debug operator-token matrix; Tor's loopback-protected status route
  also checks the operator token without exposing it. Run the Docker basic tier
  and the explicit Incus systemd/OpenRC lifecycle tiers; the newly expanded
  suite has not yet been verified against the running binaries.
- [ ] Re-run tests, lint, cross-platform builds, container checks, and relevant
  provider workflow validation after the remaining implementation is complete.
  The current full `make test` passed with 68.2% coverage, no vulnerabilities,
  and Docker HTTP/API/DICT/CLI/Tor/I2P integration; `DOCKER_TIMEOUT=7200
  DOCKER_CPUS=4 make build` completed for server and CLI across all eight
  configured OS/architecture pairs.
