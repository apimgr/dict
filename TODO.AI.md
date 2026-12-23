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
  AI.md methoded-table parser now validates the current template inventory,
  including optional paths, method lists and `{base}` prefixes; comparing that
  inventory bidirectionally with IDEA.md, the router and OpenAPI remains
  unfinished. The
  about, help, privacy, terms, and contact pages share localized data through
  matching REST routes and route-derived GraphQL fields. Homepage has its
  required REST schema and GraphQL field. GraphQL errors carry canonical codes
  and statuses. Dictionary REST, GraphQL, and OpenAPI share an allowlisted
  provenance model that excludes embedded file paths and checksum internals.
  Autodiscovery, the versioned API root, the unversioned health alias, the
  plain-text health route, GraphQL/OpenAPI aliases, and canonical archive
  errors are documented.
  The machine-only `/api/v1/server/auth/check` now checks operator and owner
  bearer credentials without updating token-use timestamps or returning the
  credential; the route is strict-rate-limited and has handler coverage.
  MCP Streamable HTTP, bearer gating, OpenAPI-derived read tools, aliases,
  and help routes are implemented. Route-aware CORS now supports wildcard,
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
  limits; browser-report and strict-operation counters still use local state.
  Strict limits now cover primary issue/revoke, browser restore,
  primary and linked reveal/rotate, and their web form routes; route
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
  shared cache use for token lookup, configured entry TTL,
  live cache reload, and Tor/I2P provider lifecycle data. Hourly request buckets
  are filtered against the rolling 24-hour window when a health snapshot is
  built, so no separate rolling-window refresh task is needed. Memory, Redis,
  and Valkey clients now initialize from the
  connection and TLS settings; cache health probes run every 30 seconds and
  outages report degraded status without exposing backend details. Ordinary
  request rate limits now use atomic Redis/Valkey weighted-window updates, and
  a cache outage switches them to SQLite-seeded local counters while exposing
  `features.cache.fallback` and degraded health. The fallback stays local until
  restart to avoid resuming against stale shared counters. Failed-authentication
  counters also use the atomic shared backend. Public API GET and HEAD responses
  now cache for 30 seconds by method, path, sorted query, negotiated format,
  and language; authorization, owner/session cookies, binary and protocol
  routes, errors, and private/no-store responses are excluded. Owner token
  lookup caching, cache recovery without restart, and general cache operations
  using the configured entry TTL remain unfinished. The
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

- [ ] Research and add eligible Apertium language resources, per-file
  LibreOffice/Aspell dictionaries, and additional dictionary, thesaurus, and
  reference datasets with verified terms, required notices, complete
  metadata, and source availability. The current eligible FreeDict editions
  and source archives are embedded and documented.

## 3. Complete the mandatory server baseline

- [ ] Complete file-backed configuration per `AI.md`: validate every
  spec-defined key, implement source-aware writes and `--config` source output,
  complete legacy-key migration, and finish Windows ACL behavior. The loader
  now uses ordered `server.d/` drop-ins, migrates or reads legacy `yaml.d/`,
  applies lower-layer fallback for null/empty/invalid values, seeds the listed
  init-only environment values on first run, and creates private
  `server.yml`/`secrets.yml`. Symlinked config directories and config files are
  followed, including dangling app-owned config links, and nested drop-in and
  asset links are read without changing target permissions. Per-file last-good
  retention, config/assets reload, and listener precedence are implemented.
  Still apply the full symlink rules to every app-owned path, implement
  migration of remaining credential keys into `secrets.yml`, source-aware
  writes and `--config` source output, complete legacy-key migration, and
  finish Windows ACL behavior. `server.token` migration now removes the
  legacy file entry, preserves unrelated YAML content, and keeps a byte-for-byte
  source backup.
  The operator guide documents this implemented subset; its full key reference
  is unfinished.
- [ ] Complete remaining server flags and workflows: service install/control,
  daemon mode, first-run setup, and maintenance/update
  commands, including the internal updater-only `DICT_UPDATE_ATTEMPT` marker.
  Mode/debug precedence and aliases, directory flags and precedence,
  Unix PID creation/stale detection/identity checks/cleanup, container and
  Windows PID skips, and the local HTTP/DICT status probe are implemented. PID
  enablement now uses AI.md's canonical `server.pid` key, and legacy
  `server.pidfile` values are rewritten with an exact `.bak` backup while
  preserving canonical-key precedence. The
  `--status` command now prints its health report and DICT listener result to
  stdout, returning an error for degraded, unhealthy, or unreachable state;
  the first-run HTTP port now selects and persists an unused 64000–64999 port
  outside application containers (port 80 inside them), including valid
  first-run `--port` and `PORT` overrides. Finish dual-port handling, port
  migration for existing incomplete config, PID ownership/platform status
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
  operator documentation required by `AI.md`. Common HTTP middleware now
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
  lockout and shared token-prefix/server-wide failure budgets. The complete
  AI.md conditional security-header matrix and browser validation remain
  unfinished. The `DB_*` and `CACHE_*`
  first-run seed values and credential-only `secrets.yml` filtering are in
  place; Unix-socket `CACHE_HOST` is stored separately from its username,
  password, and database, and ignores `CACHE_PORT`; the DB_HOST/DB_TOKEN
  mapping is aligned. DICT database operations now receive a command-scoped
  timeout context, and the timeout response gets a fresh bounded write
  deadline. The SQLite store now provides bounded read/write handles, WAL,
  transaction retries, idempotent creation of `server_state`, `rate_limits`,
  and `app_secrets`, and persistent `installation_secret` storage. The complete
  AI.md schema, remote database drivers, schema type mapping, and post-2038
  timestamp round-trip remain unimplemented. Malformed
  `server.token` and unreadable `secrets.yml` now keep startup available and
  fail operator authentication closed; health reports `server_token_invalid`
  and `secrets_unreadable`, including unreadable secrets after reload.
  Operator-token changes now
  apply to debug authentication on hot reload. `/debug/vars`, `/debug/routes`,
  `/debug/config`, `/debug/cache`, `/debug/db`, and `/debug/error500` require
  the operator token. The route inventory omits handler internals, the config
  view refreshes from merged settings with credentials redacted, cache
  counters report response-cache activity and health, and database statistics
  report reader/writer pool counts and health. The generated-token
  `config.secret_generated` audit
  event is pending the audit store. Every-start environment precedence, the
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
  system owner and active owners. The internal operator-authenticated
  `/debug/scheduler` endpoint reports persisted task state. The maintenance CLI
  now provides read-only `scheduler list`, `show`, and `history` views over
  persisted state and runs enabled tasks under the same durable lock and history
  contract as the server, refusing to overlap an active holder. Health now
  reports a scheduler check from the runner's atomic heartbeat and fails when
  the loop is absent, stale, or stopped. The CLI's `enable`/`disable` commands
  write the winning `server.yml` or `server.d/` source and update durable task
  state; the running task loop applies those changes on config reload. Remaining
  scheduler work includes CAPTCHA challenge cleanup and other required task
  handlers, audit, and failure notifications. The `healthcheck_self` task now
  probes the API health route on the bound listener, respects the configured
  base path, disables proxy use, accepts healthy and maintenance statuses, and
  uses a fixed 10-second timeout. Config reload now applies
  task enablement, schedule, and timeout to future runs while in-flight runs
  retain their original timeout. Retry-enabled tasks now persist up to three
  exponential retries through `next_run`, deriving the consecutive attempt
  count from retained history; interruptions do not trigger retries. Shutdown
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
  Full transaction rollback guarantees and
  root privilege dropping before CLI/maintenance writes are also unimplemented;
  only binary replacement during `--update yes` or the install step of
  `--maintenance update` may stay root; all other update and maintenance work
  must drop to the service user. The SQLite store has a transaction write
  helper, but no maintenance command or app-level persistence workflows yet.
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
  configured. CAPTCHA challenge cleanup is pending its database-backed
  challenge store. Token labels, notices, and preference copy now have
  translated entries in all shipped locales; user-facing test coverage for
  every web action remains unfinished.
  The versioned API primary-issuance
  route now returns a no-store owner token, rejects an already valid bearer
  credential with `409`, and consumes the strict rate limit. Full auth and
  owner-resource cascade counts and broader feature tables,
  migrations, remote drivers, and the complete database implementation remain
  unfinished.
- [ ] Complete shared terminal output policy: `NO_COLOR` and TTY-aware color
  parsing and `DICT_OUTPUT_*`/config gates are implemented, but shared emoji
  use and complete color application across commands are unfinished; client
  table headers now use ANSI only when the shared TTY/NO_COLOR policy enables
  color. The server
  uses the localized shared banner renderer and width-based layouts, including
  tested narrow-terminal wrapping that preserves long URLs; the CLI emits no
  startup banner, as required. Finish cross-platform terminal-width detection
  and resize-watcher integration, synchronization with a shared console logger,
  and overlay and SMTP startup integration.
- [ ] Complete provider CI/test/release workflows after all implementation
  gates and workflow requirements are satisfied. Expand tests to the new
  spec-driven contract: every observable ordered sequence, checklist behavior,
  MUST/NEVER rule, error, default, limit and UI state needs a rule-named test;
  current tests cover only the implemented portions.

## 4. Complete the browser and API experience

- [ ] Complete policy and contact behavior: the privacy page now renders the
  configured data-sharing, storage, cookie, third-party, sale, and retention
  disclosures. Still add Markdown content, contact forms, CAPTCHA and delivery,
  and the remaining preference and consent workflows. Contact pages now receive
  `noindex,nofollow` metadata and response headers, and shared page and health
  footers no longer link to the form as AI.md requires. The report chooser,
  type-specific forms, antispam flow, API mirror, delivery, and security entry
  point remain unfinished. The `page.contact.enabled` default and disabled
  behavior now return 404 from HTML and API reads. Terms and contact pages still
  provide baseline text.
- [ ] Finish search and entry behavior required by `AI.md`.
- [ ] Complete the shared template shell, navigation current-page and drawer
  behavior, remaining preferences/cookie controls, and CSS catalog/layer lint
  required by the latest `AI.md`. The router and the shared page path helper
  now honor `server.baseurl`; browser layout and JavaScript state coverage
  remain unfinished. The localized
  homepage API/HTML contract now includes the configured search action and an
  empty section list; the
  public-page service-worker cache, retry, variant, fallback, and update
  behavior includes one shared timeout budget for both navigation attempts.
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
  Current submit buttons share the localized busy state. Theme forms contain
  only the CSRF token and selected theme; the preferences page has its own
  control, and JavaScript updates the live theme only after a successful
  same-origin POST. The shared patterns still need their complete state gallery and
  browser-level layout coverage.
  Browser-level tests for the JavaScript states remain, and future contact,
  consent and preference forms must use this same contract.
  Functional homepage component sections are not implemented; the current
  IDEA.md declares none. Credential-safe copy controls, the feature-row class,
  complete component stylesheet catalog and `/debug/components` gallery, and
  page recovery checks remain. The consent banner now accepts or declines
  optional categories, the privacy page has a no-JavaScript granular form, and
  the handler stores a timestamped consent cookie with CSRF/origin checks.
  Theme preference writes are gated on Preferences consent and show a
  `consent_required=1` notice when blocked. Consent banner text, policy link,
  button labels and offered categories now use validated configuration with
  localized fallbacks. A conditional CCPA opt-out control and CSRF-protected
  writer are present on the privacy page. The `/server/preferences` page now uses one CSRF-protected form for theme, language, granular consent, and the conditional CCPA control, with Save/Cancel and a native Reset popover. Reset clears guest preference, consent, CCPA, and build cookies and sends `Clear-Site-Data: "storage"`; owner and CSRF credentials remain. The shared route retains the header theme-toggle contract. `compliance.consent_updated` events now record the granular value, policy version, actor, and client IP in the audit log without touching owner-token last-used metadata. All nine analytics providers now generate CSP-compatible scripts behind granular analytics consent; the same-origin script endpoint returns 404 without consent and on onion/I2P hosts. Provider combinations are validated as a group during config-layer merges; invalid higher-layer settings warn and preserve the previous complete provider configuration. Consent audit identity now substitutes `tor` for loopback on onion-host requests and accepts a transport-attached circuit ID as `tor:{circuit_id}`. The Tor backend listener, PROXY-protocol parser, and exact configured-onion detection remain unfinished.
- [ ] Complete translation parity for server CLI and client CLI, then audit
  all browser pages and controls for accessibility and mobile behavior. All
  application `http.Error` responses now resolve translated messages from the
  request locale; broader CLI and browser content parity remains open.
- [ ] Finish API schemas, error contracts, OpenAPI documentation, and
  GraphQL behavior to match the complete route inventory.

## 5. Complete the client application

- [ ] Implement the required first-run setup and interactive TUI/GUI behavior,
  remaining configuration and complete CLI command/flag contract. The client
  now checks candidates through `/api/autodiscover`, falls back through
  configured sources, prompts interactively when needed, and applies the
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
  `defaults.lang` and the `--lang` default now follow the documented `LANG`
  auto-detection behavior.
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
  keyboard navigation through query fields and results. `TERM=dumb` and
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
  current interactive TUI labels and input validation messages have matching
  keys in all six shipped locales. Input fields now validate while users type
  and prevent advancing from an invalid field. GUI artifact support and
  remaining client settings remain unfinished. The CLI does not print a
  startup banner, as required.
- [ ] Implement required update and service-management workflows for each
  supported operating system, including the Windows per-user updater and
  watchdog behavior, rollback, and minimum one-minute cache pruning interval.
  Only the binary-replacement step of an update may run as root; update checks,
  branch selection, and state writes run as the service user.

## 6. Finish release readiness

- [ ] Complete required build metadata declarations for both server and client
  binaries; both now derive `BuildDate` from `BuildEpoch`, while the remaining
  release metadata and artifact checks are unfinished.
- [ ] Complete operational/security documentation, dependency and embedded
  asset attribution review, packaging, and release checks.
- [ ] Re-run tests, lint, cross-platform builds, container checks, and relevant
  provider workflow validation after the remaining implementation is complete.
