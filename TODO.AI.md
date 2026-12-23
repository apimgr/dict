# Implementation Tasks

Tasks follow `PLAN.AI.md` dependency order. Completed source catalog, core
lookup, HTTP/DICT listener baseline, initial web pages, source attributions,
and the first test/lint/build gates are not listed as unfinished work.

## 1. Complete product and protocol contracts

- [ ] Audit every `IDEA.md` route against `AI.md`; complete missing routes,
  request/response schemas, localized errors, and OpenAPI/GraphQL parity. The
  about, help, privacy, terms, and contact pages share localized data through
  matching REST routes and route-derived GraphQL fields. Homepage has its
  required REST schema and GraphQL field. GraphQL errors carry canonical codes
  and statuses. Dictionary REST, GraphQL, and OpenAPI share an allowlisted
  provenance model that excludes embedded file paths and checksum internals.
  Autodiscovery, the versioned API root, the unversioned health alias, the
  plain-text health route, GraphQL/OpenAPI aliases, and canonical archive
  errors are documented.
  MCP Streamable HTTP, bearer gating, OpenAPI-derived read tools, aliases,
  and help routes are implemented. Remaining work includes full own-origin and
  CORS allow-list resolution plus authorization, limit, and audit middleware
  integration. Health now returns ordered project/build/runtime metadata,
  status, feature and data-check shapes, live process-local request counters,
  compact uptime, localized HTML/text/JSON/GraphQL output, formatted frontend
  check/stat sections, and the 30-second refresh countdown with pause control.
  Health negotiation now follows AI.md's exact explicit-media-type priority,
  including q=0 and quality-order edge cases, and applies the documented
  browser, CLI, text-browser, and HTTP-tool fallbacks. General API `.txt`
  aliases and the route-model text serializer remain unfinished.
  The optional `/healthz` alias now follows
  `healthz.root.enabled` (default false). Remaining health work includes
  database-persisted counters and scheduled rolling-window refresh, real
  database/cache/disk/scheduler checks, maintenance/restart/shutdown state,
  and Tor/I2P provider lifecycle data. Browser-level coverage for refresh and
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
- [ ] Complete remaining server flags and workflows: baseurl, service
  install/control, daemon mode, first-run setup, and maintenance/update
  commands, including the internal updater-only `DICT_UPDATE_ATTEMPT` marker.
  Mode/debug precedence and aliases, directory flags and precedence,
  Unix PID creation/stale detection/identity checks/cleanup, container and
  Windows PID skips, and the local HTTP/DICT status probe are implemented;
  the first-run HTTP port now selects and persists an unused 64000–64999 port
  outside application containers (port 80 inside them), including valid
  first-run `--port` and `PORT` overrides. Finish dual-port handling, port
  migration for existing incomplete config, PID ownership/platform status
  details, and full signal-handler behavior.
- [ ] Complete security, logging, health, limits, database/cache connection
  handling, maintenance behavior, time-zone handling, NEL sampling, and
  operator documentation required by `AI.md`. The `DB_*` and `CACHE_*`
  first-run seed values and credential-only `secrets.yml` filtering are in
  place; Unix-socket `CACHE_HOST` is stored separately from its username,
  password, and database, and ignores `CACHE_PORT`; the DB_HOST/DB_TOKEN
  mapping is aligned. DICT database operations now receive a command-scoped
  timeout context, and the timeout response gets a fresh bounded write
  deadline. Database schema type mapping and the post-2038 timestamp
  round-trip remain unimplemented with the database layer. Malformed
  `server.token` and unreadable `secrets.yml` now keep startup available and
  fail operator authentication closed; health reports `server_token_invalid`
  and `secrets_unreadable`, including unreadable secrets after reload.
  Operator-token changes now
  apply to debug authentication on hot reload, and `/debug/vars` is protected
  by the operator token. The generated-token `config.secret_generated` audit
  event is pending the audit store. Every-start environment precedence, the
  remaining credential migrations, and the SQLite
  mirror's outage journal, replay, conflict handling, and recovery sync remain.
  SQLite URL resolution
  to a plain path, query rejection, transaction rollback guarantees, and
  root privilege dropping before CLI/maintenance writes are also unimplemented;
  only binary replacement during `--update yes` or the install step of
  `--maintenance update` may stay root; all other update and maintenance work
  must drop to the service user. The current app has no database write helper
  or maintenance command yet. When server logging is added, retain real client
  IPs in server records and never send the raw address to a third party.
- [ ] Implement the owner and token persistence/UI workflow required by
  `AI.md`, including restore-with-link as one database transaction: move the
  current owner's resources, relink its tokens and primary token, resolve
  per-owner uniqueness conflicts, enforce the linked-token limit atomically,
  and write the credential-free `token.merged` audit event. The global
  operator token now generates and persists once, migrates out of legacy
  configuration, fails closed when malformed or unreadable, and is disclosed
  only by its creating startup banner; the token line is inside every banner
  layout. The health endpoint reports `server_token_invalid` and
  `secrets_unreadable` configuration reasons.
  Owner-token persistence and the database implementation remain absent.
- [ ] Complete shared terminal output policy: `NO_COLOR` and TTY-aware color
  parsing and `DICT_OUTPUT_*`/config gates are implemented, but shared emoji
  use and actual color application across commands are unfinished. The server
  and CLI now share the localized banner renderer and width-based layouts,
  including tested narrow-terminal wrapping that preserves long URLs;
  finish cross-platform terminal-width detection and resize-watcher integration,
  synchronization with a shared console logger, and overlay and SMTP startup
  integration.
- [ ] Complete provider CI/test/release workflows after all implementation
  gates and workflow requirements are satisfied. Expand tests to the new
  spec-driven contract: every observable ordered sequence, checklist behavior,
  MUST/NEVER rule, error, default, limit and UI state needs a rule-named test;
  current tests cover only the implemented portions.

## 4. Complete the browser and API experience

- [ ] Complete policy and contact behavior: the privacy page now renders the
  configured data-sharing, storage, cookie, third-party, sale, and retention
  disclosures. Still add Markdown content, contact forms, CAPTCHA and delivery,
  and the remaining preference and consent workflows. Terms and contact pages
  currently provide baseline text and contact links.
- [ ] Finish search and entry behavior required by `AI.md`.
- [ ] Complete the shared template shell, navigation current-page and drawer
  behavior, remaining preferences/cookie controls, and CSS catalog/layer lint
  required by the latest `AI.md`. The localized homepage API/HTML contract now
  includes the configured search action and an empty section list; the
  public-page service-worker cache, retry, variant, fallback, and update
  behavior includes one shared timeout budget for both navigation attempts.
  The theme preference form now uses CSRF validation, a no-JS POST fallback,
  live theme enhancement, and generated runtime CSS for accent contrast and
  toast durations. The homepage now places the shared GET search form in its
  hero, and search and dictionary filters use the shared form, filter, and
  result patterns; pagination styles are cataloged but server-rendered web
  result paging is not implemented. API pagination is tracked under the API
  contract above. POST handlers remain available for Redirect/GET submissions.
  Current submit buttons share the localized busy state, and the
  theme form replays a processed submit ID for ten minutes with a configurable
  cache cap. The shared patterns still need their complete state gallery and
  browser-level layout coverage.
  Browser-level tests for the JavaScript states remain, and future contact,
  consent and preference forms must use this same contract.
  Functional homepage component sections are not implemented; the current
  IDEA.md declares none. Consent controls and their checkbox contract,
  credential-safe copy controls, the feature-row class, complete component
  stylesheet catalog and `/debug/components` gallery, required `X-Build`
  API/SSE responses, and
  page recovery checks remain. The latest theme JavaScript contract also
  requires posting the CSRF-protected preference form with `fetch` before
  changing the live theme class; the theme toggle requirement is implemented.
- [ ] Complete translation parity for server CLI and client CLI, then audit
  all browser pages and controls for accessibility and mobile behavior.
- [ ] Finish API schemas, error contracts, OpenAPI documentation, and
  GraphQL behavior to match the complete route inventory.

## 5. Complete the client application

- [ ] Implement the required first-run setup and interactive TUI/GUI behavior,
  remaining configuration and complete CLI command/flag contract,
  including exactly `DICT_SERVER_PRIMARY`, `DICT_SERVER_TIMEOUT`, `DICT_TOKEN`,
  `DICT_OUTPUT_FORMAT`, `DICT_OUTPUT_COLOR`, and `DICT_DEBUG` as client
  environment overrides; do not add a generic `DICT_*` mapping. The client
  now checks candidates through `/api/autodiscover`, falls back through
  configured sources, prompts interactively when needed, and prints the shared
  startup banner in interactive mode.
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
