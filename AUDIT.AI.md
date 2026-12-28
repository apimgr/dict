# Project Audit

Started: 2026-12-22

## Pass 4: Documentation Completeness

- [x] Browser and source documentation: the documentation homepage lacked
  browser usage, and its source link named only the FreeDict catalog. Added the
  browser routes and preferences overview and linked both FreeDict and
  Apertium catalogs. Corrected README's GraphQL and MCP help paths and added
  the Apertium catalog link. The docs badge now targets the repository's docs
  tree; the client guide lists the current flags and their behavior.
- [x] Configuration and CLI documentation: corrected the stale terminal-policy
  claim, distinguished application secrets from file configuration, and
  clarified that built-in lexical CLI commands are public.

## Pass 5: Spec Compliance

- [ ] PART 27, AI.md 40269–44671: GitHub, GitLab, Gitea, Forgejo, and Jenkins
  now contain CI and stable, beta, devel, and Docker workflow/stage coverage.
  Provider syntax and workflow-policy validation, hosted CI execution, and
  publisher credentials remain unverified. GitHub E2E failure-artifact
  collection remains unfinished. See TODO.AI.md §6.
- [ ] Configuration baseline, AI.md "Configuration Files" and "Configuration
  Key Reference": the loader previously merged unknown keys; it now drops
  them with a file/line/key warning. The remaining configuration contract is
  unfinished: complete key-specific validation and secret-key coverage,
  exhaustive legacy-key migration, source-aware writes for remaining
  mutations, whole-app symlink resolution/repair, and the full operator key
  reference/source report (TODO.AI.md §3). Windows system-mode private ACL
  enforcement is implemented for the service identity and elevated admin
  processes; live Windows runtime verification remains open.
  Startup now enforces config-root, base-file, and regular drop-in modes before
  loading configuration. `Paths.Ensure` recursively repairs the required Unix
  private runtime trees and skips nested symlinks; complete whole-app symlink
  behavior remains open.

## Pass 1: Security

- [x] DICT response-size bound: framed status and MIME lines could push a
  response beyond the configured cap even when its text-body estimate fit.
  Preflight sizing now covers the complete successful wire response, with a
  regression test for an oversized definition response.
- [x] Browser-report rate-limit key generation ignored CSPRNG errors and could
  retain partially written bytes. Initialization now checks the read result,
  clears partial keys, logs failures, and has regression coverage.

- [ ] PART 10, AI.md 15586–16146: SQLite now has bounded read/write handles,
  WAL, transaction retries, persistent `installation_secret`, and the core
  server-state, rate-limit, app-secret, audit-mirror, scheduler, backup,
  update-check, owner, and token tables. The complete schema, remote database
  drivers, schema type mapping, post-2038 timestamp round-trip, and outage
  journal/replay/recovery synchronization remain unfinished (TODO.AI.md §3).
- [ ] PART 11–12, AI.md 16147–20063: shared Redis/Valkey enforcement covers
  ordinary read/write/health/global and failed-authentication limits. Browser
  report buckets remain local; selected strict-operation routes use the shared
  backend, but full strict-route coverage, cache recovery without restart, and
  scheduled/shared retention are unfinished, as are the full
  audit/security log and rotation requirements (TODO.AI.md §§1, 3).
- [ ] PART 13, AI.md 20064–21016: cached disk, database, and cache probes and
  maintenance/restart/shutdown reporting exist. Scheduled rolling-window
  refresh, scheduler checks, owner-token lookup cache, configured cache-entry
  TTL, live cache recovery, overlay provider lifecycle, and browser refresh/
  pause tests remain unfinished (TODO.AI.md §1).
- [ ] PART 14, AI.md 21017–24046: route registry, canonical error envelopes,
  lexical pagination/sorting, `.txt` negotiation, llms.txt, and substantial
  OpenAPI/GraphQL parity now exist. Full registry-owned request/response models,
  complete schema generation/filtering, remaining API filtering/rate-limit
  contracts, and protocol-specific error parity remain unfinished (TODO.AI.md
  §1). MCP now validates operator, primary-owner, and linked owner Bearer
  tokens through their respective existing token stores; owner-token MCP
  requests are no longer rejected or charged as authentication failures.
- [ ] GraphQL public reads: the security overview, disclosure policy, and
  acknowledgments REST reads had no GraphQL fields despite PART 14's public
  read mapping contract. Added typed fields, OpenAPI field declarations,
  request-aware private caching for host-dependent results, and regression
  coverage. The primary session still needs to run the test suite.
- [ ] PART 16, AI.md 24047–33852: localized public pages, search, pagination,
  themes, consent and preferences, contact reporting, security reports, and
  CAPTCHA providers are implemented in substantial part. Contact delivery had
  a second HTML body despite AI.md's plain-text-only rule; it now uses a
  text-only MIME body ([x] fixed). Remaining gaps include the full page/layout
  conformance matrix, vendored axe checks, security-mode browser coverage,
  complete component stylesheet and token audits, browser JavaScript states,
  and page recovery checks (TODO.AI.md §4). Contact validation and review
  errors resolve through locale keys.
  The contact spam maps sweep expired identities once per minute and cap each
  IP, email, strike, and ban map at 50,000 identities, evicting one existing
  entry for a new identity at capacity. Overlay-looking Host headers no longer
  bypass per-IP limits; the actual overlay providers and trusted runtime
  identities remain unfinished.
- [ ] PART 16 Security Headers / Permissions-Policy: there was no headless
  Chromium check for unrecognized Permissions-Policy features. Added an e2e
  test that asserts the default response header set, exercises child,
  financial, HIPAA/PCI-DSS and shared-memory profiles in Chromium, and fails
  on “Unrecognized feature” log entries. Added server-side mapping from a
  supplied profile to COOP, COEP, CORP and Referrer-Policy, with explicit
  effective settings taking precedence. IDEA.md currently declares no Header
  profile. First-run profile application/audit, app wiring for the server's
  GPC/DNT settings, translated privacy-signal notices across locale catalogs,
  per-feature Permissions-Policy declarations, and payment-page-only framing
  remain open. Server-side GPC/DNT opt-out behavior is implemented, including
  cookie/tracking suppression, preference-import protection, audit events and
  privacy-page notices. Primary verification is pending.
- [x] Pass 5: service-worker registration now requires installed-app or
  explicitly required use; ordinary tabs remove the app-scoped registration
  and caches. Update checks run on load, visibility return, reconnect, and
  hourly with `updateViaCache: none`.
- [ ] PART 18–21, AI.md 33853–40235: the durable runtime scheduler, CLI
  controls, configuration updates, and selected task handlers are implemented.
  Required built-in task handlers, GeoIP, metrics, backup, and restore services
  remain incomplete; schema tables alone do not implement them (TODO.AI.md
  §§1, 3).
- [ ] PART 31, AI.md 49331–51889: I2P provider lifecycle, health, scheduled recovery, and the
  loopback/operator-authenticated regeneration workflow are implemented. The
  Docker basic tier now verifies a real i2pd Model A bootstrap; real external
  SAM Model B container coverage remains open. Tor runtime management and
  operator controls are implemented in part; startup discovery,
  persistence of vanity progress across restarts, and real-process lifecycle
  coverage remain open (TODO.AI.md §3).
- [ ] PART 32, AI.md 51890–55390: the command-line lookup client, setup wizard,
  and current TUI views are implemented in part. IDEA.md selects no GUI
  artifact, and AI.md requires the configured `gui` mode to report that GUI is
  unavailable. Remaining client settings and command coverage, and
  per-platform auto-update/service management remain unfinished
  (TODO.AI.md §5). Explicitly provided empty `--server` values now fail
  validation instead of falling through to another candidate, with regression
  coverage.

## Passes 1–4 and 6

- [x] Pass 1: overlay-looking request `Host` values no longer bypass contact
  per-IP limits or strike bans. Expired anti-spam identities are swept once per
  minute, and the IP, email, strike, and ban maps each have a 50,000-identity
  cap with one existing entry evicted when a new identity arrives at capacity.
- [x] Pass 2: contact markup validation now rejects any closing BBCode tag,
  including `[/i]`, as required by AI.md.
- [x] Pass 3: contact form, CAPTCHA, content, fill-time, and review errors now
  resolve from the request locale instead of returning hardcoded English text.
- [x] Pass 4: the current `AI.md` and `IDEA.md` diffs were inspected. Their
  existing edits were preserved; no spec file was changed in this audit pass.
- [x] Pass 2 false positive cleared: `http.Error` appears only in the
  `localizedHTTPError` wrapper, whose inspected callers use translated
  `error.*` keys; no hardcoded HTTP error response finding remains.
- [ ] Not completed in this audit pass; the exhaustive input/data-flow and
  cross-cutting security review remains outstanding.
