# Project Audit

Started: 2026-12-22

## Pass 5: Spec Compliance

- [ ] PART 10, AI.md 15442–16001: SQLite now has bounded read/write handles,
  WAL, transaction retries, persistent `installation_secret`, and the core
  server-state, rate-limit, app-secret, audit-mirror, scheduler, backup,
  update-check, owner, and token tables. The complete schema, remote database
  drivers, schema type mapping, post-2038 timestamp round-trip, and outage
  journal/replay/recovery synchronization remain unfinished (TODO.AI.md §3).
- [ ] PART 11, AI.md 16001–18382: shared Redis/Valkey enforcement covers
  ordinary read/write/health/global and failed-authentication limits. Browser
  report and strict-operation limits remain local, cache recovery without
  restart and scheduled/shared retention are unfinished, as are the full
  audit/security log and rotation requirements (TODO.AI.md §§1, 3).
- [ ] PART 13, AI.md 19916–20869: cached disk, database, and cache probes and
  maintenance/restart/shutdown reporting exist. Scheduled rolling-window
  refresh, scheduler checks, owner-token lookup cache, configured cache-entry
  TTL, live cache recovery, overlay provider lifecycle, and browser refresh/
  pause tests remain unfinished (TODO.AI.md §1).
- [ ] PART 14, AI.md 20869–22922: route registry, canonical error envelopes,
  lexical pagination/sorting, `.txt` negotiation, llms.txt, and substantial
  OpenAPI/GraphQL parity now exist. Full registry-owned request/response models,
  complete schema generation/filtering, remaining API filtering/rate-limit
  contracts, and protocol-specific error parity remain unfinished (TODO.AI.md
  §1).
- [ ] PART 16, AI.md 23894–32873: localized public pages, search, pagination,
  theme preference handling, and shared browser patterns are implemented.
  Remaining gaps include navigation state, consent and preference controls,
  contact delivery/CAPTCHA, copy controls, the complete component stylesheet
  catalog and debug gallery, page recovery checks, and browser-state coverage
  (TODO.AI.md §4).
- [ ] PART 18–21, AI.md 33681–36455: runtime scheduler, GeoIP, metrics, backup,
  and restore workflows remain incomplete. Database scheduler/backup tables do
  not implement these services (TODO.AI.md §§1, 3).
- [ ] PART 31, AI.md 49004–51563: Tor/I2P provider lifecycle and operator
  workflows remain unimplemented; health currently exposes disabled provider
  state (TODO.AI.md §1).
- [ ] PART 32, AI.md 51563–54777: the command-line lookup client, setup wizard,
  and current TUI views are implemented in part. GUI artifact support, remaining
  client settings and command coverage, and per-platform auto-update/service
  management remain unfinished (TODO.AI.md §5).

## Passes 1–4 and 6

- [ ] Not completed in this audit pass; the exhaustive input/data-flow and
  cross-cutting security review remains outstanding.
