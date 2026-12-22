# Project Audit

Started: 2026-12-22

## Pass 5: Spec Compliance

- [ ] PART 10, AI.md 15403–15962: database manager, schema lifecycle, connection
  pools, and transactions are required; no database package or connection layer
  exists in `src`.
- [ ] PART 11, AI.md 15962–18342: mandatory rate limiting, audit/security logs,
  log rotation, privacy headers, reporting endpoints, and request-context
  validation are not implemented by the current server middleware.
- [ ] PART 13, AI.md 19876–20829: core `database`, `cache`, `disk`, and
  `scheduler` checks are required; `healthSnapshot` only checks whether the
  dictionary catalog is non-empty.
- [ ] PART 13, AI.md 20650–20745: request totals must persist in the database,
  rolling buckets must be refreshed by the scheduler, and status precedence
  includes shutdown, maintenance, restart, and critical-check states; current
  request counters are in-memory and those lifecycle states are absent.
- [ ] PART 14, AI.md 20829–22878: the complete route inventory, consistent
  envelopes, pagination, filtering, sorting, rate-limit classes, and GraphQL /
  OpenAPI parity are required; the current route set is partial and TODO.AI.md
  already records incomplete parity.
- [ ] PART 16, AI.md 23846–32819: complete navigation, preference/consent
  controls, component gallery and stylesheet catalog, required `X-Build`
  responses, contact workflow, and browser-state coverage are required; TODO.AI.md
  records these as unfinished and no matching full implementations were found.
- [ ] PART 18–21, AI.md 33627–36401: scheduler, GeoIP, metrics, backup, and
  restore workflows are required; those service implementations are absent from
  the current Go source tree.
- [ ] PART 31, AI.md 48916–51475: Tor/I2P providers, lifecycle reporting, and
  operator status workflows are required; current health returns disabled
  overlay placeholders and no provider implementations exist.
- [ ] PART 32, AI.md 51475–54689: the complete client command, interactive TUI,
  and per-platform update/service workflows are required; TODO.AI.md lists
  first-run, TUI/GUI, and updater gaps.

## Passes 1–4 and 6

- [ ] Not completed in this audit pass; the exhaustive input/data-flow and
  cross-cutting security review remains outstanding.
