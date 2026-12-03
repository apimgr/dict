# Implementation Tasks

Tasks follow `PLAN.AI.md` dependency order. Completed source catalog, core
lookup, HTTP/DICT listener baseline, initial web pages, source attributions,
and the first test/lint/build gates are not listed as unfinished work.

## 1. Complete product and protocol contracts

- [ ] Audit every `IDEA.md` route against `AI.md`; complete missing routes,
  request/response schemas, localized errors, and OpenAPI/GraphQL parity.
- [ ] Finish RFC 2229 interoperability coverage for required commands,
  response codes, `OPTION MIME`, line limits, and malformed input.

## 2. Expand the verified lexical corpus

- [ ] Research additional dictionary, thesaurus, and reference datasets;
  include only exact editions with verified redistribution terms, required
  notices, and source-availability duties.
- [ ] Add each eligible source unchanged with complete file-level metadata,
  license attribution, source archive access, and built-in attribution.

## 3. Complete the mandatory server baseline

- [ ] Complete file-backed configuration per `AI.md`: validate every
  spec-defined key (the current loader validates keys with declared defaults),
  retain last-good files on reload, hot reload configuration and assets,
  migrate legacy/area settings, and finish private-permission behavior for
  read-only mounts and Windows ACLs. The loader now handles ordered merging,
  duplicate/null/type diagnostics, in-tree drop-in symlinks, first-run
  `server.yml`, and listener precedence.
- [ ] Complete remaining server flags and workflows: baseurl, service
  install/control, daemon mode, first-run setup, and maintenance/update
  commands. Mode/debug precedence and aliases, directory flags and precedence,
  Unix PID creation/stale detection/identity checks/cleanup, container and
  Windows PID skips, and the local HTTP/DICT status probe are implemented;
  finish PID ownership/platform status details and full signal-handler behavior.
- [ ] Complete security, logging, health, limits, cache/database defaults,
  maintenance behavior, and operator documentation required by `AI.md`.
- [ ] Complete provider CI/test/release workflows after all implementation
  gates and workflow requirements are satisfied.

## 4. Complete the browser and API experience

- [ ] Implement remaining required server pages and settings behavior,
  including preferences, privacy, terms, and contact where `AI.md` requires
  them; finish search and entry behavior.
- [ ] Complete translation parity for server CLI and client CLI, then audit
  all browser pages and controls for accessibility and mobile behavior.
- [ ] Finish API schemas, error contracts, OpenAPI documentation, and
  GraphQL behavior to match the complete route inventory.

## 5. Complete the client application

- [ ] Implement the required first-run setup and interactive TUI/GUI behavior,
  server selection, configuration, and complete CLI command/flag contract.
- [ ] Implement required update and service-management workflows for each
  supported operating system.

## 6. Finish release readiness

- [ ] Complete operational/security documentation, dependency and embedded
  asset attribution review, packaging, and release checks.
- [ ] Re-run tests, lint, cross-platform builds, container checks, and relevant
  provider workflow validation after the remaining implementation is complete.
