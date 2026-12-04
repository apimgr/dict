# Implementation Tasks

Tasks follow `PLAN.AI.md` dependency order. Completed source catalog, core
lookup, HTTP/DICT listener baseline, initial web pages, source attributions,
and the first test/lint/build gates are not listed as unfinished work.

## 1. Complete product and protocol contracts

- [ ] Audit every `IDEA.md` route against `AI.md`; complete missing routes,
  request/response schemas, localized errors, and OpenAPI/GraphQL parity.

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
  `server.yml`/`secrets.yml`. Symlink containment, per-file last-good retention,
  config/assets reload, and listener precedence are implemented. The operator
  guide documents this implemented subset; its full key reference is unfinished.
- [ ] Complete remaining server flags and workflows: baseurl, service
  install/control, daemon mode, first-run setup, and maintenance/update
  commands, including the internal updater-only `DICT_UPDATE_ATTEMPT` marker.
  Mode/debug precedence and aliases, directory flags and precedence,
  Unix PID creation/stale detection/identity checks/cleanup, container and
  Windows PID skips, and the local HTTP/DICT status probe are implemented;
  finish PID ownership/platform status details and full signal-handler behavior.
- [ ] Complete security, logging, health, limits, cache/database defaults,
  maintenance behavior, time-zone handling, NEL sampling, and operator
  documentation required by `AI.md`.
- [ ] Complete provider CI/test/release workflows after all implementation
  gates and workflow requirements are satisfied.

## 4. Complete the browser and API experience

- [ ] Complete policy and contact behavior: the privacy page now renders the
  configured data-sharing, storage, cookie, third-party, sale, and retention
  disclosures. Still add Markdown content, contact forms, CAPTCHA and delivery,
  and the remaining preference and consent workflows. Terms and contact pages
  currently provide baseline text and contact links.
- [ ] Finish search and entry behavior required by `AI.md`.
- [ ] Complete translation parity for server CLI and client CLI, then audit
  all browser pages and controls for accessibility and mobile behavior.
- [ ] Finish API schemas, error contracts, OpenAPI documentation, and
  GraphQL behavior to match the complete route inventory.

## 5. Complete the client application

- [ ] Implement the required first-run setup and interactive TUI/GUI behavior,
  server selection, configuration, and complete CLI command/flag contract,
  including exactly `DICT_SERVER_PRIMARY`, `DICT_SERVER_TIMEOUT`, `DICT_TOKEN`,
  `DICT_OUTPUT_FORMAT`, `DICT_OUTPUT_COLOR`, and `DICT_DEBUG` as client
  environment overrides; do not add a generic `DICT_*` mapping.
- [ ] Implement required update and service-management workflows for each
  supported operating system.

## 6. Finish release readiness

- [ ] Complete operational/security documentation, dependency and embedded
  asset attribution review, packaging, and release checks.
- [ ] Re-run tests, lint, cross-platform builds, container checks, and relevant
  provider workflow validation after the remaining implementation is complete.
