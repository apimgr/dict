# Implementation Plan

This plan implements the product defined in `IDEA.md` under the mandatory
baseline in `AI.md`. `AI.md` controls implementation requirements. Product
behavior stays in `IDEA.md`; protocol contracts not defined by `AI.md` belong
in `SPEC.md`.

## Dependency order

1. Reconcile product and protocol contracts before implementation.
2. Clear exact dataset files and distribution terms before embedding them.
3. Establish the application baseline and source catalog before adding lookup
   interfaces.
4. Implement and verify the DICT service and HTTP API before the browser UI
   that consumes those APIs.
5. Complete distribution, documentation, security, and release checks after
   all bundled sources and product flows are integrated.

## Phases

### 1. Resolve product and protocol contracts

- Read the relevant `AI.md` parts for project setup, server/API behavior, raw
  protocol listeners, embedded datasets, frontend, i18n, security, testing,
  packaging, and final compliance.
- Reconcile `IDEA.md` routes and requirements with those parts, retaining the
  required project API and page route inventories.
- Record the DICT protocol contract in `SPEC.md`: RFC 2229 command coverage,
  response framing and codes, database and strategy behavior, connection
  lifecycle, protocol errors, and interoperability expectations. Include only
  project-specific details not already defined by `AI.md` or RFC 2229.
- Define acceptance cases for standards interoperability and the product's
  read-only, offline lookup behavior.

**Exit conditions:** route inventories follow `AI.md`; the protocol contract
has no unresolved behavior that would require implementation guesses.

### 2. Clear and catalog distributable source files

- Turn every `IDEA.md` source candidate into an exact-file review: upstream
  edition and URL, file identity, language and content type, provenance,
  applicable license and notices, redistribution conditions, required source
  availability, and attribution.
- Review every member of the intended FreeDict, Apertium, LibreOffice, Aspell,
  Wiktionary, and wordnet collections individually. Do not treat a family,
  repository, package, or mirror license as blanket clearance.
- Keep sources on hold when provenance or redistribution terms are unclear;
  exclude commercial or otherwise uncleared content.
- Record selected-file metadata and required notices in the project’s source
  catalog and `LICENSE.md`. Keep project code licensing separate from dataset
  licenses and include license texts and corresponding source material when
  the dataset terms require them.
- Estimate aggregate embedded size and verify that chosen source terms permit
  distribution in the planned binary and release artifacts.

**Exit conditions:** every selected file has documented provenance, rights,
notices, and fulfillment steps; no on-hold source is selected for embedding.

### 3. Establish the Go server and distribution baseline

- Implement the mandatory Go server baseline and project structure in
  `AI.md`, including the single-binary, configuration, operating-system path,
  logging, security, health, versioning, and service requirements that apply.
- Establish the versioned HTTP API, generated API documentation, route drift
  checks, and required project documentation.
- Add the project’s internationalization and accessibility foundation, using
  the supported locale requirements in `AI.md` and the product language
  coverage in `IDEA.md`.
- Keep the HTTP service, DICT listener, and their configuration consistent
  with `AI.md`'s raw-listener and port rules.

**Exit conditions:** the required baseline runs as specified by `AI.md`,
configuration and operational behavior are documented, and route contracts
are represented in their required inventories.

### 4. Embed sources and implement lexical lookup

- Add only the cleared upstream files, unchanged, as embedded read-only
  assets. Preserve their filenames and source boundaries; do not normalize,
  convert, merge, annotate, correct, or translate them.
- Implement source catalog discovery and lookup adapters that read those
  assets without modifying them. Return source identity and attribution with
  results.
- Implement the product's dictionary listing, lookup, matching, and exact
  entry retrieval behavior through the versioned API contract.
- Implement the separate DICT service to the project `SPEC.md` contract and
  RFC 2229. Map supported DICT databases and matching strategies to the same
  read-only catalog and lookup behavior.
- Bound malformed, oversized, expensive, or slow requests according to the
  project threat requirements and `AI.md` security baseline.

**Exit conditions:** all selected sources remain byte-for-byte unchanged;
catalog and lookup behavior works offline; protocol interoperability cases
pass; unsafe or unsupported requests fail predictably.

### 5. Deliver the browser experience

- Build the responsive WebUI required by `AI.md` and the page contracts in
  `IDEA.md`.
- Complete dictionary browsing, language and content-type filtering, search,
  matching, entry display, and source attribution using the project API.
- Safely render untrusted corpus text, preserve readable source formatting,
  and provide useful empty, error, and not-found states.
- Complete translations and accessibility behavior for all required UI
  locales; distinguish interface language availability from dataset
  availability.

**Exit conditions:** all listed user-facing pages work on supported viewport
sizes, use the API successfully, show source attribution, and pass the
applicable accessibility and locale checks.

### 6. Complete distribution and release readiness

- Verify `LICENSE.md` lists the code license and every bundled source’s own
  license and required attribution without relicensing source data.
- Verify source availability, notices, and license texts accompany each
  distribution as required by the exact source terms.
- Complete README and operational documentation for the WebUI, DICT service,
  configuration, source catalog, language coverage, and offline behavior.
- Complete the `AI.md` test, lint, security, build, packaging, and release
  requirements. Verify the binary contains the intended sources and both
  listeners operate as documented.
- Add and validate CI only at the point required by `AI.md`, after the code and
  local gates are ready.

**Exit conditions:** all applicable `AI.md` final checks pass, distributable
artifacts include the required notices and source materials, and no selected
dataset lacks release-level rights evidence.
