# Testing Rules (PART 28, 29, 30)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never run host-affecting tests on the host; use the required container, VM, or namespace.
- Never write, replace, move, or delete files under `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`, `/var`, `/opt`, or `/boot` during AI, test, or build work.
- Never use production or development compose files for AI testing.
- Never put runtime data, test databases, logs, or disposable output in the checkout.
- Never leave user-facing strings untranslated or render raw missing translation keys.
- Never put non-documentation content in `docs/`.

## CRITICAL - ALWAYS DO

- Follow PART 28's test locations, temp-directory rules, isolation, and verification procedures.
- Put fake command shims only in a `set -u` script's checked `mktemp` directory under the project temp tree; verify its resolved path before writing and set `PATH` only for the child.
- Use a container with Bash installed for Bash scripts; Alpine defaults to BusyBox `sh`.
- Cover project behavior across the specified test tiers and test failure handling.
- Keep documentation publishable with MkDocs Material and the required reference pages.
- Translate all human-readable application strings and keep locale keys in parity with English.
- Support required languages, fallback behavior, accessibility, and RTL layout as specified.

## Key Rules

- Read the relevant test and documentation procedures before running checks.
- Keep docs accurate when configuration, API, CLI, security, or user-facing behavior changes.
- Browser E2E remains on-demand and is not part of the commit gate.

For complete details, see AI.md PART 28, 29, 30.
