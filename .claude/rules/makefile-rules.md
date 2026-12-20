# Makefile Rules (PART 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never use Make as the CI/CD workflow; CI must use its provider workflow directly.
- Never write binaries, coverage, or other build output into the checkout.
- Never make a target silently ignore a failed command.

## CRITICAL - ALWAYS DO

- Keep Make targets for local development and follow the prescribed target names and behavior.
- Use absolute project paths in shell commands and project-scoped temporary output locations.
- Make targets fail on errors and provide clear help/documentation for available targets.
- Keep build and test commands consistent with the supported container toolchain.

## Key Rules

- Preserve the required version, build flags, cross-platform targets, and release paths from PART 25.
- Avoid duplicate or conflicting Make invocations in one project.

For complete details, see AI.md PART 25.
