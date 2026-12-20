# CI/CD Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never make CI depend on running the Makefile as its workflow.
- Never expose secrets in logs, workflow files, artifacts, or command arguments.
- Never use unpinned third-party actions or silently skip required security checks.
- Never configure workflows for a provider that does not own the repository.

## CRITICAL - ALWAYS DO

- Use the repository provider's required workflows and preserve required triggers and permissions.
- Pin actions as specified and keep their integrity metadata current.
- Run required build, test, security, and artifact checks in CI.
- Use least-privilege workflow permissions and protected secret handling.

## Key Rules

- Keep workflow behavior consistent with the project Makefile and container toolchain without invoking Make as CI.
- Validate workflow syntax and policy requirements before commit.

For complete details, see AI.md PART 27.
