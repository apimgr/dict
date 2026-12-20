# Docker Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never run production or development compose files during AI testing.
- Never put runtime volumes or generated artifacts in the project checkout.
- Never ship build tools, credentials, or unnecessary packages in the runtime image.
- Never use mutable or unpinned image inputs where PART 26 requires pinned inputs.

## CRITICAL - ALWAYS DO

- Use the prescribed multi-stage build and minimal runtime image.
- Run as a non-root user unless a documented capability requires otherwise.
- Keep image build context, labels, health checks, and architecture support aligned with the spec.
- Use only the test compose workflow permitted by PART 28, with runtime data under project-scoped temp storage.

## Key Rules

- Keep Dockerfile and compose files in their prescribed directories and names.
- Verify image behavior and security using the project-defined container checks.

For complete details, see AI.md PART 26.
