# Service Rules (PART 23, 24)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never run privileged service or host operations directly from ordinary application request paths.
- Never grant broader privilege than the exact operation requires.
- Never report a service operation as successful before checking its result.

## CRITICAL - ALWAYS DO

- Use the specified privilege-escalation boundary and validate every requested operation.
- Support the service managers and operating systems required by the project.
- Make service installation, status, start, stop, and restart behavior explicit and testable.
- Return actionable errors when privilege or service-manager support is unavailable.

## Key Rules

- Keep service configuration and runtime paths aligned with PART 4 and PART 5.
- Do not assume systemd; follow the documented manager detection and fallback rules.
- Keep privileged helper interfaces narrow and reject unrecognized commands.

For complete details, see AI.md PART 23, 24.
