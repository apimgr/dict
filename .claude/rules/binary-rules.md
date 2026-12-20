# Binary Rules (PART 7, 8, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never ship a Go runtime or require external runtime dependencies for the core binary; embed only appropriate static assets and build with `CGO_ENABLED=0`.
- Never embed frequently changing security databases; keep them under `{data_dir}` and update them atomically.
- Never hand-roll server flag parsing or add unlisted top-level server flags.
- Never write errors, warnings, or diagnostics to stdout; never mix diagnostics into JSON output.
- Never let `NO_COLOR` be overridden. Pipes and `TERM=dumb` receive no ANSI or emoji output; only `--color=on` may override `TERM=dumb` on a TTY.
- Never show an internal project name instead of the actual executable name in help, version, or user-facing errors.
- Never use server-mode paths for the CLI's default state; client state belongs to the invoking user's profile.
- Never store CLI credentials in a file more permissive than user-only access.
- Never call `strconv.ParseBool()` for CLI booleans.

## CRITICAL - ALWAYS DO

- Build the server and companion CLI from the same project and version; use `{project_name}` internally and the executable basename for display.
- Send the binary-specific User-Agent on every outbound request.
- Make no-argument server startup initialize missing files/directories and run in the foreground with a banner.
- Handle SIGTERM, SIGINT, and SIGQUIT gracefully; ignore SIGHUP because configuration reload is watcher-driven.
- Use the stdlib `flag` package for server flags and pre-scan command-specific help before parsing value-taking flags.
- Put requested data and normal output on stdout; put errors, warnings, usage failures, skips, and fatal diagnostics on stderr. Return an appropriate nonzero exit code with a reason.
- Support the specified server flags and command forms without adding top-level flags.
- Make CLI `--help`, `--version`, and nested help privilege-free and immediate.
- Support CLI `--server`, `--token`, `--config`, `--format`, `--color`, `--lang`, and debug behavior per the flag reference; use shared truthy/falsey parsing.
- Resolve CLI server address using the canonical precedence and check `/api/autodiscover` before accepting it.
- Keep client config user-private, keep secrets out of output, and require confirmation for destructive commands.
- Respect output format, TTY, `NO_COLOR`, and locale rules; machine-readable stdout contains only the requested document.

## Key Rules

- Keep CLI flags, environment variables, defaults, and output behavior synchronized with AI.md.
- Route terminal output through shared localized, color-aware output helpers.

For complete details, see AI.md PART 7, 8, 32.
