# Project Rules (PART 2, 3, 4)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never modify, normalize, or relicense bundled third-party datasets or content without verifying exact-file provenance and redistribution terms.
- Never treat attribution as permission to redistribute content or dependencies.
- Never infer project identity from the repository slug when `IDEA.md` has an explicit project variable.
- Never use Docker-only `/config` or `/data` paths as native platform defaults.
- Never use CGO-dependent libraries; supported binaries must build with `CGO_ENABLED=0`.
- Never derive project file paths from an assumed current working directory.
- Never mix user-editable config, app-managed data, logs, and backups in runtime directories.

## CRITICAL - ALWAYS DO

- Use MIT for project code and keep required third-party notices in `LICENSE.md`.
- For non-JSON bundled third-party content, record exact source, author/publisher, version, license, retrieval date, modifications, and required attribution before embedding.
- Keep each independently licensed dataset identifiable and preserve its source boundaries and required notices.
- Resolve `{project_name}` and `{project_org}` in this order: `IDEA.md` project variables, Git remote, then project path. Keep `{internal_name}` stable after setup.
- Treat the Git repository root as project root. Use absolute paths or explicitly enter the root in commands and scripts.
- Use platform-specific privileged and user paths from AI.md PART 4; reserve `/config` and `/data` for containers.
- Target Linux, FreeBSD, macOS, and Windows on amd64 and arm64 where required; build with `casjaysdev/go:latest`.
- Put user-editable configuration in `{config_dir}`, managed data in `{data_dir}`, logs in `{log_dir}`, and backups in `{backup_dir}`.
- Keep runtime data and build outputs outside the checkout or in the documented ignored runtime locations.

## Key Rules

- Follow exact project variables and path ownership across native and container deployments.
- Verify third-party source and license terms before adding bundled content.

For complete details, see AI.md PART 2, 3, 4.
