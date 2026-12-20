# AI Assistant Rules (PART 0, 1)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never edit `AI.md`; it is the implementation source of truth. Update `IDEA.md` only when product behavior changes.
- Never guess product behavior, data, ownership, or ambiguous requirements. Read the spec and ask when it remains unclear.
- Never edit without reading the current file or create a duplicate before searching for an existing implementation.
- Never claim completion without running and checking the required verification.
- Never bypass security controls for convenience. Preserve or strengthen authentication, authorization, input validation, CSRF, CSP, rate limits, and least privilege.
- Never execute user input as shell, SQL, or code; parameterize queries and encode output for its context.
- Never expose secrets, stack traces, internal paths, host details, or credential existence in client responses or logs.
- Never use CGO-dependent Go dependencies or run Go toolchain commands on the host.

## CRITICAL - ALWAYS DO

- Read only relevant AI.md sections on demand and follow them exactly; AI.md defines implementation and IDEA.md defines product behavior.
- Before every topic change, inventory its names, synonyms, filenames, values, and rules across the project; read each hit and account for it.
- Read before editing, search before creating, keep changes task-scoped, and preserve existing user work.
- Validate all input by type, length, format, and range; reject unknown values and use parameterized database operations.
- Use `config.ParseBool()` or `config.IsTruthy()` for every boolean; never call `strconv.ParseBool()`.
- Test, inspect actual results, and iterate until the specified success check passes. Report only checks actually run.
- Keep files formatted with their project formatter, preserve one trailing newline, and leave no TODO/FIXME/HACK or commented-out implementation in committed code.
- Put unresolved implementation work in `TODO.AI.md`; it lists unfinished work only.
- Record the changed files and IDEA/README status in `.git/COMMIT_MESS` before `gitcommit`.

## Topic Inventory Rule (PART 0)

Search the whole project for the topic's identifiers, aliases, files, values, and rule words before editing. Read every match and classify it as change or keep with a reason. Update every authoritative occurrence, search again, and account for all remaining matches.

## Key Rules

- Treat Parts 0 and 1 as mandatory process and implementation rules for every task.
- Keep changes complete, scoped, verified, and documented before committing.

For complete details, see AI.md PART 0, 1.
