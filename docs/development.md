# Development

## Requirements

Development builds use the maintained `casjaysdev/go:latest` Docker toolchain.
Docker is required. Build products, caches, test data, and coverage output are
kept in the project-scoped temporary directory outside the checkout.

## Build and verify

From the repository root:

```sh
make help
make build
make test
```

`make build` produces the server and CLI for the configured release targets.
`make test` runs Go analysis, vulnerability checks, unit tests, coverage, and
the basic Docker integration suite. `tests/incus.sh` runs the broader
systemd/OpenRC service suite when Incus is available. `tests/e2e.sh` runs the
browser checks on demand.

`make test` checks the OpenAPI and GraphQL snapshots against the registered
routes and schema; it fails on drift and does not rewrite the checkout. After
an intentional API contract change, generate review candidates in the
project-scoped temporary directory:

```sh
project_tmp="${TMPDIR:-$HOME/.local/tmp}/apimgr/dict"
mkdir -p "$project_tmp/runs"
candidate_dir="$(mktemp -d "$project_tmp/runs/api-snapshot-XXXXXX")"
docker run --rm --name "dict-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')" \
  -v "$PWD:/app:ro" -v "$project_tmp:$project_tmp" -w /app \
  -e PROJECT_TMP_DIR="$project_tmp" \
  -e DICT_API_SNAPSHOT_DIR="$candidate_dir" \
  casjaysdev/go:latest go test ./src/server \
  -run '^TestWriteAPISnapshotCandidates$' -count=1
diff -u src/swagger/openapi.json "$candidate_dir/openapi.json"
diff -u src/graphql/schema.graphql "$candidate_dir/schema.graphql"
```

After reviewing a candidate, explicitly copy it to its declared snapshot path
and rerun `make test`. Remove the exact candidate directory when the review is
complete.

`tests/database_compatibility.sh` is a separate manual suite, scheduled at
least quarterly by supported CI providers and run after database driver,
schema, or date/time mapping changes. It stays outside `make test` and normal
push and pull request gates. Configure only disposable local SQL endpoints and
ephemeral test credentials; never point it at production or managed databases.

Run lint and test commands through the session wrapper when working in this
repository:

```sh
bash "$HOME/.codex/hooks/test-lint-run.sh" both -- make test
```

Do not write generated binaries or runtime data into the source tree.

## Project structure

- `src/` contains the server, client, protocol, configuration, and UI code.
- `docs/` contains user, operator, and integrator documentation.
- `tests/` contains executable integration scripts; Go unit tests are beside
  the packages they cover.
- `src/data/freedict/catalog.json`, `src/data/apertium/catalog.json`, and
  `src/data/oewn/catalog.json` record the embedded source metadata.

## Changes and review

Read `AI.md` and `IDEA.md` before changing behavior. `AI.md` defines the
implementation requirements and `IDEA.md` defines product behavior. Preserve
embedded source files byte-for-byte and update documentation when runtime
behavior or configuration changes. Do not add credentials or private data.

## Licensing

Project code is MIT licensed. Embedded dictionary data and dependencies retain
their own license terms and notices. Review `LICENSE.md` and the exact source
catalog entries when changing bundled data.
