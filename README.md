# dict

`dict` is a self-hosted dictionary and lexical reference server written in Go.
The project aims to provide RFC 2229 DICT service compatibility, a browser
interface, and a broad offline collection of dictionaries, thesauri, wordnets,
glossaries, and spelling references.

Bundled sources are intended to remain unchanged and read-only. Each source is
included only after its exact file, provenance, redistribution terms, and
required notices have been reviewed. Source data keeps its own license; the
project's MIT license applies to project code.

## Project status

Implementation is in progress. See [IDEA.md](IDEA.md) for product scope and
source review, [PLAN.AI.md](PLAN.AI.md) for implementation phases, and
[AI.md](AI.md) for implementation requirements.

## Requirements

- Go version specified by `AI.md`
- Docker for the maintained Go toolchain and container builds

## Development

Run the project targets from the repository root:

```sh
make help
make build
make test
```

Builds and tests run in the Go toolchain container as required by `AI.md`.
Generated binaries and test output are written outside the source tree.

## License

Project code is licensed under the MIT License. Bundled reference data and
third-party dependencies retain their respective licenses and notices, listed
in [LICENSE.md](LICENSE.md).
