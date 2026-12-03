# dict

`dict` is a self-hosted dictionary and lexical reference server written in Go.
It provides an RFC 2229 DICT listener on TCP 2628, a server-rendered browser
interface, a versioned JSON API, and a query-only GraphQL API. The UI supports
English, Spanish, French, Arabic, German, and Italian. Arabic pages use
right-to-left direction. The HTTP listener defaults to port 64580 locally and
can be configured independently from the DICT listener.

Bundled sources are intended to remain unchanged and read-only. Each source is
included only after its exact file, provenance, redistribution terms, and
required notices have been reviewed. Source data keeps its own license; the
project's MIT license applies to project code.

## Project status

The embedded corpus contains 40 FreeDict bilingual dictionaries covering
Afrikaans, Arabic, Catalan, Chinese, Czech, Welsh, English, Finnish, French,
German, Irish, Hindi, Italian, Japanese, Dutch, Portuguese, Russian, Spanish,
Swedish, and Turkish. Each source's
license, provenance, and original source archive are retained and listed in
[LICENSE.md](LICENSE.md). The corpus is read-only and included in the binary.
Additional researched sources remain candidates until their exact files and
terms are cleared. See [IDEA.md](IDEA.md) for product scope and source review,
[PLAN.AI.md](PLAN.AI.md) for implementation phases, and [AI.md](AI.md) for
implementation requirements.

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
