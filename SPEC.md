# Project Technical Contracts

This file defines only project-specific contracts that `AI.md` does not
define. It does not waive or weaken any `AI.md` requirement.

## App reset

app_reset: true
reset_cutoff: 202701010828
set_by: specification

## RFC 2229 DICT service

The DICT listener implements RFC 2229 as published at
<https://www.rfc-editor.org/rfc/rfc2229>. RFC 2229 is an Informational RFC;
the service follows its required DICT behavior for interoperable clients.
Project-specific behaviors below resolve details the RFC leaves to servers.

### Listener and connection

- The core DICT listener is enabled by default and listens on the IANA DICT
  TCP port 2628 unless explicitly configured otherwise. It is an independent
  raw TCP listener, not an HTTP route or HTTP proxy target.
- Each accepted connection receives a valid `220` greeting with the `mime`
  capability and a syntactically valid message ID. The service does not
  advertise `auth` or SASL capabilities.
- Commands are case-insensitive, UTF-8, CRLF-terminated, and processed in
  order. A connection supports pipelined commands without discarding buffered
  input. Lines are limited to RFC 2229's 1024 characters and at most 6144
  octets. Invalid or oversized input receives a protocol error and cannot
  consume unbounded memory or hold resources indefinitely.
- Text responses use UTF-8 and CRLF line endings, dot-stuff a leading period,
  terminate multiline content with a single-dot line, and obey the RFC text
  line limit. After `OPTION MIME`, textual responses include the RFC default
  `text/plain; charset=utf-8` and `8bit` headers.
- Connections and individual commands have bounded read/write time and
  resource use. Normal disconnects and `QUIT` release all connection state.

### Required commands and responses

Implement all RFC 2229 required commands: `DEFINE`, `MATCH`, `SHOW DB` (and
`SHOW DATABASES`), `SHOW STRAT` (and `SHOW STRATEGIES`), `SHOW INFO`,
`SHOW SERVER`, `CLIENT`, `STATUS`, `HELP`, `QUIT`, and `OPTION MIME`. Use the
specified response codes and required response parameters, including the
`110`, `111`, `112`, `113`, `114`, `150`, `151`, `152`, `210`, `220`, `221`,
`250`, `550`, `551`, `552`, `554`, and `555` responses as applicable.

`AUTH`, `SASLAUTH`, and `SASLRESP` are optional RFC capabilities and are not
implemented. Do not advertise them. Return `502` for these recognized but
unimplemented commands. All databases are public and read-only.

### Database and search behavior

- `SHOW DB` lists every available source database in a stable order. Each
  source is a database with an identity and short description. `SHOW INFO`
  returns its source, edition, attribution, and licensing information.
- `DEFINE <database> <word>` returns all exact definitions from that database.
  `DEFINE ! <word>` searches databases in `SHOW DB` order through the first
  database with matches; `DEFINE * <word>` searches all databases.
- `MATCH` implements `exact` and `prefix`, which RFC 2229 requires. It also
  implements `substring`, `suffix`, `re`, `soundex`, and `lev` strategies.
  `regexp` aliases `re`; `levenshtein` aliases `lev`. The `.` strategy selects
  `lev`. Every result is returned in the RFC `database word` form and stable
  order. Matching is bounded; regular expressions use Go's linear-time
  regular expression engine and result counts are capped by configured
  response limits.
- `MATCH !` returns matches from the first database with any matches;
  `MATCH *` returns matches from every database, both in `SHOW DB` order.
- The `dict` virtual database resolves to the first-match behavior of `!`;
  `all` resolves to the all-database behavior of `*`. These virtual databases
  are listed in `SHOW DB` as regular databases, with their meaning documented
  in `SHOW INFO`.
- Exact matching is case-insensitive and Unicode-aware. It does not discard
  punctuation or fold whitespace unless a specific source's own lookup rules
  require that behavior. Source entries and source bytes are never changed.
- `SHOW SERVER` and `HELP` disclose the supported command and strategy set,
  project identity, and a pointer to the HTTP about page. They contain no
  machine-specific paths, credentials, or client query history.

### Source integrity and attribution

- Embedded upstream files are byte-for-byte unchanged and read-only. Parsers
  may read source formats at runtime, but any lookup/index metadata is
  maintained separately and does not replace or modify source files.
- Each embedded file is mapped by separate project metadata to one source
  record containing a stable source key, file identity, publisher or author,
  edition/version, canonical origin, retrieval date, license, required
  notices, languages, content type, and any modifications. For upstream
  files, the modifications value is `none`.
- Only exact files whose provenance and redistribution terms are verified
  and whose obligations can be met are included. Source metadata and required
  notices are included in `LICENSE.md` and the built-in attribution page.
