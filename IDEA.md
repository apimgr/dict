## Project description

A Go-based, self-hosted replacement for the `dictd` dictionary server and a broad, browser-accessible lexical reference service. It serves DICT clients over TCP and provides a complete web interface for dictionary and thesaurus lookups. The bundled reference collection is embedded in the application binary so the service works without installing separate databases or relying on an external lookup service.

## Project variables

project_name: dict
project_org: apimgr
internal_name: dict
internal_org: apimgr
maintainer_name: apimgr
owner_token_cookie_suffix: unmmmcrg

## Business logic

### Product scope & non-goals

- Replace `dictd` for native clients with an interoperable DICT service conforming to RFC 2229, including its definition, matching, and database discovery features. Its listener is controlled by `dictd.enabled`, `dictd.address`, and `dictd.port`; it is enabled by default as a core interface and can be disabled with a restart.
- Provide a browser interface for searching, reading, and browsing entries and sources in the bundled reference collection.
- Let visitors choose a dark, light, or system-matched display theme, saved as a browser preference.
- Keep previously visited public browser pages available during network loss or brief service interruptions, and show a localized recovery page when no cached copy is available. Private and form-bearing pages are never available offline.
- Let visitors review each source's provenance and license and obtain the original source archive and notices needed to exercise the source's redistribution rights.
- Provide a self-hosted alternative for dictionary, translation dictionary, thesaurus, and other lexical reference lookups. The intended collection includes monolingual dictionaries, bilingual dictionaries, wordnets and synonym networks, synonyms and related-word references, specialized glossaries, acronyms, word lists, and spell-checking lexicons where suitable redistributable sources exist.
- Maximize the useful bundled reference collection across dictionaries, translation lists, thesauri, wordnets, terminology, and spelling lexicons by including every exact source file whose provenance and redistribution terms can be verified and satisfied. Bundle each source in the application binary unchanged and read-only; no runtime lookup service or separately installed dictionary files are required.
- The web interface and other user-facing project strings support at least every language required by `AI.md`: English (`en`), Spanish (`es`), French (`fr`), Arabic (`ar`), German (`de`), and Italian (`it`). Dictionary content language coverage is separate: prioritize reference data in these languages and useful language pairs, then add other well-sourced languages as available. A UI translation does not imply that dictionary content exists in that language.
- Do not modify bundled source data, accept user edits to bundled dictionaries, or depend on third-party lookup services at runtime. Do not include a source whose specific redistribution rights or provenance cannot be established.

### Homepage

```yaml
title: Offline dictionary
description: Search read-only dictionaries and lexical references hosted on this server.
actions:
  - id: search
    label: Search dictionaries
    url: /search
    primary: true
sections: []
```

### Roles & permissions

- Dictionary visitors can use public, read-only lookups through the DICT service, REST API, and browser interface.
- Operators deploy and configure the self-hosted service. Bundled source contents remain read-only; operator configuration does not edit or relicense them.

### DICT service logs

The DICT listener uses service id `dict` and has two protocol-specific log streams under `logging.dir`:

| Stream id | File default | Format default | Records |
|-----------|--------------|----------------|---------|
| `access` | `dict-access.log` | `json` (JSON Lines) | Completed DICT commands, including remote peer, command name, response status, outcome, and elapsed time. |
| `error` | `dict-error.log` | `json` (JSON Lines) | Rejected commands and protocol, server, or peer I/O failures, including remote peer, command name when known, response status when available, and a stable error category. |

Neither stream records lookup terms, raw command lines, response bodies, credentials, or secret material. Values are encoded as JSON and each event occupies one line. Both streams use the common log rotation, retention, compression, and private-file rules. Their file settings accept only a safe basename inside `logging.dir`; the format setting accepts `json` only.

### Data model & sensitivity

- A reference source has a stable database identity, language coverage, content type, publisher or author, edition, source, license, and required attribution.
- A reference entry belongs to a source and contains the source's original lexical content, such as headwords, definitions, translations, pronunciations, synonyms, relations, and other fields supplied by that source.
- Bundled reference content and its license metadata are public. Lookup terms and match queries may reveal sensitive interests and are treated as user-supplied, non-public input.

### Trust boundaries & external services

- DICT commands, HTTP requests, search terms, matching expressions, and all text read from a bundled corpus are untrusted input. Corpus text is content, never executable markup or code.
- Source publishers and maintainers are external upstreams. A source is trusted for redistribution only to the extent that its exact file, provenance, and license have been verified; the text itself remains untrusted for rendering and query processing.
- No external dictionary, translation, thesaurus, or other lookup service is required at runtime. If an upstream source becomes unavailable or its rights cannot be verified, that source is omitted from the collection; the remaining bundled sources continue to work offline.

### Threat model & abuse cases

| Asset or abuse case | Required product behavior |
|---------------------|---------------------------|
| Integrity of reference files and source license conditions | Keep source files unchanged and read-only; preserve source identity and notices; omit files whose redistribution rights are uncertain. |
| Malformed DICT commands, expensive matching expressions, oversized requests, or slow clients | Reject invalid requests safely and bound query work, response size, and connection resource use. |
| Scraping or request floods that threaten service availability | Apply the abuse controls required by `AI.md` while keeping ordinary public lookup available. |
| Corpus text containing markup, control characters, or hostile payloads | Treat all source entries as data and safely encode them in rendered pages and API responses. |
| Lookup terms exposing a visitor's interests | Do not send query terms to an external lookup provider; handle request data under the privacy requirements in `AI.md`. |
| Attempts to upload, edit, or relicense bundled dictionary content | Provide no user-facing source-editing behavior; retain source data as read-only assets. |

### Security decisions & exceptions

- This product's lexical content uses third-party corpora, not owner-directed
  original content. Each source file is independently verified and remains
  under its own terms; bundled records are mapped to their source in separate
  catalog metadata because the upstream files must remain unchanged.
- The owner confirms that the app icon artwork in `src/server/static/icons/`
  and iPhone splash artwork in `src/server/static/splash/` are original
  project content, owned by the project owner and released under the MIT
  license.
- Intentional third-party data embedding is required to make the service self-hosted and useful offline. Only unchanged source files with verified redistribution rights are included, and each source retains its own license and attribution.
- The product has no runtime dependency on an external content or lookup provider. Unavailable or uncleared sources are omitted rather than fetched or substituted at runtime.

### API routes

Public API reads are unauthenticated. Lexical lookup responses identify the source database for returned entries; the contact-form GET is stateful because each request issues fresh single-use values.

Ordinary JSON API routes also support explicit `Accept: text/plain`, HTTP-tool text detection, and `.txt` aliases with the same request parameters. An explicit JSON Accept range takes precedence over text detection; GraphQL and MCP keep their protocol formats, and source archives remain binary with no `.txt` form.

| Method | Path | Auth | Purpose | GraphQL field | Request / response summary |
|--------|------|------|---------|---------------|----------------------------|
| `GET` | `/api/autodiscover` | Public, machine-oriented | Identify this server for compatible clients | `autodiscover` | Returns the project name and version, current API version, available CLI versions, and public server origins. |
| `GET` | `/api/{api_version}/homepage` | Public | Return the localized public homepage content | `homepage` | Accepts optional `lang`; returns the AI.md homepage schema (`title`, `description`, nullable `badge` and `lead_component`, `actions`, `stats`, and `sections`); the HTML homepage renders the same data. |
| `GET` | `/api/{api_version}/server/about` | Public | Return localized about-page content and source list | `aboutPage` | Accepts an optional `lang` string; returns the title, ordered sections, and source links shown by `/server/about`. |
| `GET` | `/api/{api_version}/server/help` | Public | Return localized help content and API examples | `helpPage` | Accepts an optional `lang` string; returns the title and ordered sections shown by `/server/help`. |
| `GET` | `/api/{api_version}/server/help/mcp` | Public | Return MCP connection instructions and eligible tool names | `mcpHelp` | Returns an `{ok,data}` envelope containing `enabled`, canonical endpoint `url`, `aliases`, Bearer `auth`, eligible `tools`, and generated project guidance. |
| `POST` | `/api/{api_version}/server/mcp` | Bearer | Invoke eligible API operations through MCP Streamable HTTP | `-` | JSON-RPC 2.0 tools endpoint; also directly mounted at `/api/mcp` and `/mcp`. |
| `GET` | `/api/{api_version}/server/privacy` | Public | Return localized privacy disclosures | `privacyPage` | Accepts an optional `lang` string; returns the title and ordered sections shown by `/server/privacy`, including configured disclosures. |
| `GET` | `/api/{api_version}/server/terms` | Public | Return localized service terms | `termsPage` | Accepts an optional `lang` string; returns the title and ordered sections shown by `/server/terms`, including configured terms. |
| `GET` | `/api/{api_version}/security/blocklists/{id}` | Operator Bearer token | Read one blocklist source's operational detail | `-` | Returns the source id and type, sanitized configured HTTPS URL, fail-open status, latest safe failure reason, and last successful update timestamp; unavailable or unknown sources return 404. |
| `GET` | `/api/{api_version}/geoip/{database}` | Operator Bearer token | Read one GeoIP database's operational detail | `-` | Returns its fixed database type and source URL, fail-open status, latest safe failure reason, and last successful update timestamp; unavailable or unknown database IDs return 404. |
| `POST` | `/api/{api_version}/security/blocklists/{id}/refresh` | Operator Bearer token | Force one configured blocklist source to refresh | `-` | Bypasses only the source's hourly update throttle; validates and atomically replaces only that source, returns its updated detail on success, and returns a localized unavailable error without exposing the upstream error on failure. |
| `GET` | `/api/{api_version}/server/contact` | Public | Return a fresh report-form descriptor | `- (Stateful)` | Accepts optional `lang` and `type=abuse|dmca|privacy`; a valid current or recently issued `security_id` selects the security form, while an invalid ID falls back to the ordinary chooser or requested report type. Returns the offered types, selected type's ordered fields, a fresh signed form token, a single-use simple CAPTCHA challenge, security policy URL, and public abuse contact address. This read is not cacheable and has no GraphQL field. |
| `POST` | `/api/{api_version}/server/contact` | Public | Submit a report for review and confirmation | `-` | The first request validates the selected type and CAPTCHA, then returns the email/type/subject summary and a signed review token without delivering mail. Confirmation repeats the report fields and requires the token plus `confirmed=true`; email delivery follows the AI.md contact rules. |
| `GET` | `/api/{api_version}/server/preferences` | Public | Read browser preferences | `-` | Reads the effective `theme`, `lang`, and namespaced `prefs` from this request's cookies and defaults. |
| `GET` | `/api/{api_version}/server/preferences/sync` | Public | Export browser preferences | `-` | Returns the preference values plus an absolute import `url` when the request origin resolves and a URL-safe `code`. Does not write cookies. |
| `GET` | `/api/{api_version}/server/preferences/sync/import` | Public | Import browser preferences | `-` | Applies direct query values or a shared `code`; preference cookies are written only when this device has accepted the Preferences consent category. Returns effective values and `applied`/`ignored` arrays. |
| `POST` | `/api/{api_version}/server/preferences` | Public | Save browser preferences | `-` | Accepts JSON or form fields for `theme`, `lang`, and namespaced preference values; returns effective values and `applied`/`ignored` arrays. Preference cookies are consent-gated. |
| `GET` | `/api/{api_version}/dictionaries` | Public | List available reference sources | `dictionaries` | Accepts optional `language` and `content_type`, standard `page` and `limit` pagination, and `sort` by `key`, `name`, `version`, or `license` with `order=asc|desc`; returns matching source metadata and standard pagination metadata. |
| `GET` | `/api/{api_version}/sources` | Public | Read one dictionary source record | `dictionarySource` | Requires a `source` query key; returns the selected dictionary's provenance, license, attribution, and original archive URL. |
| `GET` | `/api/{api_version}/definitions` | Public | Find definitions and lexical entries | `definitions` | Requires `term`; accepts optional `database`, standard `page` and `limit` pagination, and `sort` by `database`, `headword`, `source`, or `license` with `order=asc|desc`; returns entries and pagination metadata. |
| `GET` | `/api/{api_version}/matches` | Public | Find headwords using a DICT matching strategy | `matches` | Requires `term`; accepts optional `database` and `strategy`, standard `page` and `limit` pagination, and `sort=database` with `order=asc|desc`; returns matching headwords grouped by source and pagination metadata. |
| `GET` | `/api/{api_version}/entries` | Public | Retrieve an exact entry from a selected source | `entries` | Requires `database` and `headword`; accepts standard `page` and `limit` pagination and `sort` by `database`, `headword`, `source`, or `license` with `order=asc|desc`; returns entry content, source/license metadata, and pagination, or a not-found result. |
| `GET` | `/api/{api_version}/sources/{source}/archive` | Public | Download the original source archive and notices for one reference source | `- (Binary)` | Requires a source key; returns the exact upstream archive unchanged with its original filename and source-specific media type (`application/x-xz` for FreeDict; `application/gzip` for Apertium and Open English WordNet). |

### Page routes

| Path | Method | Page or action | Auth | Purpose | Form fields | Paired API route |
|------|--------|---------------|------|---------|-------------|------------------|
| `/` | `GET` | Homepage | Public | Show localized lexical search entry point and the configured homepage content. | N/A | N/A |
| `/favicon.ico` | `GET` | Favicon | Public | Serve the configured favicon image or embedded default. | N/A | N/A |
| `/feed.xml` | `GET` | Atom feed | Public | Serve an Atom feed of recent public dictionary items; return a valid empty feed when the bundled corpus has no per-item creation timestamps. | N/A | N/A |
| `/rss.xml` | `GET` | RSS feed | Public | Serve an RSS feed with the same recent public dictionary items as Atom; return a valid empty feed when the bundled corpus has no per-item creation timestamps. | N/A | N/A |
| `/search` | `GET` | Search results | Public | Search bundled sources by query, with optional database and matching-strategy filters. | N/A | `GET /api/{api_version}/definitions`; `GET /api/{api_version}/matches` |
| `/search` | `POST` | Submit search | Public | Accept search form values and redirect to the server-rendered GET result page. | `q`, `database`, `strategy`, `lang` | `GET /api/{api_version}/definitions`; `GET /api/{api_version}/matches` |
| `/dictionaries` | `GET` | Dictionary catalog | Public | Browse bundled sources with optional language and content-type filters. | N/A | `GET /api/{api_version}/dictionaries` |
| `/dictionaries` | `POST` | Filter dictionaries | Public | Accept dictionary filter values and redirect to the server-rendered GET page. | `language`, `content_type`, `lang` | `GET /api/{api_version}/dictionaries` |
| `/entry` | `GET` | Dictionary entry | Public | Read the entry selected by database and headword, with source attribution. | N/A | `GET /api/{api_version}/entries` |
| `/dictionaries/{database}/source` | `GET` | Source provenance | Public | Review source provenance, license, and attribution, and download its original archive. | N/A | `GET /api/{api_version}/sources`; `GET /api/{api_version}/sources/{source}/archive` |

### Researched reference data and terms

This inventory covers known DICT database families and additional lexical resources researched for the product; it is not a blanket license for every edition, mirror, conversion, or file in those catalogs. Each row identifies a source family or named edition, while release inclusion requires checking the exact upstream file, its notices, and any components with separate rights. “Candidate” means terms reviewed for redistribution in principle, not that a particular downloaded snapshot has already passed that release-level check.

| Source / edition | Content and language reach | Reviewed terms and status |
|------------------|----------------------------|---------------------------|
| Princeton WordNet 3.0 (`wn`) | English lexical database: definitions, synonym sets, semantic relations | Candidate. Princeton permits use, copying, modification, and distribution. Preserve complete copyright notice, license statements, and disclaimer on every copy; do not imply Princeton endorsement. [License](https://wordnet.princeton.edu/license-and-commercial-use) |
| Open English WordNet | Maintained English WordNet definitions, synonym sets, and examples | The unchanged `2026-edition` archive at commit `31eff7383c1e4e23e795047ee6ffa5299cc21155` is embedded and searchable. It states CC BY 4.0 and carries the Princeton WordNet 3.1 notice; both notices remain in the downloadable archive, and attribution does not imply Princeton endorsement. [Pinned source](https://github.com/globalwordnet/english-wordnet/tree/31eff7383c1e4e23e795047ee6ffa5299cc21155), [project license](https://github.com/globalwordnet/english-wordnet/blob/31eff7383c1e4e23e795047ee6ffa5299cc21155/LICENSE.md), [database license notice](https://github.com/globalwordnet/english-wordnet/blob/31eff7383c1e4e23e795047ee6ffa5299cc21155/WNDB_License.txt) |
| Moby Thesaurus II (Project Gutenberg 3202) | English synonyms and related words | Candidate. Grady Ward's grant places this work in the public domain. Preserve provenance and use the exact reviewed edition, not a third-party re-edit. [Edition and rights note](https://www.gutenberg.org/ebooks/3202) |
| Jargon File 4.4.7 | English computing and hacker terminology | Candidate. Maintainer identifies the file as public domain and free to use, share, or modify; version/source citation is requested as good practice. Use the exact upstream release. [Maintainer's preface](https://www.catb.org/jargon/html/online-preface.html) |
| Easton's Bible Dictionary (1897) | English biblical reference | Candidate, exact transcription dependent. CrossWire identifies its module as public domain. Use a verified text-only public-domain transcription; this does not clear later markup, editorial additions, or images. [CrossWire rights record](https://crosswire.org/sword/modules/ModInfo.jsp?modName=Easton) |
| GCIDE (`gcide`) | English dictionary based on Webster's 1913 dictionary with later contributions | Candidate under GPL-2-or-later. Preserve the actual GCIDE notices and license; distribute corresponding source data as required. Its data license remains distinct from the MIT code license. [Debian copyright record](https://sources.debian.org/copyright/license/dict-gcide/0.48-5/) |
| FreeDict dictionaries | Multilingual and bilingual dictionaries | Individually eligible, not blanket-cleared. Every dictionary has its own license in its TEI header; most are GPL-licensed. Select only exact files whose terms permit the planned redistribution and carry each source/license notice. [FreeDict licensing guidance](https://freedict.org/documentation/) |
| Open Multilingual Wordnet (OMW) / Global Wordnet resources | WordNet-style lexical networks across many languages, including resources relevant to `ar`, `de`, `es`, `fr`, and `it` | Individually eligible, not blanket-cleared. OMW is an index/collection of independently licensed wordnets. Review the specific lexicon's source, version, license, provenance, and attribution before selecting it. [OMW](https://omwn.org/), [Global Wordnet resource list](https://globalwordnet.github.io/resources/wordnets-in-the-world) |
| Wiktionary text dumps | Broad multilingual dictionary entries, translations, and lexical data | Conditional candidate. Original text is generally dual-licensed CC BY-SA 4.0 and GFDL, subject to page-specific exclusions and third-party content. Retain attribution/history and both license notices; do not include excluded material. Keep the dump unchanged so no adaptation is created. [Copyright terms](https://en.wiktionary.org/wiki/Wiktionary:Copyrights), [CC BY-SA terms](https://creativecommons.org/licenses/by-sa/4.0/legalcode.en) |
| FOLDOC | English computing dictionary and glossary | Candidate under GFDL 1.1 or later; the source states there are no invariant sections or cover texts. Keep its license and credit the title, Denis Howe, and canonical source. [FOLDOC terms](https://foldoc.org/Free%2BOn-line%2BDictionary), [GFDL](https://foldoc.org/GNU%2BFree%2BDocumentation%2BLicense) |
| V.E.R.A. (`vera`) | Computing acronyms and expansions | Candidate under GFDL 1.1 or later, with no invariant sections or cover texts. Retain the full license and acknowledgments in the exact GNU edition; verify the source acknowledgments for the selected snapshot. [Source and license](https://sources.debian.org/src/vera/1.17-3/vera.texi) |
| BEOLINGUS German-English | German-English translations | Candidate under the GNU General Public License, as TU Chemnitz states for its downloadable text translation list. Confirm the exact download's license version and notices; the former hosted service ended in 2024, while the list remains maintained. [TU Chemnitz terms and status](https://dict.tu-chemnitz.de/index.html.en) |
| `dict-elements` | English reference entries for chemical elements | Candidate; Debian's package copyright record marks the compiled data public domain and identifies Jay F. Kominek as compiler, with later updates by Thorsten Alteholz. Preserve compiler/source credit and verify the exact source file's notices. [Debian copyright record](https://metadata.ftp-master.debian.org/changelogs//main/d/dict-elements/dict-elements_20240910094116-1_copyright) |
| The Devil's Dictionary (Ambrose Bierce; DICT `devil`) | English satirical dictionary | Candidate for the exact 1911 text. The DICT source identifies its text as public domain; exclude later editorial or added material without separate clearance. [DICT source notice](https://sources.debian.org/src/dict-devil/1.0-13.1/devils.txt), [Project Gutenberg record](https://www.gutenberg.org/ebooks/972) |
| Hitchcock's Bible Names Dictionary (1874; text from 1869 work) | English reference for biblical proper names | Candidate for the CCEL electronic text, whose source page explicitly identifies Brad Haugaard's transcription as public domain. Do not assume rights for unrelated editions or added markup. [CCEL text and rights](https://www.ccel.org/h/hitchcock/bible_names/title.html) |
| Bouvier's Law Dictionary, sixth edition (1856) | English legal terminology | Candidate for an exact text transcribed from this public-domain edition. The work's age and public-domain scan are documented, but any modern transcription/editorial contribution must be checked separately. [1856 edition record](https://books.google.com/books?id=mIszAQAAMAAJ), [edition scan record](https://commons.wikimedia.org/wiki/File%3AA_Law_Dictionary-_Adapted_to_the_Constitution_and_Laws_of_the_United_States_..._%28IA_alawdictionarya01bouvgoog%29.pdf) |
| CC-CEDICT | Simplified and traditional Chinese-English entries with pinyin | Candidate under CC BY-SA 4.0. Preserve attribution, license link, and source notices. ShareAlike applies if an adaptation is distributed; the embedded source file remains unchanged. [Official download and license](https://cc-cedict.org/editor/editor.php?handler=Download), [license terms](https://creativecommons.org/licenses/by-sa/4.0/legalcode.en) |
| CIA World Factbook text edition (archived edition only) | English country and territory reference facts, geographic and political names | Conditional public-domain candidate. CIA's site policy makes unmarked site information public domain, requests source citation, and requires permission for separately copyrighted material. The Factbook was discontinued on February 4, 2026, so use a verified archived text edition, exclude separately copyrighted components, and retain attribution without implying CIA endorsement. [CIA site policies](https://www.cia.gov/site-policies/), [CIA discontinuation notice](https://www.cia.gov/stories/story/spotlighting-the-world-factbook-as-we-bid-a-fond-farewell/) |
| U.S. Census Gazetteer files (including 1990 edition) | U.S. place, county, and geographic-name reference data | Candidate for the exact federal data files, which are U.S. government information; cite the Census Bureau and do not bundle third-party additions. Check the selected release's metadata and notices. [1990 Gazetteer downloads](https://www.census.gov/geographies/reference-files/time-series/geo/gazetteer-files.1990.html), [Census data citation guidance](https://www.census.gov/about/policies/citation.html) |
| Apertium monolingual and bilingual language data | Large set of monolingual lexicons and translation pairs across many languages | The unchanged `apertium-eng` `.dix` lexicon at revision `70255f5324992ed14922a3cc6d194581cd9145e6` (GPL-3.0-or-later), Portuguese `apertium-por.por.dix` at revision `ef7d280f1e16b4ec5727418d04e2f9f9a3e71620` (GPL-3.0-only), French `apertium-fra.fra.metadix` at revision `90591e9234ccb95e6087f169eac2a793d2ff19d3` (GPL-3.0-only), Arabic `apertium-ara.ara.dix` at revision `e60e50b7dbf59668290c4e63ae3ccb5a374e544c` (GPL-3.0-only), and Spanish `apertium-spa.spa.metadix` at revision `510bbadf2054b9afea324a59850f9d7d813d9de9` (GPL-2.0-or-later) are embedded unchanged with their original source archives and notices. Other language repositories remain candidates and require their own exact license and notice review before inclusion. [Pinned English data revision](https://github.com/apertium/apertium-eng/tree/70255f5324992ed14922a3cc6d194581cd9145e6), [Pinned Portuguese data revision](https://github.com/apertium/apertium-por/tree/ef7d280f1e16b4ec5727418d04e2f9f9a3e71620), [Pinned French data revision](https://github.com/apertium/apertium-fra/tree/90591e9234ccb95e6087f169eac2a793d2ff19d3), [Pinned Arabic data revision](https://github.com/apertium/apertium-ara/tree/e60e50b7dbf59668290c4e63ae3ccb5a374e544c), [Pinned Spanish data revision](https://github.com/apertium/apertium-spa/tree/510bbadf2054b9afea324a59850f9d7d813d9de9), [Apertium data and language-pair model](https://github.com/apertium/apertium), [language data guidance](https://wiki.apertium.org/wiki/Using_linguistic_resources) |
| EDRDG JMdict / EDICT | Japanese-English and Japanese-multilingual dictionary entries | Candidate under CC BY-SA 4.0 for the files covered by EDRDG's license page. Some JMdict non-English translation components have separate copyrights held by their compilers; include only components with clear applicable permission. Keep the file-level notices and source unchanged. [EDRDG data license and covered files](https://www.edrdg.org/edrdg/licence.html), [JMdict project](https://www.edrdg.org/jmdict/j_jmdict.html) |
| OpenThesaurus | German synonyms and associations | Candidate under either CC BY-SA 4.0 or the GNU LGPL, at the data user's choice. Use the upstream download, retain the selected license and required source link, and preserve the data unchanged. [Official download and terms](https://www.openthesaurus.de/about/download) |
| UNESCO Thesaurus | Multidisciplinary subject terms and related concepts in Arabic, English, French, Russian, and Spanish | Candidate under CC BY-SA 3.0 IGO. UNESCO provides downloadable RDF/XML and Turtle formats; retain UNESCO attribution and license notice. This is a terminology/thesaurus resource, not a general-purpose definitions dictionary. [UNESCO vocabulary, languages, downloads, and license](https://vocabularies.unesco.org/unesco/en/) |
| Wikidata Lexemes | Structured lexical entries, forms, and senses across many languages | Candidate under CC0 for structured data in the Lexeme namespace. Include structured data only; exclude copyrighted prose from other namespaces and check source/provenance fields for material with restrictions. [Wikidata copyright policy](https://www.wikidata.org/wiki/Wikidata:Copyright), [lexicographical data model](https://www.wikidata.org/wiki/Wikidata:Lexicographical_data/Documentation) |
| LibreOffice dictionary data | Many language spelling dictionaries, thesauri, and related language resources | Broad candidate set, licensed per language/resource rather than under the repository's one top-level license. The official license inventory documents GPL, LGPL, MPL, CC BY-SA, and other terms, with notices, authors, and provenance varying by file. Include every exact unchanged data file whose own entry permits redistribution and retain its notices. [Official license inventory](https://api.libreoffice.org/share/readme/LICENSE.html), [official dictionary repositories](https://github.com/LibreOffice/dictionaries) |
| GNU Aspell language dictionaries | Spelling word lists for many languages | Candidate by exact language archive; GNU distributes an official multilingual dictionary catalog, but each archive's copyright and data terms must be followed. Include the original dictionary files and their notices unchanged. [Official GNU Aspell dictionary catalog](https://ftp.gnu.org/gnu/aspell/dict/), [English Speller Dictionaries project](https://wordlist.aspell.net/dicts/) |
| Webster's Revised Unabridged Dictionary (1913) | English general dictionary | Candidate for an exact 1913 edition text in the public domain in the United States. Preserve the chosen source edition and its provenance; do not substitute later copyrighted Webster editions or editorial additions. [Project Gutenberg edition](https://www.gutenberg.org/ebooks/29765) |
| Roget's Thesaurus of English Words and Phrases (1852 edition) | English synonym and concept thesaurus | Candidate for the exact 1852 edition text. Project Gutenberg identifies this edition as public domain in the United States; preserve the edition and its provenance, and do not use the separate 1911 transcription whose publisher disclaims a determination of public-domain status. [1852 edition record](https://www.gutenberg.org/ebooks/10681), [1911 transcription rights caveat](https://www.gutenberg.org/ebooks/22) |

### Sources on hold pending rights evidence

- Mueller English-Russian dictionary release 7 is available in repackaged distributions that report GPL terms, but the underlying book and later additions have separate and incompletely established rights. Do not bundle until the original rights holder's redistribution permission or a license covering the exact full data is verified.
- Hunspell dictionaries outside the named LibreOffice inventory and GNU Aspell archives, and other spelling word lists, vary by language and upstream. Do not infer a data license from the Hunspell engine, a repository-level license, or a downstream package. Review each exact word list and its provenance.
- Future FreeDict editions and any OMW wordnet, Wiktionary page/content component, or legacy DICT database remain on hold until their exact file-level terms and provenance are checked.
- Do not bundle commercial dictionary or thesaurus data, scraped website content, data of unknown provenance, or a dataset whose terms do not permit binary redistribution.

### Collection and attribution requirements

- The embedded FreeDict collection contains 322 individually reviewed editions. The exact edition list, per-source licenses, attribution, checksums, and file paths are maintained in `src/data/freedict/catalog.json` and `LICENSE.md`; two editions with combined GPL/AGPL conversion histories are excluded.
- `deu-eng` and `eng-deu` Ding editions are excluded because their source and conversion history includes combined GPL/AGPL terms requiring further review. No other FreeDict edition is included by implication.
- Every bundled source has a clear identity, language coverage, content type, publisher or author, edition, canonical source, license, and required attribution.
- The application icon assets in `src/server/static/icons/` and iPhone splash artwork in `src/server/static/splash/` are original artwork supplied by the project owner for this project. They are owner-directed project content and require no third-party attribution.

### JavaScript features

| Feature | File | Page or component | User action | Why HTML and CSS cannot do it |
|---------|------|-------------------|-------------|--------------------------------|
| Conditional security report fields | `static/js/pages/contact.js` | Contact report page (`.page-contact`) | Select a report field or edit report text; dependent fields update their required state and CVE-prefixed text uses its conditional length limit. | Native constraints cannot express requiredness based on another field's current value or change a text limit based on its current prefix. The server remains authoritative on submission. |
| Native modal enhancement | `static/app.js` | Native modal dialog component | Open a dialog from its declared trigger, keep Tab navigation within the open modal, and dismiss it by clicking its backdrop. | HTML has no trigger that invokes `showModal()`; browser dialog support varies in focus trapping, so the opener and keyboard boundary guard complete accessible focus behavior. |
- The embedded dataset files stay byte-for-byte unchanged and read-only. No conversion, normalization, annotation, correction, translation, or merged derivative is included under the source dataset's unchanged-file status. A transformed dataset requires separate rights and explicit review first.
- GPL- and GFDL-licensed datasets are eligible on the same basis as public-domain and permissively licensed datasets; the project does not prefer public-domain sources solely because of license type. Their own license terms apply to those unchanged data files, including any required notices or source availability, while the project code retains its MIT license as a separate work.
- The embedded collection contains 322 individually reviewed FreeDict editions, the pinned Apertium English, Portuguese, French, and Arabic morphological lexicons, and the pinned Open English WordNet 2026 edition. It continues to aim for eligible additional Apertium language resources, per-file LibreOffice/Aspell language dictionaries, and other dictionary, thesaurus, and reference content. A catalog or family license is not blanket clearance: each selected file must have its own license and provenance recorded.
- `LICENSE.md` identifies MIT as the license for project code and lists each bundled dataset's own license and required attribution. Dataset files are not relicensed under MIT. The built-in about information also presents dataset attribution.
- Distribution keeps each dataset's identity and license clear to recipients and does not use the project code license or product terms to restrict rights granted for the data. Required corresponding source files and license texts accompany distribution where the source license requires them.
- Attribution does not replace permission. A source is included only when the exact upstream terms allow redistribution in the binary and every applicable notice, source-availability, attribution, and license condition can be met.
- The collection provides useful offline dictionary, translation, thesaurus, synonym-network, glossary, acronym, and spelling-reference coverage, prioritizing content in `en`, `es`, `fr`, `ar`, `de`, and `it` and useful language pairs. UI language support does not imply data availability in that language.
