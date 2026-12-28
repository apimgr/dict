# Translation guide

The server and client support English, Spanish, French, Arabic, German, and
Italian. English (`en`) is the source locale. Translation files are JSON files
under `src/common/i18n/locales/` and are embedded by the application.

## Translate a locale

1. Copy the keys from `en.json` into the target locale file, preserving the
   exact key names and JSON value types.
2. Translate user-facing text while preserving placeholders, HTML/template
   markers, URLs, command names, and protocol values.
3. Keep punctuation and whitespace intentional. Do not translate identifiers
   such as API fields, configuration keys, or DICT command names.
4. Review the result in its page or command context, including Arabic
   right-to-left layout where applicable.

Do not edit the English source locale as a translation task. A new source key
must be added to English and then supplied in every supported locale in the
same change.

## Review

Check that each locale has the same key set and valid JSON. The repository's
i18n tests check key parity and locale loading. Review changed strings for
truncated placeholders, accidental markup, and language-specific direction.
Keep translations in UTF-8 and preserve the single final newline required for
text files.

## Credits

Contributors may add their preferred translation credit through the project's
normal contribution history. Do not add personal contact details or claim a
review that has not occurred.
