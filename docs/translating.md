# Translation guide

The server and client support English, Spanish, French, Arabic, German, and
Italian. English (`en`) is the source locale. Translation files are UTF-8 JSON
under `src/common/i18n/locales/` and are embedded by the application. The AI
drafts translations when it can do so reliably; people refine the wording and
may submit corrections at any time.

## Translate a locale

1. Keep the target file's keys, key order, value types, and two-space JSON
   indentation aligned with `en.json`. Never translate or rename a key.
2. Translate every value. Preserve each `{placeholder}` exactly, including
   its spelling and braces; change only its position in the sentence when the
   language needs it. Keep HTML/template markers, URLs, command names, protocol
   values, configuration keys, and literal values such as `dark` untranslated.
3. Write complete phrases in one consistent register. Follow the language's
   punctuation and typography rules. Provide every CLDR plural category the
   locale needs.
4. For a new language, add its lowercase BCP 47 locale file, fill the `meta`
   fields (`language`, `name`, `native_name`, `direction`, and `version`), and
   register the language and its plural categories in the i18n registry.
   Update the README language list and this guide's credits when the change is
   merged.
5. Review the strings in their page and command context at 320, 768, and
   1280 px. Check right-to-left layout mirrored for Arabic and confirm long
   text wraps without clipping.

## Glossary

Use the same term consistently within each locale. These terms distinguish
the product's data model and account operations:

| Concept | English | Spanish | French | German | Italian | Arabic |
|---|---|---|---|---|---|---|
| Individual source record | Source | Fuente | Source | Quelle | Fonte | مصدر |
| Collection used for lookup | Dictionary | Diccionario | Dictionnaire | Wörterbuch | Dizionario | قاموس |
| Retrieved lexical record | Entry | Entrada | Entrée | Eintrag | Voce | مدخل |
| Primary credential owner holds | Owner token | Token del propietario | Jeton du propriétaire | Eigentümer-Token | Token del proprietario | رمز المالك |
| Change a token's secret value | Rotate | Renovar | Renouveler | Erneuern | Ruota | تدوير |
| Invalidate a token | Revoke | Revocar | Révoquer | Widerrufen | Revoca | إلغاء |
| Visitor display setting | Theme | Tema | Thème | Farbschema | Tema | السمة |

Keep “dictionary” for the lookup collection and “source” for the individual
licensed dataset. Keep “rotate” distinct from “revoke”: rotation replaces a
credential while revocation disables it.

Do not edit the English source locale as a translation task. A new source key
must be added to English and then supplied in every supported locale in the
same change.

## Review

Check that each locale has the same key set and valid JSON. The repository's
i18n tests check key parity and locale loading. Review changed strings for
placeholder parity, plural categories, accidental markup, and language-
specific direction. Keep translations in UTF-8 and preserve the single final
newline required for text files.

## Credits

Human translators may add a name or handle to the locale file's
`meta.translators` field and ask the maintainer to list that credit here and in
the README when the change is merged. No personal contact details are needed.
Do not claim a review that has not occurred. This guide documents the
translation workflow and does not credit AI systems.
