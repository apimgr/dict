package i18n

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLocalesFSHaveExactKeysAndInterpolationParity(t *testing.T) {
	if err := validateLocales(registry); err != nil {
		t.Fatalf("embedded locale validation failed: %v", err)
	}
}

func TestFormatTimeUsesExplicitLocaleAndZone(t *testing.T) {
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	value := time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC)
	if got, want := FormatTimeInZone(value, "en", zone), "December 31, 2023 at 19:00:00 EST"; got != want {
		t.Fatalf("English timestamp = %q, want %q", got, want)
	}
	if got := FormatTimeInZone(value, "ar", time.UTC); got != "٠١/٠١/٢٠٢٤ ١٢:٠٠:٠٠ ص UTC" {
		t.Fatalf("Arabic UTC timestamp = %q", got)
	}
}

func TestPreferenceResetWarningDescribesSiteDataAndSignIn(t *testing.T) {
	if got, want := Text("en", "preferences.reset.warning"), "This erases all site data except your sign-in for this site. It cannot be undone."; got != want {
		t.Fatalf("English reset warning = %q, want %q", got, want)
	}
	for locale, required := range map[string][]string{
		"ar": {"جميع بيانات هذا الموقع", "تسجيل دخولك", "لا يمكن التراجع"},
		"de": {"alle Daten dieser Website", "Anmeldung", "nicht rückgängig"},
		"es": {"todos los datos de este sitio", "inicio de sesión", "No se puede deshacer"},
		"fr": {"toutes les données de ce site", "connexion à ce site", "irréversible"},
		"it": {"tutti i dati di questo sito", "accesso a questo sito", "Non può essere annullata"},
	} {
		warning := Text(locale, "preferences.reset.warning")
		for _, phrase := range required {
			if !strings.Contains(warning, phrase) {
				t.Errorf("locale %s reset warning %q omits %q", locale, warning, phrase)
			}
		}
	}
}

func TestFormatTimeUsesRequestZoneStoredInContext(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	request = WithTimeZone(request, zone)
	value := time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC)
	if got, want := FormatTime(request, value, "en"), "December 31, 2023 at 19:00:00 EST"; got != want {
		t.Fatalf("request timestamp = %q, want %q", got, want)
	}
	if got, want := FormatTime(httptest.NewRequest(http.MethodGet, "/", nil), value, "en"), "January 01, 2024 at 00:00:00 UTC"; got != want {
		t.Fatalf("timestamp without resolved request zone = %q, want %q", got, want)
	}
}

func TestLocaleValidationRejectsMissingAndExtraKeys(t *testing.T) {
	base := localeFixture()
	missing := cloneLocaleMap(base)
	delete(missing["es"].Messages, "message")
	if err := validateLocales(missing); err == nil {
		t.Fatal("locale validation accepted a missing key")
	}
	extra := cloneLocaleMap(base)
	extraLocale := extra["es"]
	extraLocale.Messages["extra"] = "extra"
	extra["es"] = extraLocale
	if err := validateLocales(extra); err == nil {
		t.Fatal("locale validation accepted an extra key")
	}
}

func TestLocaleValidationRejectsInterpolationMismatch(t *testing.T) {
	locales := localeFixture()
	es := locales["es"]
	es.Messages["message"] = "Valor {other}"
	locales["es"] = es
	if err := validateLocales(locales); err == nil {
		t.Fatal("locale validation accepted mismatched interpolation variables")
	}
}

func TestPluralizeUsesCLDRCategoriesAndNamedPlaceholders(t *testing.T) {
	for _, test := range []struct {
		language string
		count    int
		key      string
		want     string
	}{
		{"en", 1, "plurals.duration.seconds", "1 second"},
		{"en", 2, "plurals.duration.seconds", "2 seconds"},
		{"ar", 0, "plurals.duration.seconds", "0 ثانية"},
		{"ar", 1, "plurals.duration.seconds", "ثانية واحدة"},
		{"ar", 2, "plurals.duration.seconds", "ثانيتان"},
	} {
		if got := Pluralize(test.language, test.key, test.count, nil); got != test.want {
			t.Errorf("Pluralize(%q, %q, %d) = %q, want %q", test.language, test.key, test.count, got, test.want)
		}
	}
	if got, want := Format("fr", "pagination.info", map[string]any{"page": 2, "total": 9}), "Page 2 sur 9"; got != want {
		t.Fatalf("named message formatting = %q, want %q", got, want)
	}
	if got, want := Format("en", "pagination.info", map[string]any{"page": 12_345, "total": 2}), "Page 12,345 of 2"; got != want {
		t.Fatalf("locale-aware number formatting = %q, want %q", got, want)
	}
	if got, want := Pluralize("de", "plurals.tokens.merge.limit", 2, map[string]any{"limit": 8}), "2 aktive verknüpfte Tokens können nicht zusammengeführt werden; das Limit ist 8."; got != want {
		t.Fatalf("plural formatting with another placeholder = %q, want %q", got, want)
	}
	if got := pluralCategory("it", 1_000_000); got != "many" {
		t.Fatalf("Italian CLDR category for one million = %q, want many", got)
	}
	if got := pluralCategory("ar", 3); got != "few" {
		t.Fatalf("Arabic CLDR category for three = %q, want few", got)
	}
}

func TestLocaleValidationRejectsMissingAndOrphanPluralCategories(t *testing.T) {
	locales := localeFixture()
	es := locales["es"]
	delete(es.Plurals["sample"], "other")
	locales["es"] = es
	if err := validateLocales(locales); err == nil {
		t.Fatal("locale validation accepted a missing required plural category")
	}

	locales = localeFixture()
	es = locales["es"]
	es.Plurals["sample"]["few"] = "{count} elementos"
	locales["es"] = es
	if err := validateLocales(locales); err == nil {
		t.Fatal("locale validation accepted an orphan plural category")
	}
}

func TestLocaleValidationRejectsMissingPluralMessageAndInvalidRegistry(t *testing.T) {
	locales := localeFixture()
	es := locales["es"]
	delete(es.Plurals, "sample")
	locales["es"] = es
	if err := validateLocales(locales); err == nil {
		t.Fatal("locale validation accepted a missing plural message")
	}

	locales = localeFixture()
	es = locales["es"]
	es.Meta.PluralCategories = []string{"one"}
	locales["es"] = es
	if err := validateLocales(locales); err == nil {
		t.Fatal("locale validation accepted an incomplete CLDR registry entry")
	}
}

func TestLocaleValidationRejectsPluralPlaceholderMismatch(t *testing.T) {
	locales := localeFixture()
	es := locales["es"]
	es.Plurals["sample"]["other"] = "{count} elemento para {other}"
	locales["es"] = es
	if err := validateLocales(locales); err == nil {
		t.Fatal("locale validation accepted a mismatched plural placeholder")
	}
}

func TestLocaleValidationRejectsPrintfPlaceholders(t *testing.T) {
	locales := localeFixture()
	en := locales["en"]
	en.Messages["message"] = "Value %d"
	locales["en"] = en
	if err := validateLocales(locales); err == nil {
		t.Fatal("locale validation accepted a printf placeholder")
	}
}

func TestLocaleValidationRejectsEmptyMessageAndInvalidMetadata(t *testing.T) {
	locales := localeFixture()
	es := locales["es"]
	es.Messages["message"] = "  "
	locales["es"] = es
	if err := validateLocales(locales); err == nil {
		t.Fatal("locale validation accepted an empty message")
	}
	locales = localeFixture()
	es = locales["es"]
	es.Meta.Name = ""
	locales["es"] = es
	if err := validateLocales(locales); err == nil {
		t.Fatal("locale validation accepted incomplete metadata")
	}
}

func localeFixture() map[string]Locale {
	return map[string]Locale{
		"en": {Meta: Metadata{Language: "en", Name: "English", NativeName: "English", Direction: "ltr", PluralCategories: []string{"one", "other"}}, Messages: map[string]string{"message": "Value {count}"}, Plurals: map[string]map[string]string{"sample": {"one": "{count} item", "other": "{count} items"}}},
		"es": {Meta: Metadata{Language: "es", Name: "Spanish", NativeName: "Español", Direction: "ltr", PluralCategories: []string{"one", "other"}}, Messages: map[string]string{"message": "Valor {count}"}, Plurals: map[string]map[string]string{"sample": {"one": "{count} elemento", "other": "{count} elementos"}}},
	}
}

func cloneLocaleMap(locales map[string]Locale) map[string]Locale {
	clone := make(map[string]Locale, len(locales))
	for code, locale := range locales {
		messages := make(map[string]string, len(locale.Messages))
		for key, message := range locale.Messages {
			messages[key] = message
		}
		locale.Messages = messages
		plurals := make(map[string]map[string]string, len(locale.Plurals))
		for key, categories := range locale.Plurals {
			copyCategories := make(map[string]string, len(categories))
			for category, message := range categories {
				copyCategories[category] = message
			}
			plurals[key] = copyCategories
		}
		locale.Plurals = plurals
		clone[code] = locale
	}
	return clone
}

func TestRequiredLocalesHaveCompleteMessageParity(t *testing.T) {
	if len(Supported()) < 6 {
		t.Fatalf("supported locales = %d, want at least the six required locales", len(Supported()))
	}
	for _, code := range []string{"en", "es", "fr", "ar", "de", "it"} {
		locale, ok := registry[code]
		if !ok || len(locale.Messages) != len(registry["en"].Messages) || len(locale.Plurals) != len(registry["en"].Plurals) {
			t.Errorf("locale %s is missing or incomplete", code)
		}
		for _, key := range []string{
			"cli.running_in_mode_label", "cli.banner_running_as_label", "cli.banner_onion_label", "cli.banner_i2p_label",
			"cli.banner_smtp_label", "cli.banner_listening_label", "cli.banner_started_label",
			"cli.banner_admin_token_label", "cli.banner_shown_once", "cli.banner_server_label",
			"search.loading", "search.reset", "search.no_results", "search.no_results_hint",
			"dictionaries.loading", "dictionaries.empty", "theme.saving", "theme.error",
		} {
			if locale.Messages[key] == "" {
				t.Errorf("locale %s is missing banner message %q", code, key)
			}
		}
		if len(locale.Meta.PluralCategories) == 0 || len(locale.Plurals) == 0 {
			t.Errorf("locale %s has no plural registry or messages", code)
		}
	}
}

func TestTextFallsBackToEnglish(t *testing.T) {
	if got := Text("unsupported", "cli.banner_started_label"); got != registry["en"].Messages["cli.banner_started_label"] {
		t.Fatalf("unknown-language fallback = %q", got)
	}
	if got := Text("fr", "missing.key"); got != "" {
		t.Fatalf("unknown-key fallback = %q, want empty", got)
	}
}

func TestResolveQueryCookieAndHeader(t *testing.T) {
	request := httptest.NewRequest("GET", "/?lang=ar", nil)
	if got := Resolve(request).Meta.Language; got != "ar" {
		t.Fatalf("query locale = %s", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	request.Header.Set("Accept-Language", "es;q=0.6,de-DE;q=0.9")
	if got := Resolve(request).Meta.Language; got != "fr" {
		t.Fatalf("cookie locale = %s", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.Header.Set("Accept-Language", "es;q=0.6,de-DE;q=0.9")
	if got := Resolve(request).Meta.Language; got != "de" {
		t.Fatalf("header locale = %s", got)
	}
}

func TestResolveWithDefaultUsesConfiguredLocaleForUnsupportedPreferences(t *testing.T) {
	request := httptest.NewRequest("GET", "/?lang=unsupported", nil)
	if got := ResolveWithDefault(request, "fr").Meta.Language; got != "fr" {
		t.Fatalf("unsupported query locale = %s, want fr", got)
	}
	request = httptest.NewRequest("GET", "/?lang=&lang=fr", nil)
	request.Header.Set("Accept-Language", "es")
	if got := ResolveWithDefault(request, "de").Meta.Language; got != "de" {
		t.Fatalf("empty query locale = %s, want de", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.Header.Set("Accept-Language", "xx-ZZ")
	if got := ResolveWithDefault(request, "de").Meta.Language; got != "de" {
		t.Fatalf("unsupported header locale = %s, want de", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	if got := ResolveWithDefault(request, "unsupported").Meta.Language; got != "en" {
		t.Fatalf("unsupported configured locale = %s, want en", got)
	}
}
