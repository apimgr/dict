// Package i18n provides the shared embedded locale registry.
package i18n

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
	"golang.org/x/text/number"
)

//go:embed locales/*.json
var localeFiles embed.FS

type Metadata struct {
	Language         string   `json:"language"`
	Name             string   `json:"name"`
	NativeName       string   `json:"native_name"`
	Direction        string   `json:"direction"`
	PluralCategories []string `json:"plural_categories"`
	Version          string   `json:"version"`
}

type Locale struct {
	Meta     Metadata                     `json:"meta"`
	Messages map[string]string            `json:"messages"`
	Plurals  map[string]map[string]string `json:"plurals"`
}

type timeZoneContextKey struct{}

// WithTimeZone stores the zone resolved by request middleware before rendering.
func WithTimeZone(request *http.Request, zone *time.Location) *http.Request {
	if request == nil || zone == nil {
		return request
	}
	return request.WithContext(context.WithValue(request.Context(), timeZoneContextKey{}, zone))
}

// FormatTime formats a user-facing timestamp using the zone resolved for request.
func FormatTime(request *http.Request, value time.Time, language string) string {
	zone := time.UTC
	if request != nil {
		if resolved, ok := request.Context().Value(timeZoneContextKey{}).(*time.Location); ok && resolved != nil {
			zone = resolved
		}
	}
	return FormatTimeInZone(value, language, zone)
}

// FormatTimeInZone formats a user-facing timestamp with an explicit zone.
func FormatTimeInZone(value time.Time, language string, zone *time.Location) string {
	locale := registry[languageCode(language)]
	if locale.Meta.Language == "" {
		locale = registry["en"]
	}
	return FormatLocaleTime(value, locale, zone)
}

// FormatLocaleTime formats a timestamp using an already resolved locale.
func FormatLocaleTime(value time.Time, locale Locale, zone *time.Location) string {
	layout := locale.Messages["format.datetime"]
	if layout == "" {
		layout = "January 02, 2006 at 15:04:05 MST"
	}
	if zone == nil {
		zone = time.UTC
	}
	formatted := value.In(zone).Format(layout)
	if am := locale.Messages["format.am"]; am != "" {
		formatted = strings.ReplaceAll(formatted, "AM", am)
	}
	if pm := locale.Messages["format.pm"]; pm != "" {
		formatted = strings.ReplaceAll(formatted, "PM", pm)
	}
	if digits := []rune(locale.Messages["format.digits"]); len(digits) == 10 {
		for index, digit := range "0123456789" {
			formatted = strings.ReplaceAll(formatted, string(digit), string(digits[index]))
		}
	}
	return formatted
}

var registry = map[string]Locale{}

var interpolationPattern = regexp.MustCompile(`\{([a-zA-Z][a-zA-Z0-9_]*)\}`)
var printfPlaceholderPattern = regexp.MustCompile(`%(?:\d+\$)?[-+#0 ]*(?:\d+|\*)?(?:\.\d+)?[bcdeEfFgGopqstTUVxX]`)

func init() {
	files, err := localeFiles.ReadDir("locales")
	if err != nil {
		panic(err)
	}
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".json") {
			continue
		}
		contents, err := localeFiles.ReadFile("locales/" + file.Name())
		if err != nil {
			panic(err)
		}
		var locale Locale
		if err := json.Unmarshal(contents, &locale); err != nil {
			panic(err)
		}
		code := strings.TrimSuffix(file.Name(), ".json")
		if locale.Meta.Language != code || locale.Meta.Direction != "ltr" && locale.Meta.Direction != "rtl" || locale.Meta.NativeName == "" {
			panic("invalid locale metadata: " + file.Name())
		}
		registry[code] = locale
	}
	if err := validateLocales(registry); err != nil {
		panic(err)
	}
}

func validateLocales(locales map[string]Locale) error {
	base, ok := locales["en"]
	if !ok {
		return errors.New("english locale is required")
	}
	if err := validateLocaleMetadata("en", base.Meta); err != nil {
		return err
	}
	for key, message := range base.Messages {
		if strings.TrimSpace(key) == "" || strings.TrimSpace(message) == "" || printfPlaceholderPattern.MatchString(message) {
			return errors.New("english locale contains an empty key or message")
		}
	}
	baseKeys := make(map[string]struct{}, len(base.Messages))
	for key := range base.Messages {
		baseKeys[key] = struct{}{}
	}
	basePluralKeys := make(map[string]struct{}, len(base.Plurals))
	for key := range base.Plurals {
		basePluralKeys[key] = struct{}{}
	}
	for code, locale := range locales {
		if err := validateLocaleMetadata(code, locale.Meta); err != nil {
			return err
		}
		for key, message := range locale.Messages {
			if strings.TrimSpace(message) == "" || printfPlaceholderPattern.MatchString(message) {
				return fmt.Errorf("empty translation message %s in %s", key, code)
			}
			if _, ok := baseKeys[key]; !ok {
				return fmt.Errorf("extra translation key %s in %s", key, code)
			}
		}
		for key, baseMessage := range base.Messages {
			message, ok := locale.Messages[key]
			if !ok {
				return fmt.Errorf("missing translation key %s in %s", key, code)
			}
			if !sameInterpolationVariables(baseMessage, message) {
				return fmt.Errorf("translation interpolation mismatch for %s in %s", key, code)
			}
		}
		if err := validatePluralCategories(code, locale.Meta.PluralCategories); err != nil {
			return err
		}
		for key, messages := range locale.Plurals {
			if _, ok := basePluralKeys[key]; !ok {
				return fmt.Errorf("extra plural translation key %s in %s", key, code)
			}
			if err := validatePluralMessage(code, key, messages, locale.Meta.PluralCategories); err != nil {
				return err
			}
		}
		for key, baseMessages := range base.Plurals {
			messages, ok := locale.Plurals[key]
			if !ok {
				return fmt.Errorf("missing plural translation key %s in %s", key, code)
			}
			if err := validatePluralMessage(code, key, messages, locale.Meta.PluralCategories); err != nil {
				return err
			}
			baseVariables := pluralMessageVariables(baseMessages)
			if !sameStringSets(baseVariables, pluralMessageVariables(messages)) {
				return fmt.Errorf("plural translation interpolation mismatch for %s in %s", key, code)
			}
		}
	}
	return nil
}

func validatePluralCategories(code string, categories []string) error {
	want := cldrPluralCategories(code)
	if len(want) == 0 || !sameStringSets(categories, want) {
		return fmt.Errorf("invalid CLDR plural categories for %s", code)
	}
	return nil
}

func cldrPluralCategories(code string) []string {
	// Italian CLDR defines `many` for round multiples of one million.
	if code == "it" {
		return []string{"one", "many", "other"}
	}
	tag, err := language.Parse(code)
	if err != nil {
		return nil
	}
	forms := make(map[string]struct{})
	for count := 0; count <= 2000; count++ {
		forms[pluralCategoryForTag(tag, count)] = struct{}{}
	}
	for _, count := range []int{1_000_000, 2_000_000, 5_000_000} {
		forms[pluralCategoryForTag(tag, count)] = struct{}{}
	}
	ordered := []string{"zero", "one", "two", "few", "many", "other"}
	result := make([]string, 0, len(forms))
	for _, category := range ordered {
		if _, ok := forms[category]; ok {
			result = append(result, category)
		}
	}
	return result
}

func validatePluralMessage(code, key string, messages map[string]string, required []string) error {
	if len(messages) == 0 {
		return fmt.Errorf("plural translation %s in %s has no categories", key, code)
	}
	allowed := make(map[string]struct{}, len(required)+1)
	for _, category := range required {
		allowed[category] = struct{}{}
	}
	allowed["zero"] = struct{}{}
	for category, value := range messages {
		if _, ok := allowed[category]; !ok {
			return fmt.Errorf("orphan plural category %s for %s in %s", category, key, code)
		}
		if strings.TrimSpace(value) == "" || printfPlaceholderPattern.MatchString(value) {
			return fmt.Errorf("empty plural translation %s.%s in %s", key, category, code)
		}
	}
	for _, category := range required {
		if _, ok := messages[category]; !ok {
			return fmt.Errorf("missing plural category %s for %s in %s", category, key, code)
		}
	}
	if _, ok := messages["other"]; !ok {
		return fmt.Errorf("plural translation %s in %s has no other category", key, code)
	}
	variables := messageVariablesExceptCount(messages["other"])
	for category, value := range messages {
		if categoryVariables := messageVariablesExceptCount(value); !sameStringSets(variables, categoryVariables) {
			return fmt.Errorf("plural category interpolation mismatch for %s.%s in %s", key, category, code)
		}
	}
	return nil
}

func pluralMessageVariables(messages map[string]string) []string {
	if value, ok := messages["other"]; ok {
		return messageVariablesExceptCount(value)
	}
	return nil
}

func messageVariablesExceptCount(message string) []string {
	variables := interpolationVariables(message)
	filtered := make([]string, 0, len(variables))
	for _, variable := range variables {
		if variable != "count" {
			filtered = append(filtered, variable)
		}
	}
	return filtered
}

func interpolationVariables(message string) []string {
	matches := interpolationPattern.FindAllStringSubmatch(message, -1)
	variables := make([]string, 0, len(matches))
	for _, match := range matches {
		variables = append(variables, match[1])
	}
	sort.Strings(variables)
	return variables
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func sameStringSets(left, right []string) bool {
	leftCopy := append([]string(nil), left...)
	rightCopy := append([]string(nil), right...)
	sort.Strings(leftCopy)
	sort.Strings(rightCopy)
	return sameStrings(leftCopy, rightCopy)
}

func validateLocaleMetadata(code string, metadata Metadata) error {
	if metadata.Language != code || strings.TrimSpace(metadata.Name) == "" ||
		strings.TrimSpace(metadata.NativeName) == "" ||
		(metadata.Direction != "ltr" && metadata.Direction != "rtl") {
		return fmt.Errorf("invalid locale metadata: %s", code)
	}
	return nil
}

func sameInterpolationVariables(left, right string) bool {
	leftVariables := interpolationPattern.FindAllStringSubmatch(left, -1)
	rightVariables := interpolationPattern.FindAllStringSubmatch(right, -1)
	if len(leftVariables) != len(rightVariables) {
		return false
	}
	counts := make(map[string]int, len(leftVariables))
	for _, match := range leftVariables {
		counts[match[1]]++
	}
	for _, match := range rightVariables {
		counts[match[1]]--
	}
	for _, count := range counts {
		if count != 0 {
			return false
		}
	}
	return true
}

// Supported returns all languages derived from the embedded locale files.
func Supported() []Metadata {
	result := make([]Metadata, 0, len(registry))
	for _, locale := range registry {
		metadata := locale.Meta
		metadata.PluralCategories = append([]string(nil), locale.Meta.PluralCategories...)
		result = append(result, metadata)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Language < result[j].Language })
	return result
}

// Text returns one localized message, falling back to English for unknown languages or keys.
func Text(language, key string) string {
	locale, ok := registry[languageCode(language)]
	if !ok {
		locale = registry["en"]
	}
	if value := locale.Messages[key]; value != "" {
		return value
	}
	return registry["en"].Messages[key]
}

// Format substitutes named placeholders in one localized message.
func Format(language, key string, values map[string]any) string {
	code := languageCode(language)
	if _, ok := registry[code]; !ok {
		code = "en"
	}
	return formatMessage(Text(code, key), code, values)
}

// Pluralize selects a CLDR plural category and formats its named placeholders.
func Pluralize(language, key string, count int, values map[string]any) string {
	locale, ok := registry[languageCode(language)]
	if !ok {
		locale = registry["en"]
	}
	pluralKey := strings.TrimPrefix(key, "plurals.")
	forms := locale.Plurals[pluralKey]
	if len(forms) == 0 {
		forms = registry["en"].Plurals[pluralKey]
	}
	category := "other"
	if count == 0 {
		if _, ok := forms["zero"]; ok {
			category = "zero"
		} else {
			category = pluralCategory(locale.Meta.Language, count)
		}
	} else {
		category = pluralCategory(locale.Meta.Language, count)
	}
	text := forms[category]
	if text == "" {
		text = forms["other"]
	}
	arguments := make(map[string]any, len(values)+1)
	for name, value := range values {
		arguments[name] = value
	}
	arguments["count"] = count
	return formatMessage(text, locale.Meta.Language, arguments)
}

// PluralForms returns a copy of every category for a plural message.
func PluralForms(language, key string) map[string]string {
	locale, ok := registry[languageCode(language)]
	if !ok {
		locale = registry["en"]
	}
	forms := locale.Plurals[strings.TrimPrefix(key, "plurals.")]
	if len(forms) == 0 {
		forms = registry["en"].Plurals[strings.TrimPrefix(key, "plurals.")]
	}
	result := make(map[string]string, len(forms))
	for category, message := range forms {
		result[category] = message
	}
	return result
}

func pluralCategory(code string, count int) string {
	// x/text's integer matcher does not expose Italian's cardinal `many` form.
	if code == "it" && count > 0 && count%1_000_000 == 0 {
		return "many"
	}
	tag, err := language.Parse(code)
	if err != nil {
		tag = language.English
	}
	return pluralCategoryForTag(tag, count)
}

func pluralCategoryForTag(tag language.Tag, count int) string {
	form := plural.Cardinal.MatchPlural(tag, count, 0, 0, 0, 0)
	if category, ok := map[plural.Form]string{
		plural.Zero: "zero", plural.One: "one", plural.Two: "two",
		plural.Few: "few", plural.Many: "many", plural.Other: "other",
	}[form]; ok {
		return category
	}
	return "other"
}

func formatMessage(message, language string, values map[string]any) string {
	for name, value := range values {
		message = strings.ReplaceAll(message, "{"+name+"}", formatValue(value, language))
	}
	return message
}

func formatValue(value any, code string) string {
	tag, err := language.Parse(code)
	if err != nil {
		tag = language.English
	}
	switch numeric := value.(type) {
	case int:
		return message.NewPrinter(tag).Sprintf("%v", number.Decimal(numeric))
	case int64:
		return message.NewPrinter(tag).Sprintf("%v", number.Decimal(numeric))
	default:
		return fmt.Sprint(value)
	}
}

// Resolve applies the query, cookie, Accept-Language, and English fallback order.
func Resolve(r *http.Request) Locale {
	return ResolveWithDefault(r, "en")
}

// ResolveWithDefault resolves request preferences before using a supported default locale.
func ResolveWithDefault(r *http.Request, defaultLanguage string) Locale {
	defaultLanguage = languageCode(defaultLanguage)
	if _, ok := registry[defaultLanguage]; !ok {
		defaultLanguage = "en"
	}
	if query := r.URL.Query(); query.Has("lang") {
		if code := languageCode(query.Get("lang")); code != "" {
			if locale, ok := registry[code]; ok {
				return locale
			}
		}
		return registry[defaultLanguage]
	}
	if cookie, err := r.Cookie("lang"); err == nil {
		if locale, ok := registry[languageCode(cookie.Value)]; ok {
			return locale
		}
	}
	type preference struct {
		code    string
		quality float64
		order   int
	}
	preferences := make([]preference, 0)
	for order, value := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		parts := strings.SplitN(strings.TrimSpace(value), ";", 2)
		item := preference{code: languageCode(parts[0]), quality: 1, order: order}
		if len(parts) == 2 {
			for _, parameter := range strings.Split(parts[1], ";") {
				key, raw, found := strings.Cut(strings.TrimSpace(parameter), "=")
				if found && strings.EqualFold(key, "q") {
					quality, err := strconv.ParseFloat(raw, 64)
					if err != nil || quality < 0 || quality > 1 {
						item.quality = 0
					} else {
						item.quality = quality
					}
				}
			}
		}
		preferences = append(preferences, item)
	}
	sort.SliceStable(preferences, func(i, j int) bool {
		if preferences[i].quality == preferences[j].quality {
			return preferences[i].order < preferences[j].order
		}
		return preferences[i].quality > preferences[j].quality
	})
	for _, preference := range preferences {
		if preference.quality == 0 {
			continue
		}
		if locale, ok := registry[preference.code]; ok {
			return locale
		}
	}
	return registry[defaultLanguage]
}

// File returns the complete locale JSON document for supported language codes.
func File(code string) ([]byte, bool) {
	code = languageCode(code)
	if _, ok := registry[code]; !ok {
		return nil, false
	}
	contents, err := localeFiles.ReadFile("locales/" + code + ".json")
	return contents, err == nil
}

func languageCode(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if index := strings.IndexByte(value, '-'); index >= 0 {
		value = value[:index]
	}
	return value
}
