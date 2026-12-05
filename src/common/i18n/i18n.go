// Package i18n provides the shared embedded locale registry.
package i18n

import (
	"embed"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

//go:embed locales/*.json
var localeFiles embed.FS

type Metadata struct {
	Language   string `json:"language"`
	Name       string `json:"name"`
	NativeName string `json:"native_name"`
	Direction  string `json:"direction"`
	Version    string `json:"version"`
}

type Locale struct {
	Meta     Metadata          `json:"meta"`
	Messages map[string]string `json:"messages"`
}

var registry = map[string]Locale{}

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
	base, ok := registry["en"]
	if !ok {
		panic("English locale is required")
	}
	for code, locale := range registry {
		if len(locale.Messages) != len(base.Messages) {
			panic("translation key count mismatch: " + code)
		}
		for key := range base.Messages {
			if _, ok := locale.Messages[key]; !ok {
				panic("missing translation key " + key + " in " + code)
			}
		}
	}
}

// Supported returns all languages derived from the embedded locale files.
func Supported() []Metadata {
	result := make([]Metadata, 0, len(registry))
	for _, locale := range registry {
		result = append(result, locale.Meta)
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

// Resolve applies the query, cookie, Accept-Language, and English fallback order.
func Resolve(r *http.Request) Locale {
	if code := languageCode(r.URL.Query().Get("lang")); code != "" {
		if locale, ok := registry[code]; ok {
			return locale
		}
		return registry["en"]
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
	return registry["en"]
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
