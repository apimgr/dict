package server

import (
	"embed"
	"encoding/json"
	"html/template"
	"net/url"
	"strings"

	"github.com/apimgr/dict/src/common/i18n"
)

//go:embed template
var frontendTemplateFiles embed.FS

var pageTemplate = template.Must(template.New("public").Funcs(template.FuncMap{
	"join": strings.Join,
	"urlquery": url.QueryEscape,
	"replace": strings.ReplaceAll,
	"plural": func(key, language string, count int) string {
		return i18n.Pluralize(language, key, count, nil)
	},
	"format": func(key, language string, arguments ...any) string {
		values := make(map[string]any, len(arguments)/2)
		for index := 0; index+1 < len(arguments); index += 2 {
			name, ok := arguments[index].(string)
			if ok {
				values[name] = arguments[index+1]
			}
		}
		return i18n.Format(language, key, values)
	},
	"path": templatePath,
}).ParseFS(frontendTemplateFiles,
	"template/layout/public.tmpl",
	"template/page/contact.tmpl",
	"template/page/error.tmpl",
))

var healthPageTemplate = template.Must(template.New("health").Funcs(template.FuncMap{
	"healthReasonLabel":         healthReasonLabel,
	"healthRestartReasonLabel":  healthRestartReasonLabel,
	"healthDisplayTime":         healthDisplayTime,
	"healthDisplayTimeForHost":  healthDisplayTimeForHost,
	"replace":                   strings.ReplaceAll,
	"pluralForms": func(language, key string) string {
		encoded, err := json.Marshal(i18n.PluralForms(language, key))
		if err != nil {
			return "{}"
		}
		return string(encoded)
	},
	"path":                      templatePath,
}).ParseFS(frontendTemplateFiles, "template/page/health.tmpl"))
