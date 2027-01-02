package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"expvar"
	"html"
	"html/template"
	"net/http"
	"net/http/pprof"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	runtimepprof "runtime/pprof"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/go-chi/chi/v5"
)

var componentGalleryTextNode = regexp.MustCompile(`>([^<>]+)<`)
var componentGalleryAttribute = regexp.MustCompile(`(aria-label|title|placeholder|data-loading-text)="([^"]*)"`)

func componentGalleryMessageKey(value string) string {
	digest := sha256.Sum256([]byte(value))
	var slug strings.Builder
	for _, character := range strings.ToLower(value) {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			slug.WriteRune(character)
		} else if slug.Len() > 0 && !strings.HasSuffix(slug.String(), "_") {
			slug.WriteByte('_')
		}
		if slug.Len() >= 36 {
			break
		}
	}
	name := strings.Trim(slug.String(), "_")
	return "debug.components.text." + name + "_" + hex.EncodeToString(digest[:4])
}

func componentGalleryMessage(language, value string) (string, bool) {
	key := componentGalleryMessageKey(value)
	message := i18n.Text(language, key)
	if message == "" || message == key {
		return value, false
	}
	return message, true
}

func localizeComponentGallery(source, language string) string {
	source = componentGalleryTextNode.ReplaceAllStringFunc(source, func(node string) string {
		value := node[1 : len(node)-1]
		trimmed := strings.TrimSpace(value)
		message, found := componentGalleryMessage(language, trimmed)
		if !found {
			return node
		}
		leading := value[:len(value)-len(strings.TrimLeft(value, " \t\r\n"))]
		trailing := value[len(strings.TrimRight(value, " \t\r\n")):]
		return ">" + leading + html.EscapeString(message) + trailing + "<"
	})
	return componentGalleryAttribute.ReplaceAllStringFunc(source, func(attribute string) string {
		parts := componentGalleryAttribute.FindStringSubmatch(attribute)
		message, found := componentGalleryMessage(language, parts[2])
		if !found {
			return attribute
		}
		return parts[1] + `="` + html.EscapeString(message) + `"`
	})
}

func (s *Server) registerDebugRoutes(registry *RouteRegistry, router chi.Router) error {
	secure := func(handler http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			s.requireOperatorToken(handler).ServeHTTP(w, r)
		}
	}
	add := func(method, path, operationID, summary string, handler http.HandlerFunc) error {
		return registry.Add(router, Route{Method: method, Kind: "internal", Path: path, OperationID: operationID, Summary: summary, Auth: "operator", Internal: true, DebugOnly: true, Handler: secure(handler)})
	}
	if err := add(http.MethodGet, "/debug/pprof", "debugPprofIndex", "Read the debug profiling index", pprof.Index); err != nil {
		return err
	}
	if err := add(http.MethodGet, "/debug/pprof/cmdline", "debugPprofCommandLine", "Read the debug process command line", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(filepath.Base(os.Args[0]) + "\n")) }); err != nil {
		return err
	}
	if err := add(http.MethodGet, "/debug/pprof/profile", "debugPprofProfile", "Collect a debug CPU profile", pprof.Profile); err != nil {
		return err
	}
	if err := add(http.MethodGet, "/debug/pprof/symbol", "debugPprofSymbolGet", "Read debug profiling symbols", pprof.Symbol); err != nil {
		return err
	}
	if err := add(http.MethodPost, "/debug/pprof/symbol", "debugPprofSymbolPost", "Resolve debug profiling symbols", pprof.Symbol); err != nil {
		return err
	}
	if err := add(http.MethodGet, "/debug/pprof/trace", "debugPprofTrace", "Collect a debug execution trace", pprof.Trace); err != nil {
		return err
	}
	for _, route := range []struct {
		path, id, summary string
		handler           http.HandlerFunc
	}{
		{"/debug/vars", "debugVars", "Read debug process variables", s.debugVars},
		{"/debug/memory", "debugMemory", "Read debug memory statistics", s.debugMemory},
		{"/debug/goroutines", "debugGoroutines", "Read debug goroutine stacks", s.debugGoroutines},
	} {
		if err := add(http.MethodGet, route.path, route.id, route.summary, route.handler); err != nil {
			return err
		}
	}
	if err := add(http.MethodGet, "/debug/routes", "debugRoutes", "Read registered route metadata", s.debugRoutes); err != nil {
		return err
	}
	if err := add(http.MethodGet, "/debug/config", "debugConfig", "Read sanitized effective configuration", s.debugConfigHandler); err != nil {
		return err
	}
	if err := add(http.MethodGet, "/debug/cache", "debugCache", "Read application cache statistics", s.debugCache); err != nil {
		return err
	}
	if err := add(http.MethodGet, "/debug/db", "debugDatabase", "Read database connection statistics", s.debugDatabase); err != nil {
		return err
	}
	if err := add(http.MethodGet, "/debug/scheduler", "debugScheduler", "Read scheduler task status", s.debugScheduler); err != nil {
		return err
	}
	if err := add(http.MethodGet, "/debug/error500", "debugError500", "Render the themed internal server error page", s.debugError500); err != nil {
		return err
	}
	if err := add(http.MethodGet, "/debug/components", "debugComponents", "Review shared components across themes and directions", s.debugComponents); err != nil {
		return err
	}
	for _, profile := range []string{"heap", "goroutine", "allocs", "block", "mutex", "threadcreate"} {
		if err := add(http.MethodGet, "/debug/pprof/"+profile, "debugPprof"+strings.ToUpper(profile[:1])+profile[1:], "Read the debug "+profile+" profile", pprof.Handler(profile).ServeHTTP); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) debugComponents(w http.ResponseWriter, r *http.Request) {
	language := i18n.Resolve(r).Meta.Language
	gallery := `<section class="stack" role="region" aria-label="Component gallery">
<section class="stack"><h2>Buttons</h2><p>Default, hover, active, keyboard focus, disabled, and loading states. Hover and focus the enabled examples to inspect their interactive states.</p><div class="cluster" data-component="button" data-state="default hover active focus-visible"><button class="btn">Default</button><button class="btn btn-primary">Primary</button><button class="btn btn-secondary">Secondary</button><button class="btn btn-danger">Danger</button><button class="btn btn-ghost">Ghost</button><button class="btn btn-icon" aria-label="Close" title="Close">×</button><button class="btn btn-primary btn--block">Full width</button></div><div class="cluster" data-component="button" data-size="sm" data-state="default hover active focus-visible"><button class="btn btn-sm">Default small</button><button class="btn btn-primary btn-sm">Primary small</button><button class="btn btn-secondary btn-sm">Secondary small</button><button class="btn btn-danger btn-sm">Danger small</button><button class="btn btn-ghost btn-sm">Ghost small</button><button class="btn btn-icon btn-sm" aria-label="Close small" title="Close small">×</button></div><div class="cluster" data-component="button" data-size="lg" data-state="default hover active focus-visible"><button class="btn btn-lg">Default large</button><button class="btn btn-primary btn-lg">Primary large</button><button class="btn btn-secondary btn-lg">Secondary large</button><button class="btn btn-danger btn-lg">Danger large</button><button class="btn btn-ghost btn-lg">Ghost large</button><button class="btn btn-icon btn-lg" aria-label="Close large" title="Close large">×</button></div><div class="cluster" data-component="button" data-size="xl" data-state="default hover active focus-visible"><button class="btn btn-xl">Default extra large</button><button class="btn btn-primary btn-xl">Primary extra large</button><button class="btn btn-secondary btn-xl">Secondary extra large</button><button class="btn btn-danger btn-xl">Danger extra large</button><button class="btn btn-ghost btn-xl">Ghost extra large</button><button class="btn btn-icon btn-xl" aria-label="Close extra large">×</button></div><div class="cluster" data-component="button" data-state="disabled loading active"><button class="btn btn-primary" aria-busy="true" data-loading-text="Saving">Saving</button><button class="btn btn-secondary" aria-pressed="true">Pressed</button><button class="btn btn-primary" disabled>Disabled</button><button class="btn btn-secondary" tabindex="0">Keyboard focus</button></div></section>
<section class="stack"><h2>Inputs and form groups</h2><div class="grid" data-component="input" data-state="default"><label>Input small<input class="input input-sm" value="Dictionary"></label><label>Input medium<input class="input" value="Dictionary"></label><label>Input large<input class="input input-lg" value="Dictionary"></label><label>Select default<select class="input"><option>All dictionaries</option></select></label><label>Textarea default<textarea class="input">Editable text</textarea></label></div><div class="grid" data-component="input" data-state="hover-focus-invalid-disabled-readonly"><label>Hover or focus<input class="input" value="Focus with Tab"></label><label>Invalid<input class="input" aria-invalid="true" aria-describedby="gallery-invalid-message" value="Invalid value"><span id="gallery-invalid-message">Enter a valid value.</span></label><label>Disabled<input class="input" disabled value="Unavailable"></label><label>Read only<input class="input" readonly value="Read only value"></label><label>Disabled select<select class="input" disabled><option>Unavailable</option></select></label></div><div class="form-group form-group--error" data-component="form-group" data-state="error"><label class="form-group-label" for="gallery-required">Required field</label><input class="input" id="gallery-required" aria-invalid="true" aria-describedby="gallery-required-error"><p class="form-group-error" id="gallery-required-error">A value is required.</p></div><div class="form-group form-group--success" data-component="form-group" data-state="success"><label class="form-group-label" for="gallery-valid">Validated field</label><input class="input" id="gallery-valid" value="Ready" aria-describedby="gallery-valid-help"><p class="form-group-help" id="gallery-valid-help">This value is ready to use.</p></div></section>
<section class="stack"><h2>Choices and pickers</h2><div class="cluster" data-component="toggle" data-size="sm" data-state="off on focus off+disabled on+disabled"><label class="toggle toggle-sm"><input type="checkbox"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Off</span></label><label class="toggle toggle-sm"><input type="checkbox" checked><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">On</span></label><label class="toggle toggle-sm"><input type="checkbox" disabled><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Off and disabled</span></label><label class="toggle toggle-sm"><input type="checkbox" checked disabled><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">On and disabled</span></label></div><div class="cluster" data-component="toggle" data-size="lg" data-state="off on focus off+disabled on+disabled"><label class="toggle toggle-lg"><input type="checkbox"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Off, large</span></label><label class="toggle toggle-lg"><input type="checkbox" checked><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">On, large</span></label><label class="toggle toggle-lg"><input type="checkbox" disabled><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Off and disabled, large</span></label><label class="toggle toggle-lg"><input type="checkbox" checked disabled><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">On and disabled, large</span></label></div><fieldset class="cluster" data-component="check-radio" data-state="off on focus off+disabled on+disabled indeterminate"><legend>Checkbox and radio states</legend><label class="check"><input class="check-box" type="checkbox"><span class="check-label">Unchecked</span></label><label class="check"><input class="check-box" type="checkbox" checked><span class="check-label">Checked</span></label><label class="check"><span class="check-box check-box-indeterminate" role="checkbox" aria-checked="mixed" aria-label="Indeterminate checkbox" tabindex="0"></span><span class="check-label">Indeterminate checkbox</span></label><label class="check"><input class="check-box" type="checkbox" disabled><span class="check-label">Unchecked and disabled</span></label><label class="check"><input class="check-box" type="checkbox" checked disabled><span class="check-label">Checked and disabled</span></label><label class="check"><input class="check-box" type="radio" name="gallery-radio"><span class="check-label">Radio off</span></label><label class="check"><input class="check-box" type="radio" name="gallery-radio" checked><span class="check-label">Radio on</span></label><label class="check"><input class="check-box" type="radio" name="gallery-radio-disabled" disabled><span class="check-label">Radio disabled</span></label></fieldset><div class="cluster" data-component="tile" data-state="default hover selected focus disabled"><button class="tile" type="button"><span class="tile-icon">◌</span><span class="tile-label">Default tile</span></button><button class="tile" type="button"><span class="tile-icon">✓</span><span class="tile-label">Selected tile</span></button><button class="tile" type="button" aria-pressed="true"><span class="tile-icon">✓</span><span class="tile-label">Selected picker</span></button><button class="tile" type="button" disabled><span class="tile-label">Disabled tile</span></button><button class="tile tile-sm" type="button">Small tile</button><button class="tile tile-lg" type="button">Large tile</button><button class="tile tile-xl" type="button">Extra large tile</button></div></section>
<section class="stack"><h2>Badges, statuses, alerts, and toasts</h2><div class="cluster" data-component="badge" data-size="sm" data-state="ok warning error info neutral"><span class="badge badge-ok badge-sm">OK</span><span class="badge badge-warning badge-sm">Warning</span><span class="badge badge-error badge-sm">Error</span><span class="badge badge-info badge-sm">Info</span><span class="badge badge-neutral badge-sm">Neutral</span><span class="badge badge-production badge-sm">Production</span><span class="badge badge-development badge-sm">Development</span><span class="badge badge-debug badge-sm">Debug</span></div><div class="cluster" data-component="badge" data-size="lg" data-state="ok warning error info neutral"><span class="badge badge-ok badge-lg">✓ OK</span><span class="badge badge-warning badge-lg">! Warning</span><span class="badge badge-error badge-lg">× Error</span><span class="badge badge-info badge-lg">i Info</span><span class="badge badge-neutral badge-lg">Neutral</span><span class="badge badge-production badge-lg">Production</span><span class="badge badge-development badge-lg">Development</span><span class="badge badge-debug badge-lg">Debug</span></div><div class="cluster" data-component="status" data-state="ok warning error info neutral"><span class="status status-ok"><span class="status-icon status-icon-ok">✓</span><span class="status-text">Ready</span></span><span class="status status-info"><span class="status-icon status-icon-info">i</span><span class="status-text">Information</span></span><span class="status status-warning"><span class="status-icon status-icon-warning">!</span><span class="status-text">Warning</span></span><span class="status status-error"><span class="status-icon status-icon-error">×</span><span class="status-text">Error</span></span><span class="status status-neutral"><span class="status-icon status-icon-neutral">•</span><span class="status-text">Neutral</span></span></div><div class="stack" data-component="alert" data-state="info success warning error"><div class="alert alert-info" role="status"><strong class="alert-title">Information</strong><p class="alert-text">Informational update.</p></div><div class="alert alert-success" role="status"><strong class="alert-title">Saved</strong><p class="alert-text">Your preference was saved.</p></div><div class="alert alert-warning" role="alert"><strong class="alert-title">Review needed</strong><p class="alert-text">Check this setting before continuing.</p></div><div class="alert alert-error" role="alert"><strong class="alert-title">Could not save</strong><p class="alert-text">Try again after checking the form.</p></div></div><div class="toast-container" data-component="toast" data-state="success info warning error removing"><div class="toast toast-success"><span class="toast-icon">✓</span><span class="toast-message">Saved successfully</span><span class="toast-progress"></span><button class="toast-close" type="button" aria-label="Dismiss saved notification" title="Dismiss saved notification">×</button></div><div class="toast toast-info"><span class="toast-icon">i</span><span class="toast-message">Information update</span><span class="toast-progress"></span></div><div class="toast toast-warning"><span class="toast-icon">!</span><span class="toast-message">Review this setting</span><span class="toast-progress"></span></div><div class="toast toast-error"><span class="toast-icon">×</span><span class="toast-message">Save failed</span><span class="toast-progress"></span></div><div class="toast toast-removing toast-error"><span class="toast-message">Exit animation state</span></div></div></section>
<section class="stack"><h2>Panels, dialogs, and empty states</h2><details class="panel panel--disclosure" data-component="panel" data-state="open" open><summary class="panel-header"><span class="panel-title">Open collapsible panel</span><span class="panel-chevron" aria-hidden="true">⌄</span></summary><div class="panel-body">Panel content with an action.</div></details><details class="panel panel--disclosure" data-component="panel" data-state="closed"><summary class="panel-header"><span class="panel-title">Closed collapsible panel</span><span class="panel-chevron" aria-hidden="true">›</span></summary><div class="panel-body">Expanded content.</div></details><section class="panel panel--disclosure" data-component="panel" data-state="empty"><header class="panel-header"><h3 class="panel-title">No saved searches</h3></header><div class="panel-body"><section class="empty-state empty-state-lg"><span class="empty-state-icon" aria-hidden="true">⌕</span><h4 class="empty-state-title">No saved searches</h4><p class="empty-state-message">Search for a word to create your first result.</p></section></div></section><section class="panel panel--wide" data-component="panel" data-state="error"><header class="panel-header"><h3 class="panel-title">Search history</h3></header><div class="panel-body"><div class="alert alert-error" role="alert">Search history is temporarily unavailable.</div></div></section><a class="btn btn-secondary" href="/server/preferences" data-dialog-open="gallery-confirm-dialog">Open modal preview</a><dialog class="modal" id="gallery-confirm-dialog" aria-modal="true" aria-labelledby="gallery-confirm-title" data-component="modal" data-state="open closing focus-trapped backdrop"><header class="modal-header" id="gallery-confirm-title">Confirm changes</header><div class="modal-body"><p class="alert-text">Review the selected preferences before saving.</p></div><footer class="modal-actions"><form method="dialog"><button class="btn btn-secondary" autofocus>Cancel</button></form><form method="dialog"><button class="btn btn-primary">Save</button></form></footer></dialog><div class="modal" popover data-component="popover" data-state="open focus-trapped backdrop closing">Quick actions</div><section class="empty-state empty-state-lg" data-component="empty-state" data-size="lg"><span class="empty-state-icon" aria-hidden="true">⌕</span><h3 class="empty-state-title">No entries found</h3><p class="empty-state-message">Try another word or clear the selected filter.</p></section><section class="empty-state empty-state-xl" data-component="empty-state" data-size="xl"><span class="empty-state-icon" aria-hidden="true">⌕</span><h3 class="empty-state-title">No dictionary selected</h3><p class="empty-state-message">Choose a dictionary to see its entries.</p></section></section>
<section class="stack"><h2>Tables and navigation</h2><div class="table-wrapper" tabindex="0" data-component="table" data-size="sm" data-state="empty"><table class="data-table data-table-sm"><caption class="data-table-caption">Empty table state</caption><thead class="data-table-head"><tr><th scope="col">Dictionary</th><th scope="col">Entries</th></tr></thead><tbody class="data-table-body"></tbody></table></div><div class="table-wrapper" tabindex="0" data-component="table" data-size="sm" data-state="one-row sorted"><table class="data-table"><caption class="data-table-caption">One row</caption><thead class="data-table-head"><tr><th scope="col">Dictionary</th><th scope="col">Entries</th></tr></thead><tbody class="data-table-body"><tr class="data-table-row"><th scope="row">English to French</th><td>1,240</td></tr></tbody></table></div><div class="table-wrapper" tabindex="0" data-component="table" data-size="sm" data-state="many-rows"><table class="data-table"><caption class="data-table-caption">Many rows; the wrapper owns horizontal scrolling.</caption><thead class="data-table-head"><tr><th scope="col" aria-sort="ascending">Dictionary</th><th scope="col">Language</th><th scope="col">Entries</th><th scope="col">License</th></tr></thead><tbody class="data-table-body"><tr class="data-table-row"><th scope="row">English to French</th><td>English, French</td><td>1,240</td><td>GPL</td></tr><tr class="data-table-row"><th scope="row">French to English</th><td>French, English</td><td>1,190</td><td>GPL</td></tr><tr class="data-table-row"><th scope="row">German to English</th><td>German, English</td><td>980</td><td>CC BY-SA</td></tr></tbody></table></div><nav class="nav-links" aria-label="Example navigation" data-component="navigation"><a class="nav-link" href="#gallery-search">Search</a><a class="nav-link" href="#gallery-results" aria-current="page" data-component="link" data-state="default hover focus-visible current">Current page</a><a class="nav-link" href="#gallery-source">Source</a></nav><div class="nav-collapsed" data-component="navigation" data-state="collapsed"><nav class="nav-links" aria-label="Collapsed navigation"><a class="nav-link" href="#gallery-search">Search</a></nav></div><input class="nav-checkbox" id="gallery-nav-toggle" type="checkbox" aria-label="Open navigation" title="Open navigation"><label class="nav-toggle" for="gallery-nav-toggle">☰</label><nav class="nav-panel" aria-label="Navigation drawer"><label class="nav-close" for="gallery-nav-toggle">Close navigation</label><a class="nav-link" href="#gallery-search">Search</a><a class="nav-link" href="#gallery-results" aria-current="page">Current page</a></nav><label class="nav-overlay" for="gallery-nav-toggle">Close navigation drawer</label></section>
<section class="stack"><h2>Search, filters, results, and pagination</h2><form class="search-form search-form--lead" role="search" method="get" action="#gallery-search" data-component="search-form" data-state="default submit-states invalid-query no-results"><div class="search-form-row search-form-row--lead"><label for="gallery-search">Search term</label><input class="input search-form-input" id="gallery-search" name="q" value="dictionary"><button class="btn btn-primary" type="submit" data-loading-text="Searching">Search</button></div></form><form class="search-form" role="search" method="get" action="#gallery-invalid"><div class="search-form-row search-form-row--lead"><label for="gallery-search-invalid">Invalid search</label><input class="input search-form-input" id="gallery-search-invalid" name="q" aria-invalid="true" aria-describedby="gallery-search-error" value=""><button class="btn btn-primary" type="submit">Search</button></div><p id="gallery-search-error" role="alert">Enter a search term.</p><section class="empty-state"><h3 class="empty-state-title">No results for “example”</h3><p class="empty-state-message">Try another term or clear filters.</p></section></form><details class="filter-bar" data-component="filter-bar" data-state="default closed submit-states invalid-query no-results"><summary class="filter-bar-toggle">Filters</summary><div class="filter-bar-field"><label class="form-group-label" for="gallery-filter">Dictionary</label><select class="input input-sm" id="gallery-filter"><option>All dictionaries</option></select></div><button class="btn btn-ghost btn-sm" type="button">Clear filters</button></details><ol class="result-list" data-component="result-list" data-state="default hover focus-visible long-title long-url"><li class="result-item"><a class="result-title" href="#gallery-source">A deliberately long dictionary title that wraps at narrow widths</a><p class="result-meta">Source · License</p><p class="result-desc">A result description with enough text to inspect its spacing.</p><div class="result-actions"><a class="btn btn-secondary btn-sm" href="#gallery-source">Open source</a></div><a class="result-title" href="#gallery-a-long-URL-that-wraps-safely-without-widening-the-page">Long URL wrap example</a></li></ol><nav class="pagination" aria-label="Search result pages" data-component="pagination" data-state="first middle last focus-visible"><a class="pagination-link" href="#gallery-page-1">Previous</a><a class="pagination-link" href="#gallery-page-1">1</a><a class="pagination-link" href="#gallery-page-2" aria-current="page">2</a><a class="pagination-link" href="#gallery-page-3">3</a><a class="pagination-link" href="#gallery-page-3">Next</a><p class="pagination-info">Page 2 of 3</p></nav><nav class="pagination" aria-label="First result page"><span class="pagination-link" aria-disabled="true">Previous</span><a class="pagination-link" href="#gallery-page-1" aria-current="page">1</a><a class="pagination-link" href="#gallery-page-2">2</a><a class="pagination-link" href="#gallery-page-2">Next</a></nav><nav class="pagination" aria-label="Last result page"><a class="pagination-link" href="#gallery-page-2">Previous</a><a class="pagination-link" href="#gallery-page-2">2</a><a class="pagination-link" href="#gallery-page-3" aria-current="page">3</a><span class="pagination-link" aria-disabled="true">Next</span></nav></section>
<section class="stack"><h2>Stats, tags, progress, and info lists</h2><dl class="stats-grid grid" data-component="stats" data-state="short long"><div class="stat"><dt class="stat-label">Entries</dt><dd class="stat-value">1,240</dd></div><div class="stat"><dt class="stat-label">Last updated</dt><dd class="stat-value">Updated from the verified offline source archive last week</dd></div></dl><ul class="tag-list" data-component="tag" data-state="default hover focus-visible removable"><li class="tag"><a class="tag-link" href="#gallery-search">French</a><span class="tag-meta">Language</span></li><li class="tag tag--removable"><a class="tag-link" href="#gallery-search">Dictionary</a><span class="tag-meta">Recent</span><form class="tag-form" method="post" action="#"><input type="hidden" name="csrf_token" value="gallery"><button class="tag-remove" type="submit" aria-label="Remove Dictionary tag" title="Remove Dictionary tag">×</button></form></li></ul><progress class="progress progress-sm" value="45" max="100" data-component="progress">45%</progress><progress class="progress progress-lg" data-component="progress">Loading</progress><dl class="info-list" data-component="info-list"><dt class="info-label">Status</dt><dd class="info-value">Ready</dd></dl><aside class="site-banner site-banner-info" data-component="site-banner"><span class="site-banner-icon" aria-hidden="true">i</span><span class="site-banner-text">A new dictionary release is available.</span><button class="site-banner-dismiss" type="button">Dismiss</button><button class="site-banner-close" type="button" aria-label="Close update notice" title="Close update notice">×</button></aside><aside class="site-banner site-banner-warning"><span class="site-banner-icon" aria-hidden="true">!</span><span class="site-banner-text">The server is in maintenance mode.</span></aside><aside class="site-banner site-banner-error"><span class="site-banner-icon" aria-hidden="true">×</span><span class="site-banner-text">The connection was interrupted.</span></aside><aside class="site-banner site-banner-success"><span class="site-banner-icon" aria-hidden="true">✓</span><span class="site-banner-text">Preferences saved.</span></aside><span class="icon icon-sm" aria-hidden="true">←</span><span class="icon" aria-hidden="true">⌕</span><span class="icon icon-lg" aria-hidden="true">←</span><span class="icon icon-xl" aria-hidden="true">★</span><span class="icon icon-hero" aria-hidden="true">⌕</span><span class="icon icon--mirror" aria-hidden="true">←</span></section>
<section class="stack"><h2>Feature components</h2><div class="banner-dock" data-component="banner-dock"><section class="cookie-banner"><div class="cookie-banner-content"><p class="cookie-message">This site uses essential cookies. <a class="policy-link" href="#gallery-policy">Privacy policy</a> · <a class="policy-link" href="#gallery-preferences">Manage preferences</a></p><div class="cookie-buttons"><button class="btn btn-secondary btn-sm" type="button">Decline optional</button><button class="btn btn-primary btn-sm" type="button">Accept all</button></div></div></section></div><details class="menu" data-component="menu"><summary class="menu-summary">More actions</summary><a class="dropdown-item" href="#gallery-source">View source</a><div class="dropdown"><button class="btn btn-secondary" type="button">Options</button><div class="dropdown-content"><a class="dropdown-item" href="#gallery-source">Details</a></div></div></details><div class="status-banner status-info"><span class="status-icon status-icon-ok">i</span><span class="status-text">Server is ready</span><span class="spinner" aria-hidden="true"></span><span class="auto-refresh">Refreshes in 30 seconds</span></div><div class="code-block" data-component="code-and-copy"><header class="code-header"><span class="code-lang">Shell</span><button class="copy-btn" type="button" aria-label="Copy command"><span class="copy-icon" aria-hidden="true">▢</span><span class="copy-text">Copy</span></button></header><pre tabindex="0" class="code-content code-content--wrap"><code>dict --server https://dictionary.example/search</code></pre><p class="copy-value long-string is-copied" tabindex="0">Copied: https://dictionary.example.test/a/long/path/to/a/resource</p></div><ul class="feature-list" data-component="feature-list"><li class="feature-enabled">Offline lookup available</li><li class="feature-disabled">Remote lookup disabled</li></ul><ul class="node-list" data-component="node-list"><li class="node-item">Local node · Ready</li></ul><header class="topbar"><span>Operator workspace</span><button class="notification-bell" type="button" aria-label="Notifications" title="Notifications">◉</button><div class="profile-menu"><span class="avatar" aria-hidden="true">D</span><span>Dictionary operator</span></div></header><aside class="sidebar"><nav aria-label="Operator sections"><a class="dropdown-item" href="#gallery-overview">Overview</a></nav></aside><footer class="admin-footer">Operator workspace status: ready</footer><form class="theme-toggle-form" action="#gallery-theme" method="post"><input type="hidden" name="csrf_token" value="gallery"><button class="btn theme-button" data-theme="auto" type="submit" aria-label="Change color theme" title="Change color theme"><span class="theme-button-icon-dark" aria-hidden="true">☾</span><span class="theme-button-icon-light" aria-hidden="true">☀</span><span class="theme-button-icon-auto" aria-hidden="true">◐</span></button></form><a class="skip-link" href="#main-content">Skip to main content</a></section>

</section>`
	gallery += `<section class="stack" aria-label="Header, footer, and panel component coverage">
<section class="panel panel--disclosure" data-component="panel" data-state="actions-toolbar"><header class="panel-header"><h3 class="panel-title">Operator summary</h3><div class="panel-actions"><button class="btn btn-secondary btn-sm" type="button">Refresh</button></div></header><div class="panel-toolbar"><button class="btn btn-ghost btn-sm" type="button">Filter</button><span class="text-muted">Toolbar controls</span></div><div class="panel-body">Panel content with header actions and a toolbar.</div></section>
<header class="site-header" data-component="header"><a class="site-brand" href="#gallery-home">dict</a><nav class="nav-links" aria-label="Primary navigation"><a class="nav-link" href="#gallery-search">Search</a><a class="nav-link" href="#gallery-dictionaries">Dictionaries</a></nav><div class="site-header-actions"><a class="site-header-link" href="#gallery-preferences" aria-label="Preferences" title="Preferences">⚙</a><button class="btn theme-button" data-theme="auto" type="button" aria-label="Change color theme" title="Change color theme">◐</button></div></header>
<footer class="site-footer" data-component="footer"><p class="footer-links"><a href="#gallery-about">About</a> · <a href="#gallery-privacy">Privacy</a> · <a href="#gallery-help">Help</a></p><p class="footer-branding"><a href="#gallery-project">dict</a> · Offline dictionary</p><p class="footer-onion"><a class="footer-onion-link" href="#gallery-onion" aria-label="Tor service" title="Tor service">🧅</a> <code class="onion-address long-string" tabindex="0">exampleonionaddress0123456789abcdef.onion</code><button class="copy-btn" type="button" aria-label="Copy onion address" title="Copy onion address">▢</button></p><p class="footer-i2p"><a class="footer-i2p-link" href="#gallery-i2p" aria-label="I2P service" title="I2P service">◉</a> <code class="i2p-address long-string" tabindex="0">dictionary.example.i2p</code><button class="copy-btn" type="button" aria-label="Copy I2P address" title="Copy I2P address">▢</button></p></footer>
</section>
<section class="stack" aria-label="Additional component state coverage">
<section class="stack"><h2>Size-by-state coverage</h2><div class="cluster" data-component="button" data-size="sm" data-state="disabled loading"><button class="btn btn-sm" disabled>Disabled</button><button class="btn btn-primary btn-sm" aria-busy="true" data-loading-text="Saving">Saving</button><button class="btn btn-secondary btn-sm" aria-pressed="true">Pressed</button></div><div class="cluster" data-component="button" data-size="lg" data-state="disabled loading"><button class="btn btn-lg" disabled>Disabled</button><button class="btn btn-primary btn-lg" aria-busy="true" data-loading-text="Saving">Saving</button><button class="btn btn-secondary btn-lg" aria-pressed="true">Pressed</button></div><div class="cluster" data-component="button" data-size="xl" data-state="disabled loading"><button class="btn btn-xl" disabled>Disabled</button><button class="btn btn-primary btn-xl" aria-busy="true" data-loading-text="Saving">Saving</button><button class="btn btn-secondary btn-xl" aria-pressed="true">Pressed</button></div><div class="grid" data-component="input" data-size="sm" data-state="default hover focus invalid disabled read-only"><label>Invalid small<input class="input input-sm" aria-invalid="true" aria-describedby="gallery-invalid-sm" value="Invalid"></label><span id="gallery-invalid-sm">Enter a valid value.</span><label>Disabled small<input class="input input-sm" disabled value="Unavailable"></label><label>Read-only small<input class="input input-sm" readonly value="Read-only"></label></div><div class="grid" data-component="input" data-size="lg" data-state="default hover focus invalid disabled read-only"><label>Invalid large<input class="input input-lg" aria-invalid="true" aria-describedby="gallery-invalid-lg" value="Invalid"></label><span id="gallery-invalid-lg">Enter a valid value.</span><label>Disabled large<input class="input input-lg" disabled value="Unavailable"></label><label>Read-only large<input class="input input-lg" readonly value="Read-only"></label></div><div class="cluster" data-component="tile" data-size="sm" data-state="default hover selected focus disabled"><button class="tile tile-sm" type="button">Default small</button><button class="tile tile-sm" type="button" role="radio" aria-checked="true" tabindex="0"><span class="tile-icon">✓</span>Selected small</button><button class="tile tile-sm" type="button" disabled>Disabled small</button></div><div class="cluster" data-component="tile" data-size="lg" data-state="default hover selected focus disabled"><button class="tile tile-lg" type="button">Default large</button><button class="tile tile-lg" type="button" role="radio" aria-checked="true" tabindex="0"><span class="tile-icon">✓</span>Selected large</button><button class="tile tile-lg" type="button" disabled>Disabled large</button></div><div class="cluster" data-component="tile" data-size="xl" data-state="default hover selected focus disabled"><button class="tile tile-xl" type="button">Default extra large</button><button class="tile tile-xl" type="button" role="radio" aria-checked="true" tabindex="0"><span class="tile-icon">✓</span>Selected extra large</button><button class="tile tile-xl" type="button" disabled>Disabled extra large</button></div><div class="cluster" data-component="progress" data-size="sm" data-state="determinate indeterminate"><progress class="progress progress-sm" value="40" max="100">40%</progress><progress class="progress progress-sm">Loading</progress></div><div class="cluster" data-component="progress" data-size="lg" data-state="determinate indeterminate"><progress class="progress progress-lg" value="70" max="100">70%</progress><progress class="progress progress-lg">Loading</progress></div></section>
<section class="stack"><h2>Additional native and feature states</h2><div class="grid" data-component="input" data-state="select-readonly"><label>Read-only selected dictionary<input class="input" type="text" readonly value="English to French"><input type="hidden" name="database" value="eng-fra"></label><label>Disabled select<select class="input" disabled><option>Unavailable</option></select></label><label>Invalid select<select class="input" aria-invalid="true" aria-describedby="gallery-select-error"><option>Choose a dictionary</option></select><span id="gallery-select-error">Choose an available dictionary.</span></label><label>Invalid textarea<textarea class="input" aria-invalid="true" aria-describedby="gallery-textarea-error">Invalid text</textarea><span id="gallery-textarea-error">Review this value.</span></label><label>Read-only textarea<textarea class="input" readonly>Source text remains unchanged.</textarea></label><label>Disabled textarea<textarea class="input" disabled>Unavailable</textarea></label></div><div class="cluster" data-component="toggle" data-state="keyboard-focus"><label class="toggle toggle-sm"><input type="checkbox" tabindex="0"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Focus this toggle with Tab</span></label><label class="toggle toggle-lg"><input type="checkbox" tabindex="0" checked><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Focused on state</span></label></div><div class="cluster" data-component="check-radio" data-state="keyboard-focus"><label class="check"><input class="check-box" type="checkbox" tabindex="0"><span class="check-label">Focusable checkbox</span></label><label class="check"><input class="check-box" type="radio" tabindex="0" name="gallery-radio-focus"><span class="check-label">Focusable radio</span></label><label class="check"><input class="check-box" type="checkbox" disabled checked><span class="check-label">Checked and disabled</span></label></div><div class="cluster" data-component="hub-list" data-state="default hover focus-visible"><ul class="hub-list"><li class="hub-item"><a class="hub-link" href="#gallery-item" tabindex="0"><span class="hub-icon" aria-hidden="true">⌕</span><span class="hub-title">Dictionary resource</span><span class="hub-desc">Default, hover, and keyboard focus example.</span></a></li><li class="hub-item"><div class="hub-link"><span class="hub-title">Informational resource</span><span class="hub-desc">A card that does not link anywhere.</span></div></li></ul></div><div class="cluster" data-component="popover" data-state="open"><button class="btn btn-secondary" type="button" popovertarget="gallery-popover">Open preview popover</button><div class="modal" id="gallery-popover" popover>Popover open state. Escape or click outside to dismiss.</div></div><div class="cluster" data-component="modal" data-state="open closing focus-trapped backdrop"><a class="btn btn-secondary" href="/server/preferences" data-dialog-open="gallery-dialog">Open dialog preview</a><dialog class="modal" id="gallery-dialog" aria-modal="true" aria-labelledby="gallery-dialog-title"><header class="modal-header" id="gallery-dialog-title">Open dialog preview</header><div class="modal-body"><p>Use the dialog controls to inspect keyboard focus and backdrop behavior.</p></div><footer class="modal-actions"><form method="dialog"><button class="btn btn-secondary" autofocus>Cancel</button></form><form method="dialog"><button class="btn btn-primary">Save</button></form></footer></dialog><dialog class="modal" id="gallery-dialog-closing" aria-modal="true" aria-labelledby="gallery-dialog-closing-title" data-state="closing"><header class="modal-header" id="gallery-dialog-closing-title">Closing dialog preview</header><div class="modal-body">This row is the closing-state fixture for browser tests.</div></dialog></div><div class="code-block code-block-multi" data-component="code-and-copy"><header class="code-header"><span class="code-lang">Identifiers</span><button class="copy-btn is-copied" type="button" aria-label="Copied example"><span class="copy-icon" aria-hidden="true">✓</span><span class="copy-text">Copied</span></button></header><pre tabindex="0" class="code-content"><code>dictionary resource reference</code></pre><span class="copy-value long-string" tabindex="0">https://dictionary.example.test/path/to/source</span><span class="onion-address long-string" tabindex="0">exampleonionaddress0123456789abcdef.onion</span><span class="i2p-address long-string" tabindex="0">dictionary.example.i2p</span><span class="monospace-data">eng-fra</span><span class="ip-address">192.0.2.20</span><span class="uuid">550e8400-e29b-41d4-a716-446655440000</span><span class="api-token">own_0123456789abcdef</span><span class="hash">0123456789abcdef</span></div><div class="cluster" data-component="site-banner" data-state="all-variants"><aside class="site-banner site-banner-info"><span class="site-banner-icon">i</span><span class="site-banner-text">Information</span></aside><aside class="site-banner site-banner-warning"><span class="site-banner-icon">!</span><span class="site-banner-text">Warning</span></aside><aside class="site-banner site-banner-error"><span class="site-banner-icon">×</span><span class="site-banner-text">Error</span></aside><aside class="site-banner site-banner-success"><span class="site-banner-icon">✓</span><span class="site-banner-text">Success</span></aside></div><p data-component="pagination" data-state="one-page-not-rendered">Pagination is omitted when results fit on one page.</p><section class="stack" aria-labelledby="gallery-search-state-title"><h2 id="gallery-search-state-title">Search and filter states</h2><form class="search-form" role="search" method="get" action="#gallery-search-invalid" data-component="search-form" data-state="invalid-query"><div class="search-form-row"><label for="gallery-search-invalid">Search term</label><input class="input search-form-input" id="gallery-search-invalid" name="q" value="[" aria-invalid="true" aria-describedby="gallery-search-invalid-error"><button class="btn btn-primary" type="submit">Search</button></div><p class="form-group-error" id="gallery-search-invalid-error">Enter a valid search term.</p></form><details class="filter-bar" data-component="filter-bar" data-state="invalid-query"><summary class="filter-bar-toggle">Filters</summary><div class="filter-bar-field"><label for="gallery-filter-invalid">Minimum entries</label><input class="input" id="gallery-filter-invalid" name="minimum" value="many" aria-invalid="true" aria-describedby="gallery-filter-invalid-error"><p class="form-group-error" id="gallery-filter-invalid-error">Enter a whole number.</p></div></details><form class="search-form" role="search" method="get" action="#gallery-search-empty" data-component="search-form" data-state="no-results"><div class="search-form-row"><label for="gallery-search-empty">Search term</label><input class="input search-form-input" id="gallery-search-empty" name="q" value="unlisted term"><button class="btn btn-primary" type="submit">Search</button></div></form><ol class="result-list" data-component="result-list" data-state="no-results"><li class="empty-state empty-state-lg"><span class="empty-state-icon" aria-hidden="true">⌕</span><h3 class="empty-state-title">No dictionaries found</h3><p class="empty-state-message">Try a shorter word or clear a filter.</p></li></ol></section>
</section>`
	gallery = localizeComponentGallery(gallery, language)
	sections := make([]pageSection, 0, 4)
	for _, theme := range []string{"light", "dark"} {
		for _, direction := range []string{"ltr", "rtl"} {
			sections = append(sections, pageSection{HTML: template.HTML(`<section class="section-card stack" data-component-gallery-preview="` + theme + `-` + direction + `" data-theme="` + theme + `" dir="` + direction + `"><h2 class="section-card-title">` + theme + ` / ` + direction + `</h2>` + gallery + `</section>`)})
		}
	}
	s.render(w, r, pageData{Page: "debug-components", Title: componentGalleryMessageKey("Component gallery"), PublicPage: pageContent{Page: "debug-components", Title: i18n.Text(language, componentGalleryMessageKey("Component gallery")), Sections: sections}})
}

func (s *Server) debugConfigHandler(w http.ResponseWriter, _ *http.Request) {
	s.debugConfigMu.RLock()
	values := s.debugConfig
	s.debugConfigMu.RUnlock()
	if values == nil {
		values = map[string]any{}
	}
	writeJSON(w, http.StatusOK, values)
}

func (s *Server) debugCache(w http.ResponseWriter, _ *http.Request) {
	backend, _ := s.responseCacheSnapshot()
	s.databaseHealthMu.RLock()
	healthEnabled, healthStatus := s.cacheHealthEnabled, s.cacheHealthStatus
	s.databaseHealthMu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"response_cache": map[string]any{
			"enabled": backend != nil,
			"hits":    s.responseCacheHits.Load(),
			"misses":  s.responseCacheMisses.Load(),
			"writes":  s.responseCacheWrites.Load(),
			"errors":  s.responseCacheErrors.Load(),
		},
		"cache_health":        map[string]any{"enabled": healthEnabled, "status": healthStatus},
		"rate_limit_fallback": s.RateLimitCacheFallback(),
	})
}

func (s *Server) debugDatabase(w http.ResponseWriter, _ *http.Request) {
	s.databaseHealthMu.RLock()
	status, stats := s.databaseHealthStatus, s.databaseStats
	s.databaseHealthMu.RUnlock()
	result := map[string]any{"type": s.DBType, "locality": s.DBLocality, "status": status}
	if stats != nil {
		result["pool"] = stats()
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) debugScheduler(w http.ResponseWriter, r *http.Request) {
	s.databaseHealthMu.RLock()
	status := s.schedulerStatus
	s.databaseHealthMu.RUnlock()
	if status == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "unavailable", "tasks": []any{}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	tasks, err := status(ctx)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "error", "tasks": []any{}})
		return
	}
	result := make([]map[string]any, 0, len(tasks))
	for _, task := range tasks {
		result = append(result, map[string]any{
			"id": task.ID, "name": task.Name, "enabled": task.Enabled, "schedule": task.Schedule,
			"last_run": task.LastRun, "next_run": task.NextRun, "last_status": task.LastStatus,
			"last_error": task.LastError, "run_count": task.RunCount, "fail_count": task.FailCount,
			"locked_by": task.LockedBy, "locked_at": task.LockedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "tasks": result})
}

func (s *Server) debugError500(w http.ResponseWriter, r *http.Request) {
	s.renderFrontendError(w, r, "error.internal", http.StatusInternalServerError)
}

func (s *Server) debugRoutes(w http.ResponseWriter, _ *http.Request) {
	routes := s.currentRouteRegistry().Routes()
	result := make([]map[string]any, 0, len(routes))
	for _, route := range routes {
		result = append(result, map[string]any{
			"method": route.Method, "path": route.Path, "kind": route.Kind,
			"operation_id": route.OperationID, "summary": route.Summary,
			"auth": route.Auth, "listed": route.Listed, "internal": route.Internal,
			"debug_only": route.DebugOnly,
		})
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) debugMemory(w http.ResponseWriter, _ *http.Request) {
	var statistics runtime.MemStats
	runtime.ReadMemStats(&statistics)
	writeJSON(w, http.StatusOK, statistics)
}

func (s *Server) debugGoroutines(w http.ResponseWriter, r *http.Request) {
	var stacks bytes.Buffer
	profile := runtimepprof.Lookup("goroutine")
	if profile == nil || profile.WriteTo(&stacks, 0) != nil {
		localizedHTTPError(w, r, "error.internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count":  runtime.NumGoroutine(),
		"stacks": stacks.String(),
	})
}

func (s *Server) debugVars(w http.ResponseWriter, r *http.Request) {
	variables := make(map[string]json.RawMessage)
	expvar.Do(func(variable expvar.KeyValue) {
		if variable.Key == "cmdline" {
			value, err := json.Marshal(filepath.Base(os.Args[0]))
			if err == nil {
				variables[variable.Key] = value
			}
			return
		}
		variables[variable.Key] = json.RawMessage(variable.Value.String())
	})
	encoded, err := json.Marshal(variables)
	if err != nil {
		localizedHTTPError(w, r, "error.internal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(encoded)
}

func (s *Server) requireOperatorToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.validOperatorBearerToken(r) {
			s.recordAuthAttempt("operator_token", "failed")
			w.Header().Set("WWW-Authenticate", "Bearer")
			localizedHTTPError(w, r, "error.authentication_required", http.StatusUnauthorized)
			return
		}
		s.recordAuthAttempt("operator_token", "success")
		next.ServeHTTP(w, r)
	})
}
