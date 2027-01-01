//go:build e2e

package e2e

import (
	"context"
	_ "embed"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/dictionary"
	"github.com/apimgr/dict/src/server"
	"github.com/chromedp/cdproto/cdp"
	cdplog "github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	cdppage "github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
	"golang.org/x/net/html"
)

//go:embed vendor/axe.min.js
var axeCoreSource string

func TestPublicPageLayoutsAcrossDeclaredViewports(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("CHROME_REMOTE_DEBUGGING_ADDRESS"))
	if endpoint == "" {
		t.Fatal("CHROME_REMOTE_DEBUGGING_ADDRESS must point to a headless Chrome DevTools endpoint")
	}
	address := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(endpoint, "ws://"), "http://"), "wss://")
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatalf("invalid Chrome DevTools address %q: %v", endpoint, err)
	}
	waitForBrowser(t, host, port)

	catalog, err := dictionary.New()
	if err != nil {
		t.Fatal(err)
	}
	app := &server.Server{Catalog: catalog, DICT: catalog, HealthzRootEnabled: true}
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "page-layout.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close page layout database: %v", err)
		}
	}()
	app.SetOwnerTokenStore(store, []byte("0123456789abcdef0123456789abcdef"), 25)
	app.SetSecurityReportStore(store)
	app.SetRateLimitSettings(server.RateLimitSettings{
		ReadRequests: 100000, ReadWindow: time.Minute,
		WriteRequests: 100000, WriteWindow: time.Minute,
		HealthRequests: 100000, HealthWindow: time.Minute,
		GlobalBurst:         100000,
		AuthFailureRequests: 100000, AuthFailureWindow: time.Minute,
		AuthPrefixRequests: 100000, AuthGlobalRequests: 100000,
	}, "page-layout-test-secret")
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() { _ = http.Serve(listener, app.Handler()) }()
	serverURL := "http://" + net.JoinHostPort(networkAddress(t), strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))

	allocCtx, cancelAllocator := remote.NewAllocator(context.Background(), endpoint)
	t.Cleanup(cancelAllocator)
	ctx, cancelBrowser := chromedp.NewContext(allocCtx)
	t.Cleanup(cancelBrowser)
	registerE2EFailureArtifacts(t, ctx)
	consoleIssues := make(chan string, 512)
	if err := chromedp.Listen(ctx, func(event any) {
		entry, ok := event.(*cdplog.EventEntryAdded)
		if !ok || entry.Entry == nil || entry.Entry.Level != cdplog.EntryLevelError && entry.Entry.Level != cdplog.EntryLevelWarning {
			return
		}
		if expectedBrowserConsoleIssue(entry.Entry.Level, entry.Entry.URL, entry.Entry.Text) {
			return
		}
		select {
		case consoleIssues <- entry.Entry.URL + ": " + entry.Entry.Text:
		default:
		}
	}); err != nil {
		t.Fatalf("listen for browser console issues: %v", err)
	}
	if err := chromedp.Do(ctx, cdpAction(cdplog.Enable, cdp.Empty{})); err != nil {
		t.Fatalf("enable browser console monitoring: %v", err)
	}
	if err := chromedp.Do(ctx, cdpAction(cdppage.AddScriptToEvaluateOnNewDocument, cdppage.AddScriptToEvaluateOnNewDocumentParams{Source: axeCoreSource})); err != nil {
		t.Fatalf("install vendored axe-core for page documents: %v", err)
	}

	pages := []struct {
		name string
		path string
	}{
		{"home", "/"},
		{"search", "/search?q=hello&database=eng-fra&strategy=exact"},
		{"dictionaries", "/dictionaries"},
		{"entry", "/entry?database=eng-fra&headword=hello"},
		{"source", "/dictionaries/eng-fra/source"},
		{"about", "/server/about"},
		{"help", "/server/help"},
		{"help-mcp", "/server/help/mcp"},
		{"privacy", "/server/privacy"},
		{"data-protection-officer", "/server/dpo"},
		{"terms", "/server/terms"},
		{"preferences", "/server/preferences"},
		{"preferences-tokens", "/server/preferences/tokens"},
		{"preferences-sync", "/server/preferences/sync"},
		{"security", "/server/security"},
		{"security-policy", "/server/security/policy"},
		{"security-thanks", "/server/security/thanks"},
		{"security-report-status-invalid", "/server/security/report/sec_0000000000000000?token=invalid"},
		{"contact", "/server/contact"},
		{"health", "/server/healthz"},
		{"health-root-alias", "/healthz"},
		{"swagger", "/server/docs/swagger"},
		{"graphql", "/server/docs/graphql"},
		{"not-found", "/server/ui-page-not-found"},
	}
	wideViewportPages := map[string]bool{
		"home": true, "search": true, "preferences": true, "security": true,
		"swagger": true, "graphql": true,
	}
	requestedViewport := strings.TrimSpace(os.Getenv("DICT_E2E_VIEWPORT"))
	requestedPage := strings.TrimSpace(os.Getenv("DICT_E2E_PAGE"))
	linkResults := make(map[string]int)
	for _, page := range pages {
		assertPageHTMLConformance(t, serverURL, page.name, page.path, linkResults)
	}

	for _, theme := range []string{"dark", "light"} {
		for _, language := range []string{"en", "ar"} {
			if err := chromedp.Do(ctx,
				cdpAction(network.SetCookie, network.SetCookieParams{Name: "theme", Value: theme, URL: serverURL, Path: "/"}),
				cdpAction(network.SetCookie, network.SetCookieParams{Name: "lang", Value: language, URL: serverURL, Path: "/"}),
			); err != nil {
				t.Fatalf("set %s theme and %s language cookies: %v", theme, language, err)
			}
			for _, viewport := range layoutViewports {
				viewportName := strconv.FormatInt(viewport.width, 10) + "x" + strconv.FormatInt(viewport.height, 10)
				if requestedViewport != "" && requestedViewport != viewportName {
					continue
				}
				if err := chromedp.Do(ctx, chromedp.EmulateViewport(viewport.width, viewport.height)); err != nil {
					t.Fatalf("set public page viewport %d x %d: %v", viewport.width, viewport.height, err)
				}
				for _, page := range pages {
					if requestedPage != "" && requestedPage != page.name {
						continue
					}
					if viewportName != "375x812" && !wideViewportPages[page.name] {
						continue
					}
					if _, err := chromedp.Run(ctx, chromedp.Navigate(serverURL+page.path)); err != nil {
						t.Fatalf("open %s page at %d px in %s/%s: %v", page.name, viewport.width, theme, language, err)
					}
					if page.name == "swagger" {
						waitCtx, cancelWait := context.WithTimeout(ctx, 30*time.Second)
						_, err := chromedp.Run(waitCtx, chromedp.WaitVisible(".swagger-ui .opblock-summary-control"))
						cancelWait()
						if err != nil {
							t.Fatalf("wait for Swagger operations at %d px in %s/%s: %v", viewport.width, theme, language, err)
						}
					}
					if page.name == "graphql" {
						waitCtx, cancelWait := context.WithTimeout(ctx, 30*time.Second)
						_, err := chromedp.Run(waitCtx, chromedp.WaitVisible("#graphiql .graphiql-container"))
						cancelWait()
						if err != nil {
							t.Fatalf("wait for GraphiQL editor at %d px in %s/%s: %v", viewport.width, theme, language, err)
						}
					}
					assertAxeAccessibility(t, ctx, page.name, theme, language, viewport.width)
					backstopDisabled, err := chromedp.Run(ctx, chromedp.Evaluate[bool](disableOverflowBackstop))
					if err != nil || !backstopDisabled {
						t.Fatalf("disable %s page overflow backstop at %d px in %s/%s: disabled=%t, err=%v", page.name, viewport.width, theme, language, backstopDisabled, err)
					}
					layout, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
						URL             string   `json:"url"`
						Title           string   `json:"title"`
						Body            string   `json:"body"`
						Viewport        float64  `json:"viewport"`
						ScrollWidth     float64  `json:"scrollWidth"`
						Container       string   `json:"container"`
						MainCount       int      `json:"mainCount"`
						HeadingCount    int      `json:"headingCount"`
						ToastCount      int      `json:"toastCount"`
						ContainerLeft   float64  `json:"containerLeft"`
						ContainerRight  float64  `json:"containerRight"`
						ContainerCenter float64  `json:"containerCenter"`
						LayoutWidth     float64  `json:"layoutWidth"`
						TimeCount       int      `json:"timeCount"`
						TimeViolations  []string `json:"timeViolations"`
						SmallTargets    []string `json:"smallTargets"`
						SmallInputs     []string `json:"smallInputs"`
						Overflowing     []string `json:"overflowing"`
						GridOverflow    []string `json:"gridOverflow"`
						AsideWidths     []string `json:"asideWidths"`
						HeaderValid     bool     `json:"headerValid"`
						HeaderActions   string   `json:"headerActions"`
					}](`(() => {
				const viewport = window.innerWidth;
				const minimumTarget = viewport < 768 ? 44 : 24;
				const container = document.querySelector('main#main-content > .container');
				const containerRect = container?.getBoundingClientRect();
				const header = document.querySelector('body > .site-header');
				const headerActions = header?.querySelector(':scope > .site-header-actions');
				const visibleHeaderChildren = Array.from(header?.children || []).filter(element => {
					const style = getComputedStyle(element);
					const rect = element.getBoundingClientRect();
					return style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0;
				});
				const headerRects = visibleHeaderChildren.map(element => element.getBoundingClientRect());
				const headerStyle = header ? getComputedStyle(header) : null;
				const actionsStyle = headerActions ? getComputedStyle(headerActions) : null;
				const headerTop = headerRects.length ? Math.max(...headerRects.map(rect => rect.top)) : Infinity;
				const headerBottom = headerRects.length ? Math.min(...headerRects.map(rect => rect.bottom)) : -Infinity;
				const headerHeight = header?.getBoundingClientRect().height || 0;
				const headerPadding = headerStyle ? parseFloat(headerStyle.paddingBlockStart) + parseFloat(headerStyle.paddingBlockEnd) : Infinity;
				const tallestHeaderChild = headerRects.length ? Math.max(...headerRects.map(rect => rect.height)) : 0;
				const expectedHeaderActions = location.pathname === '/server/preferences' ? 'preferences' : 'preferences,theme';
				const headerActionNames = Array.from(headerActions?.children || []).map(element => {
					if (element.classList.contains('site-header-link')) return 'preferences';
					if (element.classList.contains('theme-toggle-form')) return 'theme';
					return element.tagName.toLowerCase() + '.' + String(element.className || '').replaceAll(' ', '.');
				}).join(',');
				const headerValid = document.querySelectorAll('body > .site-header').length === 1 &&
					headerStyle?.display === 'flex' && headerStyle.flexWrap === 'nowrap' && headerStyle.alignItems === 'center' &&
					actionsStyle?.display === 'flex' && actionsStyle.flexWrap === 'nowrap' && actionsStyle.alignItems === 'center' &&
					headerTop <= headerBottom + 1 && headerHeight - headerPadding <= tallestHeaderChild + 1 &&
					headerActionNames === expectedHeaderActions;
				const layoutGrids = document.querySelectorAll('.grid, .result-list--grid, .owner-tokens-layout, .owner-token-list');
				const gridOverflow = Array.from(layoutGrids).flatMap(grid => {
					const bounds = grid.getBoundingClientRect();
					return Array.from(grid.children).filter(child => {
						const rect = child.getBoundingClientRect();
						return rect.left < bounds.left - 1 || rect.right > bounds.right + 1;
					}).map(child => grid.className + ' child ' + child.tagName.toLowerCase() + '.' + String(child.className || '').replaceAll(' ', '.'));
				}).slice(0, 8);
				const asideWidths = [];
				if ([1024, 1200, 1440].includes(viewport)) {
					for (const layout of document.querySelectorAll('[data-layout-aside], .owner-tokens-layout')) {
						const columns = getComputedStyle(layout).gridTemplateColumns.split(' ');
						if (columns.length < 2) continue;
						const expected = parseFloat(getComputedStyle(document.documentElement).getPropertyValue(viewport >= 1280 ? '--container-aside-xl' : '--container-aside'));
						const actual = parseFloat(columns.at(-1));
						if (Math.abs(actual - expected) > 1) asideWidths.push(layout.className + ':' + actual + 'px (want ' + expected + 'px)');
					}
				}
				return {
					url: location.href,
					title: document.title,
					body: (document.body?.innerText || '').slice(0, 160),
					viewport,
					scrollWidth: document.documentElement.scrollWidth,
					container: Array.from(document.querySelector('main#main-content > .container')?.classList || []).find(name => /^container-(sm|md|lg)$/.test(name)) || 'container',
					mainCount: document.querySelectorAll('main#main-content').length,
					headingCount: document.querySelectorAll('main#main-content h1.page-title').length,
					toastCount: document.querySelectorAll('#toast-container[role="region"][aria-label]').length,
					containerLeft: containerRect?.left ?? -1,
					containerRight: containerRect?.right ?? viewport + 1,
					containerCenter: containerRect ? (containerRect.left + containerRect.right) / 2 : -1,
					layoutWidth: document.documentElement.clientWidth,
					timeCount: document.querySelectorAll('main#main-content time').length,
					timeViolations: Array.from(document.querySelectorAll('main#main-content time')).filter(element => !element.dateTime || !Number.isFinite(Date.parse(element.dateTime)) || !element.textContent.trim() || element.textContent.trim() === element.dateTime).map(element => element.outerHTML.slice(0, 120)),
					smallTargets: Array.from(document.querySelectorAll('button, input:not([type="hidden"]):not(.nav-checkbox):not([type="checkbox"]):not([type="radio"]), select, textarea, summary, .consent-option, .toggle, [role="switch"], [role="radio"], [role="tab"], .nav-link, .site-header-link, .site-footer a, .site-brand, .nav-toggle, .nav-close')).filter(element => {
						const rect = element.getBoundingClientRect();
						const style = getComputedStyle(element);
						return !(element.tagName === 'TEXTAREA' && element.closest('.CodeMirror')) && element.getClientRects().length > 0 && style.display !== 'none' && style.visibility !== 'hidden' && (rect.width < minimumTarget || rect.height < minimumTarget);
					}).slice(0, 8).map(element => element.tagName.toLowerCase() + '.' + String(element.className || '').replaceAll(' ', '.') + ':' + Math.round(element.getBoundingClientRect().width) + 'x' + Math.round(element.getBoundingClientRect().height)),
						smallInputs: Array.from(document.querySelectorAll('input:not([type="hidden"]), select, textarea')).filter(element => {
							const style = getComputedStyle(element);
							return element.getClientRects().length > 0 && style.display !== 'none' && style.visibility !== 'hidden' && parseFloat(style.fontSize) < 16;
						}).slice(0, 8).map(element => element.tagName.toLowerCase() + '.' + String(element.className || '').replaceAll(' ', '.') + ':' + getComputedStyle(element).fontSize),
					gridOverflow,
					asideWidths,
					headerValid,
					headerActions: headerActionNames,
					overflowing: Array.from(document.querySelectorAll('body *')).filter(element => {
						const rect = element.getBoundingClientRect();
						return rect.left < -1 || rect.right > viewport + 1;
					}).slice(0, 8).map(element => element.tagName.toLowerCase() + '.' + String(element.className || '').replaceAll(' ', '.') + ':' + Math.round(element.getBoundingClientRect().right))
				};
			})()`))
					if err != nil {
						t.Fatalf("inspect %s page layout at %d px: %v", page.name, viewport.width, err)
					}
					if layout.MainCount != 1 || layout.HeadingCount != 1 || layout.ToastCount != 1 {
						t.Errorf("%s page landmarks at %d px: main=%d h1=%d toast-region=%d url=%q title=%q body=%q", page.name, viewport.width, layout.MainCount, layout.HeadingCount, layout.ToastCount, layout.URL, layout.Title, layout.Body)
					}
					if want := expectedPageContainer(page.path); layout.Container != want {
						t.Errorf("%s page container at %d px = %q, want %q", page.name, viewport.width, layout.Container, want)
					}
					if !layout.HeaderValid {
						t.Errorf("%s page header does not keep one aligned row or exact actions at %d px in %s/%s: actions=%q", page.name, viewport.width, theme, language, layout.HeaderActions)
					}
					if layout.ScrollWidth > layout.Viewport {
						t.Errorf("%s page overflows at %d px: document width %.0f exceeds viewport %.0f; elements=%v", page.name, viewport.width, layout.ScrollWidth, layout.Viewport, layout.Overflowing)
					}
					if layout.ContainerLeft < -1 || layout.ContainerRight > layout.LayoutWidth+1 || layout.ContainerRight <= layout.ContainerLeft || math.Abs(layout.ContainerCenter-layout.LayoutWidth/2) > 1 {
						t.Errorf("%s page content container is not contained and centered at %d px: %.0f..%.0f center %.1f of %.0f", page.name, viewport.width, layout.ContainerLeft, layout.ContainerRight, layout.ContainerCenter, layout.Viewport)
					}
					if page.name == "health" && layout.TimeCount == 0 {
						t.Errorf("%s page has no localized machine-readable timestamp at %d px in %s/%s", page.name, viewport.width, theme, language)
					}
					if len(layout.TimeViolations) > 0 {
						t.Errorf("%s page has invalid or non-localized timestamps at %d px in %s/%s: %v", page.name, viewport.width, theme, language, layout.TimeViolations)
					}
					if len(layout.GridOverflow) > 0 {
						t.Errorf("%s page grid children exceed their container at %d px: %v", page.name, viewport.width, layout.GridOverflow)
					}
					if len(layout.AsideWidths) > 0 {
						t.Errorf("%s page aside width differs from its token at %d px: %v", page.name, viewport.width, layout.AsideWidths)
					}
					if len(layout.SmallTargets) > 0 {
						t.Errorf("%s page has undersized interactive targets at %d px in %s/%s: %v", page.name, viewport.width, theme, language, layout.SmallTargets)
					}
					if len(layout.SmallInputs) > 0 {
						t.Errorf("%s page has controls below the 16px mobile input type size at %d px in %s/%s: %v", page.name, viewport.width, theme, language, layout.SmallInputs)
					}
					if viewport.width == 320 && theme == "dark" && language == "en" {
						assertLayoutStress(t, ctx, page.name)
					}
				}
			}
		}
	}
	for {
		select {
		case issue := <-consoleIssues:
			t.Errorf("browser console reported warning or error: %s", issue)
		default:
			return
		}
	}
}

func expectedBrowserConsoleIssue(level cdplog.EntryLevel, pageURL, message string) bool {
	if level == cdplog.EntryLevelWarning && strings.Contains(message, "Origin-Agent-Cluster") {
		return true
	}
	if level != cdplog.EntryLevelError || !strings.Contains(message, "Failed to load resource") {
		return false
	}
	return strings.Contains(pageURL, "/healthz") ||
		strings.Contains(pageURL, "/server/ui-page-not-found") ||
		strings.Contains(pageURL, "/server/security/report/sec_0000000000000000?token=invalid")
}

func assertPageHTMLConformance(t *testing.T, serverURL, name, path string, linkResults map[string]int) {
	t.Helper()
	response, err := http.Get(serverURL + path)
	if err != nil {
		t.Fatalf("request %s page: %v", name, err)
	}
	defer response.Body.Close()
	wantNotFound := name == "not-found" || name == "security-report-status-invalid"
	if response.StatusCode != http.StatusOK && !(strings.HasPrefix(name, "health") && response.StatusCode == http.StatusServiceUnavailable) && !(wantNotFound && response.StatusCode == http.StatusNotFound) {
		t.Fatalf("%s page status = %d, want its rendered page state", name, response.StatusCode)
	}
	document, err := html.Parse(response.Body)
	if err != nil {
		t.Fatalf("parse %s page HTML: %v", name, err)
	}
	var body *html.Node
	var mainCount, headingCount, toastCount int
	var rootHTML *html.Node
	seenIDs := make(map[string]bool)
	var mainNodes []*html.Node
	var violations []string
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode {
			if hasHTMLClass(node, "section-card") && !sectionCardHasLabelledHeading(node) {
				violations = append(violations, "section-card without an aria-labelledby reference to its h2")
			}
			if node.Data == "html" {
				rootHTML = node
			}
			if node.Data == "body" {
				body = node
			}
			if node.Data == "main" && nodeAttr(node, "id") == "main-content" {
				mainCount++
				mainNodes = append(mainNodes, node)
			}
			if nodeAttr(node, "id") == "toast-container" && nodeAttr(node, "role") == "region" && nodeAttr(node, "aria-label") != "" {
				toastCount++
			}
			for _, attribute := range node.Attr {
				if attribute.Key == "id" && attribute.Val != "" {
					if seenIDs[attribute.Val] {
						violations = append(violations, "duplicate id "+attribute.Val)
					}
					seenIDs[attribute.Val] = true
				}
				if attribute.Key == "style" {
					violations = append(violations, "inline style attribute")
				}
				if strings.HasPrefix(strings.ToLower(attribute.Key), "on") {
					violations = append(violations, "inline event attribute")
				}
			}
			if node.Data == "style" {
				violations = append(violations, "style element")
			}
			if node.Data == "script" && nodeAttr(node, "type") != "application/ld+json" && strings.TrimSpace(nodeText(node)) != "" {
				violations = append(violations, "executable inline script")
			}
			if node.Data == "img" && !hasHTMLAttr(node, "alt") {
				violations = append(violations, "image without alt")
			}
			if node.Data == "time" {
				value := nodeAttr(node, "datetime")
				if value == "" {
					violations = append(violations, "time element without machine-readable datetime")
				} else if _, err := time.Parse(time.RFC3339, value); err != nil {
					violations = append(violations, "time element has invalid RFC 3339 datetime")
				}
				if strings.TrimSpace(nodeText(node)) == "" || strings.TrimSpace(nodeText(node)) == value {
					violations = append(violations, "time element lacks localized readable text")
				}
			}
			if node.Data == "input" || node.Data == "select" || node.Data == "textarea" {
				if node.Data != "input" || !strings.EqualFold(nodeAttr(node, "type"), "hidden") {
					if !htmlControlHasLabel(node, document) {
						violations = append(violations, "unlabeled form control")
					}
				}
			}
			if node.Data == "select" && !descendantNamed(node, "option") {
				violations = append(violations, "select without an option")
			}
			if node.Data == "form" && strings.EqualFold(nodeAttr(node, "method"), "post") && !descendantInputNamed(node, "csrf_token") {
				violations = append(violations, "POST form without csrf_token")
			}
			if node.Data == "table" && (!descendantNamed(node, "thead") || !hasAncestorClass(node, "table-wrapper")) {
				violations = append(violations, "table without thead or table-wrapper")
			}
			if node.Data == "a" || node.Data == "button" {
				if !htmlControlHasAccessibleName(node) {
					violations = append(violations, node.Data+" without an accessible name")
				}
				if htmlControlIsIconOnly(node) && (nodeAttr(node, "aria-label") == "" || nodeAttr(node, "title") == "") {
					violations = append(violations, node.Data+" icon control without both aria-label and title")
				}
			}
			if node.Data == "a" {
				if strings.TrimSpace(nodeText(node)) == "" && nodeAttr(node, "aria-label") == "" && nodeAttr(node, "aria-labelledby") == "" && !htmlDescendantHasAlt(node) {
					violations = append(violations, "link without an accessible name")
				}
				if target := checkInternalLink(serverURL, nodeAttr(node, "href"), linkResults); target != "" {
					violations = append(violations, "unresolved internal link "+target)
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
	if rootHTML == nil || nodeAttr(rootHTML, "lang") == "" || (nodeAttr(rootHTML, "dir") != "ltr" && nodeAttr(rootHTML, "dir") != "rtl") {
		violations = append(violations, "html element lacks a supported lang and dir")
	}
	for _, main := range mainNodes {
		headingCount += countHeadingDescendants(main)
	}
	if mainCount != 1 || headingCount != 1 || toastCount != 1 {
		violations = append(violations, "expected exactly one main#main-content, one h1.page-title, and one labeled toast region")
	}
	if body == nil {
		violations = append(violations, "missing body")
	} else {
		children := htmlElementChildren(body)
		if len(children) < 2 || !hasHTMLClass(children[0], "skip-link") || !hasHTMLClass(children[1], "skip-link") {
			violations = append(violations, "skip links are not first")
		}
	}
	if len(violations) > 0 {
		t.Errorf("%s page HTML conformance: %s", name, strings.Join(violations, "; "))
	}
}

func sectionCardHasLabelledHeading(card *html.Node) bool {
	label := nodeAttr(card, "aria-labelledby")
	if label == "" {
		return false
	}
	var matches int
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "h2" && nodeAttr(node, "id") == label {
			matches++
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(card)
	return matches == 1
}

func htmlControlHasAccessibleName(node *html.Node) bool {
	if strings.TrimSpace(nodeText(node)) != "" || nodeAttr(node, "aria-label") != "" || nodeAttr(node, "aria-labelledby") != "" {
		return true
	}
	return htmlDescendantHasAlt(node)
}

func htmlDescendantHasAlt(node *html.Node) bool {
	if node.Type == html.ElementNode && node.Data == "img" && nodeAttr(node, "alt") != "" {
		return true
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if htmlDescendantHasAlt(child) {
			return true
		}
	}
	return false
}

func htmlControlIsIconOnly(node *html.Node) bool {
	if htmlDescendantHasAlt(node) {
		return false
	}
	value := strings.TrimSpace(nodeText(node))
	if value == "" {
		return true
	}
	for _, character := range value {
		if unicode.IsSpace(character) {
			continue
		}
		if unicode.IsLetter(character) || unicode.IsNumber(character) {
			return false
		}
		if !unicode.IsPunct(character) && !unicode.IsSymbol(character) {
			return false
		}
	}
	return true
}

func expectedPageContainer(path string) string {
	switch {
	case strings.HasPrefix(path, "/dictionaries/") && strings.HasSuffix(path, "/source"):
		return "container"
	case path == "/" || strings.HasPrefix(path, "/search") || path == "/dictionaries" || strings.HasPrefix(path, "/entry"):
		return "container-lg"
	case strings.HasPrefix(path, "/server/preferences/tokens"):
		return "container-sm"
	case strings.HasPrefix(path, "/server/healthz"):
		return "container"
	case path == "/healthz":
		return "container"
	default:
		return "container-md"
	}
}

func countHeadingDescendants(parent *html.Node) int {
	count := 0
	for child := parent.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == "h1" && hasHTMLClass(child, "page-title") {
			count++
		}
		count += countHeadingDescendants(child)
	}
	return count
}

func checkInternalLink(serverURL, href string, results map[string]int) string {
	href = strings.TrimSpace(href)
	if href == "" || strings.HasPrefix(href, "#") {
		return ""
	}
	parsed, err := url.Parse(href)
	if err != nil {
		return href
	}
	if parsed.Scheme != "" && parsed.Scheme != "http" && parsed.Scheme != "https" {
		return ""
	}
	base, err := url.Parse(serverURL)
	if err != nil {
		return href
	}
	resolved := base.ResolveReference(parsed)
	if !strings.EqualFold(resolved.Host, base.Host) {
		return ""
	}
	resolved.Fragment = ""
	target := resolved.RequestURI()
	status, checked := results[target]
	if !checked {
		client := &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(request *http.Request, via []*http.Request) error {
				if len(via) > 0 && !strings.EqualFold(request.URL.Host, base.Host) {
					return http.ErrUseLastResponse
				}
				return nil
			},
		}
		response, requestErr := client.Get(base.Scheme + "://" + base.Host + target)
		if requestErr != nil {
			results[target] = 0
			return target + " (request failed)"
		}
		status = response.StatusCode
		_ = response.Body.Close()
		results[target] = status
	}
	if status == http.StatusServiceUnavailable && (resolved.Path == "/server/healthz" || resolved.Path == "/healthz") {
		return ""
	}
	if status < http.StatusOK || status >= http.StatusBadRequest {
		return target + " (status " + strconv.Itoa(status) + ")"
	}
	return ""
}

func nodeAttr(node *html.Node, name string) string {
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, name) {
			return attribute.Val
		}
	}
	return ""
}

func hasHTMLAttr(node *html.Node, name string) bool {
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, name) {
			return true
		}
	}
	return false
}

func hasHTMLClass(node *html.Node, class string) bool {
	for _, value := range strings.Fields(nodeAttr(node, "class")) {
		if value == class {
			return true
		}
	}
	return false
}

func nodeText(node *html.Node) string {
	var text strings.Builder
	var visit func(*html.Node)
	visit = func(current *html.Node) {
		if current.Type == html.TextNode {
			text.WriteString(current.Data)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(node)
	return text.String()
}

func htmlControlHasLabel(control, document *html.Node) bool {
	if nodeAttr(control, "aria-label") != "" || nodeAttr(control, "aria-labelledby") != "" {
		return true
	}
	id := nodeAttr(control, "id")
	var labeled bool
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "label" {
			if id != "" && nodeAttr(node, "for") == id || htmlNodeContains(node, control) {
				labeled = true
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
	return labeled
}

func htmlNodeContains(parent, target *html.Node) bool {
	for child := parent.FirstChild; child != nil; child = child.NextSibling {
		if child == target || htmlNodeContains(child, target) {
			return true
		}
	}
	return false
}

func descendantNamed(parent *html.Node, name string) bool {
	for child := parent.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == name || descendantNamed(child, name) {
			return true
		}
	}
	return false
}

func descendantInputNamed(parent *html.Node, name string) bool {
	for child := parent.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == "input" && nodeAttr(child, "name") == name || descendantInputNamed(child, name) {
			return true
		}
	}
	return false
}

func hasAncestorClass(node *html.Node, class string) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if hasHTMLClass(parent, class) {
			return true
		}
	}
	return false
}

func htmlElementChildren(parent *html.Node) []*html.Node {
	var children []*html.Node
	for child := parent.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child)
		}
	}
	return children
}
