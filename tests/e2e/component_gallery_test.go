//go:build e2e

package e2e

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/dictionary"
	"github.com/apimgr/dict/src/server"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	cdppage "github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/chromedp/chromedp/remote"
)

func TestComponentGalleryThemesDirectionsAndInteractiveStates(t *testing.T) {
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
	app := &server.Server{
		Catalog: catalog, DICT: catalog, DebugEnabled: true,
		Pages: server.PageSettings{ToastDuration: 3, ToastWarning: 5, PreferencesCookiesEnabled: true},
	}
	const operatorToken = "adm_0123456789abcdefghijklmnopqrstuv"
	app.SetOperatorToken(operatorToken, true)
	app.SetRateLimitSettings(server.RateLimitSettings{
		ReadRequests: 100000, ReadWindow: time.Minute,
		WriteRequests: 100000, WriteWindow: time.Minute,
		HealthRequests: 100000, HealthWindow: time.Minute,
		GlobalBurst:         100000,
		AuthFailureRequests: 100000, AuthFailureWindow: time.Minute,
		AuthPrefixRequests: 100000, AuthGlobalRequests: 100000,
	}, "component-gallery-test-secret")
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
	if err := chromedp.Do(ctx, cdpAction(cdppage.AddScriptToEvaluateOnNewDocument, cdppage.AddScriptToEvaluateOnNewDocumentParams{Source: axeCoreSource})); err != nil {
		t.Fatalf("install vendored axe-core for component and error pages: %v", err)
	}
	if err := chromedp.Do(ctx,
		cdpAction(network.Enable, network.EnableParams{}),
		cdpAction(network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"Authorization": "Bearer " + operatorToken}}),
	); err != nil {
		t.Fatalf("configure gallery browser request: %v", err)
	}

	requestedViewport := strings.TrimSpace(os.Getenv("DICT_E2E_VIEWPORT"))
	for _, viewport := range layoutViewports {
		viewportName := strconv.FormatInt(viewport.width, 10) + "x" + strconv.FormatInt(viewport.height, 10)
		if requestedViewport != "" && requestedViewport != viewportName {
			continue
		}
		response, err := chromedp.RunResponse(ctx, chromedp.EmulateViewport(viewport.width, viewport.height), chromedp.Navigate(serverURL+"/debug/components"))
		if err != nil {
			t.Fatalf("open component gallery at %d px: %v", viewport.width, err)
		}
		if response == nil || response.Status != http.StatusOK {
			body, bodyErr := chromedp.Run(ctx, chromedp.Evaluate[string]("document.body.innerText"))
			t.Fatalf("component gallery returned HTTP %v at %d px: body=%q body_error=%v", response, viewport.width, body, bodyErr)
		}
		assertAxeAccessibility(t, ctx, "component-gallery", "dark", "en", viewport.width)
		backstopDisabled, err := chromedp.Run(ctx, chromedp.Evaluate[bool](disableOverflowBackstop))
		if err != nil || !backstopDisabled {
			t.Fatalf("disable gallery overflow backstop at %d px: disabled=%t, err=%v", viewport.width, backstopDisabled, err)
		}
		unnamedIcons, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](`Array.from(document.querySelectorAll('button, a[href]')).filter(element => {
			if (!element.getClientRects().length) return false;
			const text = (element.textContent || '').trim();
			const imageName = Array.from(element.querySelectorAll('img')).map(image => image.alt.trim()).filter(Boolean).join(' ');
			const accessibleName = element.getAttribute('aria-label') || element.getAttribute('title') || text || imageName;
			return !accessibleName;
		}).map(element => element.outerHTML.slice(0, 120))`))
		if err != nil || len(unnamedIcons) > 0 {
			t.Errorf("component gallery icon-only controls need aria-label and title at %d px: %v err=%v", viewport.width, unnamedIcons, err)
		}
		actual, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
			Previews       int      `json:"previews"`
			Themes         []string `json:"themes"`
			Directions     []string `json:"directions"`
			Colors         []string `json:"colors"`
			SizeViolations []string `json:"sizeViolations"`
			MatrixViolations []string `json:"matrixViolations"`
			HasOverflow    bool     `json:"hasOverflow"`
			Overflowing    []string `json:"overflowing"`
			PopoverOpened  bool     `json:"popoverOpened"`
		}](`(() => {
			const previews = Array.from(document.querySelectorAll('[data-component-gallery-preview]'));
			const sizeViolations = [];
			const matrixViolations = [];
			const rootStyle = getComputedStyle(document.documentElement);
			const rootFontSize = parseFloat(rootStyle.fontSize);
			const cssPixels = value => {
				const trimmed = String(value || '').trim();
				if (trimmed.endsWith('rem')) return parseFloat(trimmed) * rootFontSize;
				if (trimmed.endsWith('px')) return parseFloat(trimmed);
				return Number.NaN;
			};
			const sizeCases = [
				['button md', '.btn:not(.btn-sm):not(.btn-lg):not(.btn-xl)', 'height', '--size-md'],
				['button sm', '.btn-sm', 'height', window.innerWidth < 768 ? '--size-md' : '--size-sm'],
				['button lg', '.btn-lg', 'height', '--size-lg'],
				['button xl', '.btn-xl', 'height', '--size-xl'],
				['input sm', '.input-sm', 'height', window.innerWidth < 768 ? '--size-md' : '--size-sm'],
				['input lg', '.input-lg', 'height', '--size-lg'],
				['tile sm', '.tile-sm', 'height', window.innerWidth < 768 ? '--size-md' : '--size-sm'],
				['tile lg', '.tile-lg', 'height', '--size-lg'],
				['tile xl', '.tile-xl', 'height', '--size-xl'],
				['badge sm', '.badge-sm', 'height', window.innerWidth < 768 ? '--size-md' : '--size-sm'],
				['badge lg', '.badge-lg', 'height', '--size-lg'],
				['toggle sm', '.toggle-sm .toggle-track', 'height', '--toggle-sm-height'],
				['toggle lg', '.toggle-lg .toggle-track', 'height', '--toggle-lg-height'],
				['table sm', '.data-table-sm', 'fontSize', '--font-size-sm'],
				['progress sm', '.progress-sm', 'height', '--progress-size-sm'],
				['progress lg', '.progress-lg', 'height', '--progress-size-lg'],
				['empty state lg', '.empty-state-lg', 'paddingTop', '--space-8'],
				['empty state xl', '.empty-state-xl', 'paddingTop', '--space-8'],
				['icon sm', '.icon-sm', 'width', '--icon-sm'],
				['icon lg', '.icon-lg', 'width', '--icon-lg'],
				['icon xl', '.icon-xl', 'width', '--icon-xl'],
				['icon hero', '.icon-hero', 'width', '--icon-hero']
			];
			for (const [label, selector, property, token] of sizeCases) {
				const element = document.querySelector(selector);
				if (!element) {
					sizeViolations.push(label + ': missing gallery fixture');
					continue;
				}
				const expected = cssPixels(rootStyle.getPropertyValue(token));
				const style = getComputedStyle(element);
				const actual = property === 'fontSize' || property === 'paddingTop' ? cssPixels(style[property]) : element.getBoundingClientRect()[property];
				if (!Number.isFinite(expected) || Math.abs(actual - expected) > 1) sizeViolations.push(label + ':' + Math.round(actual) + 'px (want ' + expected + 'px; padding ' + style.padding + '; line-height ' + style.lineHeight + '; box-sizing ' + style.boxSizing + ')');
			}
			const fixtureCases = [
				['button default', '[data-component="button"][data-size="md"] .btn:not([disabled]):not([aria-busy])'],
				['button pressed', '[data-component="button"] .btn[aria-pressed="true"]'],
				['button disabled', '[data-component="button"] .btn:disabled'],
				['button loading', '[data-component="button"] .btn[aria-busy="true"]'],
				['panel closed', 'details.panel[data-state="closed"]'],
				['panel open', 'details.panel[open]'],
				['panel empty', '.panel[data-state="empty"] .empty-state'],
				['panel error', '.panel[data-state="error"] [role="alert"]'],
				['current link', '.nav-link[aria-current="page"]'],
				['input invalid', '.input[aria-invalid="true"]'],
				['input disabled', '.input:disabled'],
				['input read-only', '.input[readonly]'],
				['select read-only presentation', '.input[data-state="select-readonly"], [data-state="select-readonly"] .input'],
				['toggle on', '.toggle input:checked'],
				['toggle off', '.toggle input:not(:checked)'],
				['toggle disabled off', '.toggle input:disabled:not(:checked)'],
				['toggle disabled on', '.toggle input:disabled:checked'],
				['checkbox', '.check-box[type="checkbox"]'],
				['radio', '.check-box[type="radio"]'],
				['indeterminate checkbox', '.check-box-indeterminate[aria-checked="mixed"]'],
				['tile selected', '.tile[aria-pressed="true"]'],
				['tile disabled', '.tile:disabled'],
				['badge ok', '.badge-ok'],
				['badge warning', '.badge-warning'],
				['badge error', '.badge-error'],
				['badge info', '.badge-info'],
				['badge neutral', '.badge-neutral'],
				['alert info', '.alert-info[role="status"]'],
				['alert success', '.alert-success[role="status"]'],
				['alert warning', '.alert-warning[role="alert"]'],
				['alert error', '.alert-error[role="alert"]'],
				['toast success', '.toast-success'],
				['toast info', '.toast-info'],
				['toast warning', '.toast-warning'],
				['toast error', '.toast-error'],
				['table empty', '[data-component="table"][data-size="sm"] .data-table:not(:has(tbody tr))'],
				['table one row', '[data-component="table"][data-state="one-row"] tbody tr'],
				['table many rows', '[data-component="table"][data-state="many-rows-scroll"] tbody tr:nth-child(2)'],
				['table sorted', '.data-table th[aria-sort]'],
				['modal closed', 'dialog.modal:not([open])'],
				['modal closing fixture', 'dialog.modal[data-state="closing"]'],
				['popover fixture', '[popover]'],
				['hub entry', '.hub-link'],
				['search default', 'form.search-form[data-state="default"]'],
				['search invalid', 'form.search-form input[aria-invalid="true"]'],
				['search no results', 'form.search-form .empty-state'],
				['filter bar', 'details.filter-bar'],
				['result item', '.result-item .result-title'],
				['long URL fixture', '.result-title[href*="gallery-a-long-URL"]'],
				['pagination first page', 'nav.pagination[aria-label="First result page"] [aria-disabled="true"]'],
				['pagination middle page', 'nav.pagination[aria-label="Search result pages"] [aria-current="page"]'],
				['pagination last page', 'nav.pagination[aria-label="Last result page"] [aria-disabled="true"]'],
				['pagination one page omitted', '[data-component="pagination"][data-state="one-page-not-rendered"]'],
				['removable tag', '.tag--removable .tag-form'],
				['short stat', '.stat-value'],
				['long stat', '.stats-grid .stat:nth-child(2) .stat-value']
			];
			for (const [label, selector] of fixtureCases) {
				if (!document.querySelector(selector)) matrixViolations.push(label + ': missing state fixture');
			}
			for (const size of ['sm', 'lg', 'xl']) {
				const buttonGroup = document.querySelector('[data-component="button"][data-size="' + size + '"][data-state="disabled-loading-pressed"]');
				if (!buttonGroup || !buttonGroup.querySelector('.btn:disabled') || !buttonGroup.querySelector('.btn[aria-busy="true"]') || !buttonGroup.querySelector('.btn[aria-pressed="true"]')) matrixViolations.push('button ' + size + ': disabled, loading, or pressed state missing');
				const tileGroup = document.querySelector('[data-component="tile"][data-size="' + size + '"][data-state="default-hover-selected-focus-disabled"]');
				if (!tileGroup || !tileGroup.querySelector('.tile[aria-pressed="true"]') || !tileGroup.querySelector('.tile:disabled')) matrixViolations.push('tile ' + size + ': selected or disabled state missing');
			}
			const mediumButtonStates = document.querySelector('[data-component="button"][data-state="interactive"]');
			if (!mediumButtonStates || !mediumButtonStates.querySelector('.btn:disabled') || !mediumButtonStates.querySelector('.btn[aria-busy="true"]') || !mediumButtonStates.querySelector('.btn[aria-pressed="true"]')) matrixViolations.push('button md: disabled, loading, or pressed state missing');
			for (const size of ['sm', 'lg']) {
				const inputGroup = document.querySelector('[data-component="input"][data-size="' + size + '"][data-state="invalid-disabled-readonly"]');
				if (!inputGroup || !inputGroup.querySelector('.input[aria-invalid="true"]') || !inputGroup.querySelector('.input:disabled') || !inputGroup.querySelector('.input[readonly]')) matrixViolations.push('input ' + size + ': invalid, disabled, or read-only state missing');
				const toggleGroup = document.querySelector('[data-component="toggle"][data-size="' + size + '"]');
				if (!toggleGroup || !toggleGroup.querySelector('.toggle input:checked') || !toggleGroup.querySelector('.toggle input:not(:checked)') || !toggleGroup.querySelector('.toggle input:disabled:checked') || !toggleGroup.querySelector('.toggle input:disabled:not(:checked)')) matrixViolations.push('toggle ' + size + ': off, on, or disabled state missing');
				const badgeGroup = document.querySelector('[data-component="badge"][data-size="' + size + '"]');
				if (!badgeGroup || ['ok', 'warning', 'error', 'info', 'neutral'].some(state => !badgeGroup.querySelector('.badge-' + state))) matrixViolations.push('badge ' + size + ': one or more status variants are missing');
			}
			const mediumInputStates = document.querySelector('[data-component="input"][data-state="hover-focus-invalid-disabled-readonly"]');
			if (!mediumInputStates || !mediumInputStates.querySelector('.input[aria-invalid="true"]') || !mediumInputStates.querySelector('.input:disabled') || !mediumInputStates.querySelector('.input[readonly]')) matrixViolations.push('input md: invalid, disabled, or read-only state missing');
			const mediumTileStates = document.querySelector('[data-component="tile"][data-state="default-hover-selected-focus-disabled"]');
			if (!mediumTileStates || !mediumTileStates.querySelector('.tile[aria-pressed="true"]') || !mediumTileStates.querySelector('.tile:disabled')) matrixViolations.push('tile md: selected or disabled state missing');
			for (const size of ['sm', 'lg']) {
				const progressGroup = document.querySelector('[data-component="progress"][data-size="' + size + '"]');
				if (!progressGroup || !progressGroup.querySelector('progress[value]') || !progressGroup.querySelector('progress:not([value])')) matrixViolations.push('progress ' + size + ': determinate or indeterminate state missing');
			}
			if (document.querySelectorAll('.stat-value')[0]?.textContent.trim().length >= document.querySelectorAll('.stat-value')[1]?.textContent.trim().length) matrixViolations.push('stats: short and long values are not ordered as expected');
			if (document.querySelectorAll('progress[value]').length === 0 || document.querySelectorAll('progress:not([value])').length === 0) matrixViolations.push('progress: determinate or indeterminate fixture missing');
			const popoverTrigger = document.querySelector('[data-component="popover"] [popovertarget]');
			popoverTrigger?.click();
			const popover = document.querySelector('#gallery-popover');
			const popoverOpened = !!popover?.matches(':popover-open');
			if (popoverOpened) popover.hidePopover();
			const viewport = window.innerWidth;
			return {
				previews: previews.length,
				themes: previews.map(preview => preview.dataset.theme),
				directions: previews.map(preview => getComputedStyle(preview).direction),
				colors: previews.map(preview => getComputedStyle(preview).backgroundColor),
				sizeViolations,
				matrixViolations,
				hasOverflow: document.documentElement.scrollWidth > viewport,
				overflowing: Array.from(document.querySelectorAll('body *')).filter(element => { const rect = element.getBoundingClientRect(); return rect.left < -1 || rect.right > viewport + 1; }).slice(0, 8).map(element => element.tagName.toLowerCase() + '.' + String(element.className || '').replaceAll(' ', '.') + ':' + Math.round(element.getBoundingClientRect().right)),
				popoverOpened
			};
		})()`))
		if err != nil {
			t.Fatalf("inspect component gallery at %d px: %v", viewport.width, err)
		}
		if actual.Previews != 4 || !hasTheme(actual.Themes, "dark") || !hasTheme(actual.Themes, "light") {
			t.Errorf("component gallery themes at %d px = %#v", viewport.width, actual.Themes)
		}
		if !hasTheme(actual.Directions, "ltr") || !hasTheme(actual.Directions, "rtl") {
			t.Errorf("component gallery directions at %d px = %#v", viewport.width, actual.Directions)
		}
		if !hasTheme(actual.Colors, "rgb(40, 42, 54)") || !hasTheme(actual.Colors, "rgb(255, 255, 255)") {
			t.Errorf("component gallery theme backgrounds at %d px = %#v", viewport.width, actual.Colors)
		}
		if len(actual.SizeViolations) > 0 {
			t.Errorf("component gallery size variants do not match their declared tokens at %d px: %v", viewport.width, actual.SizeViolations)
		}
		if len(actual.MatrixViolations) > 0 {
			t.Errorf("component gallery is missing catalog state fixtures at %d px: %v", viewport.width, actual.MatrixViolations)
		}
		if actual.HasOverflow {
			t.Errorf("component gallery overflows the viewport at %d px: %#v", viewport.width, actual.Overflowing)
		}
		if !actual.PopoverOpened {
			t.Errorf("component gallery popover state at %d px = %t", viewport.width, actual.PopoverOpened)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { const trigger = document.querySelector('[data-dialog-open="gallery-dialog"]'); trigger.focus(); trigger.click(); return true; })()`)); err != nil {
			t.Fatalf("open component gallery dialog at %d px: %v", viewport.width, err)
		}
		modalState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
			Modal        bool `json:"modal"`
			InitialFocus bool `json:"initialFocus"`
		}](`(() => { const dialog = document.querySelector('#gallery-dialog'); return { modal: dialog.matches(':modal'), initialFocus: document.activeElement.closest('#gallery-dialog') !== null && document.activeElement.textContent.trim() === 'Cancel' }; })()`))
		if err != nil || !modalState.Modal || !modalState.InitialFocus {
			t.Errorf("component gallery dialog opening at %d px = modal %t, initial focus %t, err=%v", viewport.width, modalState.Modal, modalState.InitialFocus, err)
		}
		if _, err := chromedp.Run(ctx, chromedp.KeyEvent(kb.Tab, chromedp.KeyModifiers(chromedp.ModifierShift))); err != nil {
			t.Fatalf("wrap component gallery dialog focus at %d px: %v", viewport.width, err)
		}
		focused, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.activeElement.textContent.trim()`))
		if err != nil || focused != "Save" {
			t.Errorf("component gallery dialog Shift+Tab focus at %d px = %q, err=%v", viewport.width, focused, err)
		}
		if _, err := chromedp.Run(ctx, chromedp.KeyEvent(kb.Tab)); err != nil {
			t.Fatalf("wrap component gallery dialog focus forward at %d px: %v", viewport.width, err)
		}
		focused, err = chromedp.Run(ctx, chromedp.Evaluate[string](`document.activeElement.textContent.trim()`))
		if err != nil || focused != "Cancel" {
			t.Errorf("component gallery dialog Tab focus at %d px = %q, err=%v", viewport.width, focused, err)
		}
		if _, err := chromedp.Run(ctx, chromedp.KeyEvent(kb.Escape)); err != nil {
			t.Fatalf("close component gallery dialog with Escape at %d px: %v", viewport.width, err)
		}
		closed, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!document.querySelector('#gallery-dialog').open && document.activeElement.matches('[data-dialog-open="gallery-dialog"]')`))
		if err != nil || !closed {
			t.Errorf("component gallery dialog Escape and return focus at %d px = %t, err=%v", viewport.width, closed, err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { const trigger = document.querySelector('[data-dialog-open="gallery-dialog"]'); trigger.focus(); trigger.click(); return true; })()`)); err != nil {
			t.Fatalf("reopen component gallery dialog for backdrop check at %d px: %v", viewport.width, err)
		}
		if _, err := chromedp.Run(ctx, chromedp.MouseClickXY(4, 4)); err != nil {
			t.Fatalf("click component gallery dialog backdrop at %d px: %v", viewport.width, err)
		}
		closed, err = chromedp.Run(ctx, chromedp.Evaluate[bool](`!document.querySelector('#gallery-dialog').open`))
		if err != nil || !closed {
			t.Errorf("component gallery dialog backdrop close at %d px = %t, err=%v", viewport.width, closed, err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Navigate(serverURL+"/debug/error500")); err != nil {
			t.Fatalf("open themed internal error page at %d px: %v", viewport.width, err)
		}
		assertAxeAccessibility(t, ctx, "internal-error-500", "dark", "en", viewport.width)
		errorPage, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
			Heading string `json:"heading"`
			Theme   string `json:"theme"`
			Main    int    `json:"main"`
		}](`(() => ({
			heading: document.querySelector('main#main-content h1.page-title')?.textContent.trim() || '',
			theme: Array.from(document.documentElement.classList).find(name => name.startsWith('theme-')) || '',
			main: document.querySelectorAll('main#main-content').length
		}))()`))
		if err != nil || errorPage.Heading != "500" || errorPage.Theme != "theme-dark" || errorPage.Main != 1 {
			t.Errorf("themed 500 page at %d px = %#v, err=%v", viewport.width, errorPage, err)
		}
	}

	if _, err := chromedp.Run(ctx, chromedp.Navigate(serverURL+"/server/preferences/sync")); err != nil {
		t.Fatalf("open preferences sync page for copy and toast states: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		Object.defineProperty(navigator, 'clipboard', {configurable: true, value: null});
		document.execCommand = () => true;
		return true;
	})()`)); err != nil {
		t.Fatalf("configure clipboard success state: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click(`[data-copy-target="preferences-sync-url"]`)); err != nil {
		t.Fatalf("click copy URL: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	copyState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Status string `json:"status"`
		Toast  bool   `json:"toast"`
	}](`(() => ({
		status: document.querySelector('[data-copy-status]')?.textContent || '',
		toast: !!document.querySelector('#toast-container .toast-success')
	}))()`))
	if err != nil || copyState.Status != "Copied to clipboard" || !copyState.Toast {
		t.Errorf("copy success feedback = %#v, err=%v", copyState, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { document.execCommand = () => false; return true; })()`)); err != nil {
		t.Fatalf("configure clipboard failure state: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click(`[data-copy-target="preferences-sync-code"]`)); err != nil {
		t.Fatalf("click copy code: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	copyState, err = chromedp.Run(ctx, chromedp.Evaluate[struct {
		Status string `json:"status"`
		Toast  bool   `json:"toast"`
	}](`(() => ({
		status: document.querySelectorAll('[data-copy-status]')[1]?.textContent || '',
		toast: !!document.querySelector('#toast-container .toast-error')
	}))()`))
	if err != nil || !strings.Contains(copyState.Status, "Could not copy") || !copyState.Toast {
		t.Errorf("copy failure feedback = %#v, err=%v", copyState, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { dismissAllToasts(); return true; })()`)); err != nil {
		t.Fatalf("dismiss copy feedback toasts: %v", err)
	}
	toastDrainDeadline := time.Now().Add(2 * time.Second)
	for {
		remaining, err := chromedp.Run(ctx, chromedp.Evaluate[int](`document.querySelectorAll('#toast-container > .toast').length`))
		if err != nil {
			t.Fatalf("wait for copy feedback toasts to drain: %v", err)
		}
		if remaining == 0 || time.Now().After(toastDrainDeadline) {
			if remaining != 0 {
				t.Fatalf("copy feedback left %d toasts before queue test", remaining)
			}
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	toastState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Count     int    `json:"count"`
		Top       string `json:"top"`
		Queued    bool   `json:"queued"`
		Oldest    string `json:"oldest"`
		Durations string `json:"durations"`
	}](`(() => {
		const ids = Array.from({length: 6}, (_, index) => showToast('queued-' + index, 'error'));
		return {
			count: document.querySelectorAll('#toast-container > .toast').length,
			top: document.querySelector('#toast-container .toast .toast-message')?.textContent || '',
			queued: ids.length === 6,
			oldest: ids[0],
			durations: document.querySelector('#toast-container').dataset.toastDuration + '/' + document.querySelector('#toast-container').dataset.toastWarningDuration
		};
	})()`))
	if err != nil || toastState.Count != 5 || toastState.Top != "queued-4" || !toastState.Queued || toastState.Durations != "3/5" {
		t.Errorf("toast queue initial state = %#v, err=%v", toastState, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`dismissToast(`+strconv.Quote(toastState.Oldest)+`); true`)); err != nil {
		t.Fatalf("dismiss oldest visible toast: %v", err)
	}
	var promoted struct {
		Count int    `json:"count"`
		Top   string `json:"top"`
	}
	promotionDeadline := time.Now().Add(2 * time.Second)
	for {
		promoted, err = chromedp.Run(ctx, chromedp.Evaluate[struct {
			Count int    `json:"count"`
			Top   string `json:"top"`
		}](`(() => ({count: document.querySelectorAll('#toast-container > .toast').length, top: document.querySelector('#toast-container .toast .toast-message')?.textContent || ''}))()`))
		if err != nil || (promoted.Count == 5 && promoted.Top == "queued-5") || time.Now().After(promotionDeadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil || promoted.Count != 5 || promoted.Top != "queued-5" {
		t.Errorf("toast queue promotion = %#v, err=%v", promoted, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.KeyEvent(kb.Escape)); err != nil {
		t.Fatalf("dismiss top toast with Escape: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	remaining, err := chromedp.Run(ctx, chromedp.Evaluate[int](`document.querySelectorAll('#toast-container > .toast').length`))
	if err != nil || remaining != 4 {
		t.Errorf("Escape dismissal left %d toasts, err=%v", remaining, err)
	}
	if err := chromedp.Do(ctx,
		cdpAction(network.SetCookie, network.SetCookieParams{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":` + strconv.FormatInt(time.Now().Unix(), 10) + `}`), URL: serverURL}),
		cdpAction(network.SetCookie, network.SetCookieParams{Name: "theme", Value: "auto", URL: serverURL}),
		cdpAction(emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: "light"}}}),
		chromedp.Navigate(serverURL+"/"),
	); err != nil {
		t.Fatalf("open automatic theme in light system mode: %v", err)
	}
	lightTheme, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Class      string `json:"class"`
		Background string `json:"background"`
	}](`(() => ({class: document.documentElement.className, background: getComputedStyle(document.body).backgroundColor}))()`))
	if err != nil || lightTheme.Class != "theme-auto" {
		t.Fatalf("automatic light theme initial state = %#v, err=%v", lightTheme, err)
	}
	if err := chromedp.Do(ctx, cdpAction(emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: "dark"}}})); err != nil {
		t.Fatalf("change automatic theme system preference: %v", err)
	}
	darkTheme, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Class      string `json:"class"`
		Background string `json:"background"`
	}](`(() => ({class: document.documentElement.className, background: getComputedStyle(document.body).backgroundColor}))()`))
	if err != nil || darkTheme.Class != "theme-auto" || darkTheme.Background == lightTheme.Background {
		t.Errorf("automatic theme did not react to live system change: light=%#v dark=%#v err=%v", lightTheme, darkTheme, err)
	}
	var cycle []string
	for _, expected := range []string{"dark", "light", "auto"} {
		clicked := false
		clickDeadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(clickDeadline) {
			var clickErr error
			clicked, clickErr = chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
				const button = document.querySelector('.theme-toggle-form .theme-button');
				if (!button) return false;
				button.click();
				return true;
			})()`))
			if clickErr != nil {
				t.Fatalf("click theme button for %s: %v", expected, clickErr)
			}
			if clicked {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !clicked {
			t.Errorf("theme button was unavailable for %s", expected)
			break
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			state, stateErr := chromedp.Run(ctx, chromedp.Evaluate[string](`(() => {
				const button = document.querySelector('.theme-toggle-form .theme-button');
				const mode = Array.from(document.documentElement.classList).find(name => name.startsWith('theme-')) || '';
				return mode + '/' + (button ? button.dataset.theme : 'missing');
			})()`))
			if stateErr != nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			if state == "theme-"+expected+"/"+expected {
				cycle = append(cycle, state)
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if strings.Join(cycle, ",") != "theme-dark/dark,theme-light/light,theme-auto/auto" {
		t.Errorf("live theme cycle and icon state = %v", cycle)
	}
}

func hasTheme(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
