//go:build e2e

package e2e

import (
	"context"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/apimgr/dict/src/dictionary"
	"github.com/apimgr/dict/src/server"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/chromedp/chromedp/remote"
)

func TestNavigationDrawerKeyboardOpenTrapAndClose(t *testing.T) {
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
	app := &server.Server{Catalog: catalog, DICT: catalog}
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

	if err := chromedp.Do(ctx,
		chromedp.EmulateViewport(390, 844),
		chromedp.Navigate(serverURL+"/search"),
	); err != nil {
		t.Fatalf("open search page: %v", err)
	}

	initial, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		AccessibleName string `json:"accessibleName"`
		DesktopLinks   string `json:"desktopLinks"`
		Hamburger      string `json:"hamburger"`
		PanelInert     bool   `json:"panelInert"`
	}](`(() => {
		const checkbox = document.querySelector('#nav-toggle');
		return {
			accessibleName: checkbox?.getAttribute('aria-label') || '',
			desktopLinks: getComputedStyle(document.querySelector('#navigation')).display,
			hamburger: getComputedStyle(document.querySelector('.nav-toggle')).display,
			panelInert: document.querySelector('#nav-panel').inert
		};
	})()`))
	if err != nil {
		t.Fatalf("inspect mobile navigation controls: %v", err)
	}
	if initial.AccessibleName == "" || initial.DesktopLinks != "none" || initial.Hamburger == "none" || !initial.PanelInert {
		t.Fatalf("mobile navigation baseline is not accessible or responsive: %#v", initial)
	}

	if err := chromedp.Do(ctx,
		chromedp.Focus("#nav-toggle"),
		chromedp.KeyEvent(" "),
		chromedp.Sleep(50*time.Millisecond),
	); err != nil {
		t.Fatalf("open navigation drawer by keyboard: %v", err)
	}
	opened, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Checked      bool   `json:"checked"`
		CloseFocused bool   `json:"closeFocused"`
		CloseName    string `json:"closeName"`
		PanelInert   bool   `json:"panelInert"`
	}](`(() => {
		const close = document.querySelector('#nav-panel .nav-close');
		return {
			checked: document.querySelector('#nav-toggle').checked,
			closeFocused: document.activeElement === close,
			closeName: close?.textContent.trim() || '',
			panelInert: document.querySelector('#nav-panel').inert
		};
	})()`))
	if err != nil {
		t.Fatalf("inspect open navigation drawer: %v", err)
	}
	if !opened.Checked || !opened.CloseFocused || opened.CloseName == "" || opened.PanelInert {
		t.Fatalf("drawer did not open and focus its close control: %#v", opened)
	}

	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const outside = document.createElement('button');
		outside.id = 'e2e-outside-navigation';
		outside.textContent = 'Outside navigation';
		document.body.append(outside);
		outside.focus();
		return true;
	})()`)); err != nil {
		t.Fatalf("attempt to move focus outside the open drawer: %v", err)
	}
	contained, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.activeElement.matches('#nav-panel .nav-close')`))
	if err != nil || !contained {
		t.Fatalf("programmatic focus escaped the open drawer: contained=%t, err=%v", contained, err)
	}

	if err := chromedp.Do(ctx, chromedp.KeyEvent(kb.Tab, chromedp.KeyModifiers(chromedp.ModifierShift))); err != nil {
		t.Fatalf("wrap focus to last drawer control: %v", err)
	}
	wrapped, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.activeElement.matches('#nav-panel .nav-link:last-of-type')`))
	if err != nil || !wrapped {
		t.Fatalf("Shift+Tab did not wrap to the last drawer link: wrapped=%t, err=%v", wrapped, err)
	}
	if err := chromedp.Do(ctx, chromedp.KeyEvent(kb.Tab)); err != nil {
		t.Fatalf("wrap focus to first drawer control: %v", err)
	}
	wrapped, err = chromedp.Run(ctx, chromedp.Evaluate[bool](`document.activeElement.matches('#nav-panel .nav-close')`))
	if err != nil || !wrapped {
		t.Fatalf("Tab did not wrap to the drawer close control: wrapped=%t, err=%v", wrapped, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click("#nav-panel .nav-close")); err != nil {
		t.Fatalf("close navigation drawer with its close control: %v", err)
	}
	closedByControl, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Checked      bool `json:"checked"`
		FocusReturns bool `json:"focusReturns"`
		PanelInert   bool `json:"panelInert"`
	}](`(() => ({
		checked: document.querySelector('#nav-toggle').checked,
		focusReturns: document.activeElement === document.querySelector('#nav-toggle'),
		panelInert: document.querySelector('#nav-panel').inert
	}))()`))
	if err != nil || closedByControl.Checked || !closedByControl.FocusReturns || !closedByControl.PanelInert {
		t.Fatalf("close control did not close the drawer and restore focus: %#v, err=%v", closedByControl, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click(".nav-toggle")); err != nil {
		t.Fatalf("reopen navigation drawer before overlay check: %v", err)
	}
	clickedOverlay, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const overlay = document.querySelector('.nav-overlay');
		if (!overlay) return false;
		overlay.click();
		return true;
	})()`))
	if err != nil {
		t.Fatalf("close navigation drawer with its overlay: %v", err)
	}
	if !clickedOverlay {
		t.Fatal("navigation scrim was not rendered")
	}
	closedByOverlay, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Checked      bool `json:"checked"`
		FocusReturns bool `json:"focusReturns"`
		PanelInert   bool `json:"panelInert"`
	}](`(() => ({
		checked: document.querySelector('#nav-toggle').checked,
		focusReturns: document.activeElement === document.querySelector('#nav-toggle'),
		panelInert: document.querySelector('#nav-panel').inert
	}))()`))
	if err != nil || closedByOverlay.Checked || !closedByOverlay.FocusReturns || !closedByOverlay.PanelInert {
		t.Fatalf("overlay did not close the drawer and restore focus: %#v, err=%v", closedByOverlay, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click(".nav-toggle")); err != nil {
		t.Fatalf("reopen navigation drawer before Escape check: %v", err)
	}

	if err := chromedp.Do(ctx, chromedp.KeyEvent(kb.Escape)); err != nil {
		t.Fatalf("close navigation drawer with Escape: %v", err)
	}
	closed, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Checked      bool `json:"checked"`
		FocusReturns bool `json:"focusReturns"`
		PanelInert   bool `json:"panelInert"`
	}](`(() => ({
		checked: document.querySelector('#nav-toggle').checked,
		focusReturns: document.activeElement === document.querySelector('#nav-toggle'),
		panelInert: document.querySelector('#nav-panel').inert
	}))()`))
	if err != nil || closed.Checked || !closed.FocusReturns || !closed.PanelInert {
		t.Fatalf("Escape did not close the drawer and restore focus: %#v, err=%v", closed, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click(".nav-toggle")); err != nil {
		t.Fatalf("open the drawer before widening the viewport: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(1280, 844)); err != nil {
		t.Fatalf("widen the viewport with the drawer open: %v", err)
	}
	wideResize, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Checked      bool `json:"checked"`
		Collapsed    bool `json:"collapsed"`
		FirstFocused bool `json:"firstFocused"`
		PanelInert   bool `json:"panelInert"`
	}](`(() => {
		const navigation = document.querySelector('#navigation');
		return {
			checked: document.querySelector('#nav-toggle').checked,
			collapsed: document.documentElement.classList.contains('nav-collapsed'),
			firstFocused: document.activeElement === navigation.querySelector('.nav-link'),
			panelInert: document.querySelector('#nav-panel').inert
		};
	})()`))
	if err != nil || wideResize.Checked || wideResize.Collapsed || !wideResize.FirstFocused || !wideResize.PanelInert {
		t.Fatalf("wide viewport did not close and transfer focus from the drawer: %#v, err=%v", wideResize, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(390, 844)); err != nil {
		t.Fatalf("restore mobile viewport after closing the drawer: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(768, 844)); err != nil {
		t.Fatalf("resize to desktop navigation: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
			document.querySelector('#navigation').style.flex = '0 0 1px';
			window.dispatchEvent(new Event('resize'));
			return true;
		})()`)); err != nil {
		t.Fatalf("force desktop navigation overflow: %v", err)
	}
	collapsed, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.documentElement.classList.contains('nav-collapsed') && getComputedStyle(document.querySelector('.nav-toggle')).display !== 'none'`))
	if err != nil || !collapsed {
		t.Fatalf("desktop navigation overflow did not enable the drawer: collapsed=%t, err=%v", collapsed, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(1280, 844)); err != nil {
		t.Fatalf("resize to wide desktop navigation: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
			document.querySelector('#navigation').style.removeProperty('flex');
			window.dispatchEvent(new Event('resize'));
			return true;
		})()`)); err != nil {
		t.Fatalf("clear desktop navigation overflow: %v", err)
	}
	recovered, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!document.documentElement.classList.contains('nav-collapsed')`))
	if err != nil || !recovered {
		t.Fatalf("desktop navigation did not recover after overflow cleared: recovered=%t, err=%v", recovered, err)
	}

	if err := chromedp.Do(ctx,
		cdpAction(network.Enable, network.EnableParams{}),
		cdpAction(network.SetBlockedURLs, network.SetBlockedURLsParams{URLPatterns: []*network.BlockPattern{{URLPattern: "*://*:*/*app.js*", Block: true}}}),
		chromedp.EmulateViewport(320, 844),
		chromedp.Navigate(serverURL+"/search"),
	); err != nil {
		t.Fatalf("open the CSS-only navigation page: %v", err)
	}
	cssOnly, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		DesktopLinks  string  `json:"desktopLinks"`
		Hamburger     string  `json:"hamburger"`
		PanelHidden   bool    `json:"panelHidden"`
		DocumentWidth float64 `json:"documentWidth"`
		ViewportWidth float64 `json:"viewportWidth"`
	}](`(() => ({
		desktopLinks: getComputedStyle(document.querySelector('#navigation')).display,
		hamburger: getComputedStyle(document.querySelector('.nav-toggle')).display,
		panelHidden: getComputedStyle(document.querySelector('#nav-panel')).visibility === 'hidden',
		documentWidth: document.documentElement.scrollWidth,
		viewportWidth: window.innerWidth
	}))()`))
	if err != nil {
		t.Fatalf("inspect CSS-only navigation baseline: %v", err)
	}
	if cssOnly.DesktopLinks != "none" || cssOnly.Hamburger == "none" || !cssOnly.PanelHidden || cssOnly.DocumentWidth > cssOnly.ViewportWidth {
		t.Fatalf("mobile CSS-only navigation baseline is invalid: %#v", cssOnly)
	}
	openedWithoutScript, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Checked        bool   `json:"checked"`
		PanelVisible   bool   `json:"panelVisible"`
		OverlayVisible bool   `json:"overlayVisible"`
		BodyLocked     bool   `json:"bodyLocked"`
	}](`(() => {
		document.querySelector('#nav-toggle').click();
		return {
			checked: document.querySelector('#nav-toggle').checked,
			panelVisible: getComputedStyle(document.querySelector('#nav-panel')).visibility === 'visible',
			overlayVisible: getComputedStyle(document.querySelector('.nav-overlay')).display !== 'none',
			bodyLocked: getComputedStyle(document.body).overflow === 'hidden'
		};
	})()`))
	if err != nil || !openedWithoutScript.Checked || !openedWithoutScript.PanelVisible || !openedWithoutScript.OverlayVisible || !openedWithoutScript.BodyLocked {
		t.Fatalf("CSS-only navigation did not open and lock the page: %#v, err=%v", openedWithoutScript, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.MouseClickXY(1, 400)); err != nil {
		t.Fatalf("click the CSS-only navigation scrim: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Sleep(500*time.Millisecond)); err != nil {
		t.Fatalf("wait for CSS-only drawer transition: %v", err)
	}
	closedWithoutScript, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Checked    bool   `json:"checked"`
		Visibility string `json:"visibility"`
		Overflow   string `json:"overflow"`
	}](`(() => ({
		checked: document.querySelector('#nav-toggle').checked,
		visibility: getComputedStyle(document.querySelector('#nav-panel')).visibility,
		overflow: getComputedStyle(document.body).overflow
	}))()`))
	if err != nil || closedWithoutScript.Checked || closedWithoutScript.Visibility != "hidden" || closedWithoutScript.Overflow == "hidden" {
		t.Fatalf("CSS-only scrim click did not close the drawer: state=%#v, err=%v", closedWithoutScript, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(768, 844)); err != nil {
		t.Fatalf("resize the CSS-only navigation page: %v", err)
	}
	desktopOnly, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		DesktopLinks string `json:"desktopLinks"`
		Hamburger    string `json:"hamburger"`
	}](`(() => ({
		desktopLinks: getComputedStyle(document.querySelector('#navigation')).display,
		hamburger: getComputedStyle(document.querySelector('.nav-toggle')).display
	}))()`))
	if err != nil || desktopOnly.DesktopLinks != "flex" || desktopOnly.Hamburger != "none" {
		t.Fatalf("CSS-only desktop navigation baseline is invalid: %#v, err=%v", desktopOnly, err)
	}
}
