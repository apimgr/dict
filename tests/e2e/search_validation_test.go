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

	"github.com/apimgr/dict/src/dictionary"
	"github.com/apimgr/dict/src/server"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

func TestSearchValidationErrorsStayReadableAcrossViewports(t *testing.T) {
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
	go func() {
		_ = http.Serve(listener, app.Handler())
	}()
	serverURL := "http://" + net.JoinHostPort(networkAddress(t), strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))

	allocCtx, cancelAllocator := remote.NewAllocator(context.Background(), endpoint)
	t.Cleanup(cancelAllocator)
	ctx, cancelBrowser := chromedp.NewContext(allocCtx)
	t.Cleanup(cancelBrowser)
	registerE2EFailureArtifacts(t, ctx)

	for _, viewport := range layoutViewports {
		if err := chromedp.Do(ctx,
			chromedp.EmulateViewport(viewport.width, viewport.height),
			chromedp.Navigate(serverURL+"/search?q=hello&strategy=unsupported"),
		); err != nil {
			t.Fatalf("render invalid search at %d px: %v", viewport.width, err)
		}
		backstopDisabled, err := chromedp.Run(ctx, chromedp.Evaluate[bool](disableOverflowBackstop))
		if err != nil || !backstopDisabled {
			t.Fatalf("disable search overflow backstop at %d px: disabled=%t, err=%v", viewport.width, backstopDisabled, err)
		}
		actual, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
			Invalid            string  `json:"invalid"`
			Description        string  `json:"description"`
			Message            string  `json:"message"`
			InputBottom        float64 `json:"inputBottom"`
			ErrorTop           float64 `json:"errorTop"`
			ErrorRight         float64 `json:"errorRight"`
			Viewport           float64 `json:"viewport"`
			ScrollWidth        float64 `json:"scrollWidth"`
			BorderColor        string  `json:"borderColor"`
			MessageColor       string  `json:"messageColor"`
			ErrorHeight        float64 `json:"errorHeight"`
			ExpectedErrorColor       string  `json:"expectedErrorColor"`
			ExpectedErrorBorderColor string  `json:"expectedErrorBorderColor"`
		}](`(() => {
			const field = document.querySelector('#search-strategy');
			const message = document.querySelector('#search-strategy-error');
			const fieldRect = field.getBoundingClientRect();
			const messageRect = message.getBoundingClientRect();
			const probe = document.createElement('span');
			probe.style.color = 'var(--color-error-text)';
			document.body.append(probe);
			const expectedErrorColor = getComputedStyle(probe).color;
			probe.style.color = 'var(--color-error)';
			const expectedErrorBorderColor = getComputedStyle(probe).color;
			probe.remove();
			return {
				invalid: field.getAttribute('aria-invalid') || '',
				description: field.getAttribute('aria-describedby') || '',
				message: message.textContent.trim(),
				inputBottom: fieldRect.bottom,
				errorTop: messageRect.top,
				errorRight: messageRect.right,
				viewport: window.innerWidth,
				scrollWidth: document.documentElement.scrollWidth,
				borderColor: getComputedStyle(field).borderTopColor,
				messageColor: getComputedStyle(message).color,
				errorHeight: messageRect.height,
				expectedErrorColor,
				expectedErrorBorderColor
			};
		})()`))
		if err != nil {
			t.Fatalf("read invalid search layout at %d px: %v", viewport.width, err)
		}
		if actual.Invalid != "true" || actual.Description != "search-strategy-error" || actual.Message == "" {
			t.Errorf("invalid search state at %d px = %#v", viewport.width, actual)
		}
		if actual.ErrorTop < actual.InputBottom || actual.ErrorRight > actual.Viewport {
			t.Errorf("inline error is misplaced or overflows at %d px: %#v", viewport.width, actual)
		}
		if actual.ScrollWidth > actual.Viewport {
			t.Errorf("search page overflows at %d px: document width %.0f exceeds viewport %.0f", viewport.width, actual.ScrollWidth, actual.Viewport)
		}
		if actual.ErrorHeight == 0 || actual.BorderColor != actual.ExpectedErrorBorderColor || actual.MessageColor != actual.ExpectedErrorColor {
			t.Errorf("inline error styles are not visible at %d px: %#v", viewport.width, actual)
		}
	}
}
