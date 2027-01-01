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

func TestSubmitBusyStateIncludesExternallyAssociatedControls(t *testing.T) {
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
	if _, err := chromedp.Run(ctx, chromedp.Navigate(serverURL+"/search")); err != nil {
		t.Fatalf("open search page: %v", err)
	}
	actual, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		ButtonBusy       bool   `json:"buttonBusy"`
		ButtonText       string `json:"buttonText"`
		InputBusy        bool   `json:"inputBusy"`
		InputValue       string `json:"inputValue"`
		ButtonStyle      string `json:"buttonStyle"`
		InputStyle       string `json:"inputStyle"`
		ExternalIncluded bool   `json:"externalIncluded"`
	}](`(() => {
		const form = document.createElement('form');
		form.id = 'submit-state-fixture';
		form.method = 'post';
		form.action = '/search';
		const button = document.createElement('button');
		button.type = 'submit';
		button.dataset.loadingText = 'Searching...';
		button.textContent = 'Search';
		form.append(button);
		const input = document.createElement('input');
		input.type = 'submit';
		input.setAttribute('form', form.id);
		input.dataset.loadingText = 'Loading...';
		input.value = 'Open';
		document.body.append(form, input);
		form.addEventListener('submit', event => event.preventDefault());
		form.requestSubmit(button);
		return {
			buttonBusy: button.getAttribute('aria-busy') === 'true',
			buttonText: button.textContent,
			inputBusy: input.getAttribute('aria-busy') === 'true',
			inputValue: input.value,
			buttonStyle: button.getAttribute('style') || '',
			inputStyle: input.getAttribute('style') || '',
			externalIncluded: Array.from(form.elements).includes(input)
		};
	})()`))
	if err != nil {
		t.Fatalf("inspect submit busy state: %v", err)
	}
	if !actual.ButtonBusy || actual.ButtonText != "Searching..." || !actual.InputBusy || actual.InputValue != "Loading..." || !actual.ExternalIncluded {
		t.Fatalf("submit controls did not enter the complete busy state: %#v", actual)
	}
	for _, style := range []string{actual.ButtonStyle, actual.InputStyle} {
		if !strings.HasPrefix(style, "--btn-hold-width:") || strings.Contains(style, "min-width") || strings.Contains(style, "display") || strings.Count(style, ":") != 1 {
			t.Errorf("submit control used a non-custom inline style: %q", style)
		}
	}

	restored, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Submitting  bool   `json:"submitting"`
		ButtonBusy  bool   `json:"buttonBusy"`
		ButtonText  string `json:"buttonText"`
		InputBusy   bool   `json:"inputBusy"`
		InputValue  string `json:"inputValue"`
		ButtonStyle string `json:"buttonStyle"`
		InputStyle  string `json:"inputStyle"`
	}](`(() => {
		const form = document.getElementById('submit-state-fixture');
		window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true}));
		const button = form.querySelector('button[type="submit"]');
		const input = document.querySelector('input[type="submit"][form="submit-state-fixture"]');
		return {
			submitting: form.dataset.submitting === 'true',
			buttonBusy: button.hasAttribute('aria-busy'),
			buttonText: button.textContent,
			inputBusy: input.hasAttribute('aria-busy'),
			inputValue: input.value,
			buttonStyle: button.getAttribute('style') || '',
			inputStyle: input.getAttribute('style') || ''
		};
	})()`))
	if err != nil {
		t.Fatalf("restore submit controls after back-forward cache return: %v", err)
	}
	if restored.Submitting || restored.ButtonBusy || restored.ButtonText != "Search" || restored.InputBusy || restored.InputValue != "Open" || restored.ButtonStyle != "" || restored.InputStyle != "" {
		t.Fatalf("submit controls retained their busy state after back-forward cache return: %#v", restored)
	}
}
