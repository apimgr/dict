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

func TestContactScopedScriptUpdatesConditionalFields(t *testing.T) {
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
	if _, err := chromedp.Run(ctx, chromedp.Navigate(serverURL+"/server/contact")); err != nil {
		t.Fatalf("open contact page: %v", err)
	}

	actual, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Loaded          bool `json:"loaded"`
		RequiredInitial bool `json:"requiredInitial"`
		RequiredUpdated bool `json:"requiredUpdated"`
		LengthInitial   int  `json:"lengthInitial"`
		LengthUpdated   int  `json:"lengthUpdated"`
	}](`(async () => {
		const form = document.createElement('form');
		form.className = 'page-contact';
		const controller = document.createElement('select');
		controller.name = 'report_kind';
		for (const value of ['security', 'other']) {
			const option = document.createElement('option');
			option.value = value;
			controller.append(option);
		}
		controller.value = 'security';
		const requiredField = document.createElement('input');
		requiredField.dataset.requiredWhenField = 'report_kind';
		requiredField.dataset.requiredWhenEquals = 'security';
		const lengthField = document.createElement('input');
		lengthField.maxLength = 80;
		lengthField.dataset.maxLengthWhenPrefix = 'CVE-';
		lengthField.dataset.maxLengthWhenLimit = '20';
		lengthField.value = 'CVE-2026-1234';
		form.append(controller, requiredField, lengthField);
		document.body.append(form);
		const script = document.createElement('script');
		script.src = '/static/js/pages/contact.js';
		document.head.append(script);
		const loaded = await new Promise(resolve => {
			script.addEventListener('load', () => resolve(true), {once: true});
			script.addEventListener('error', () => resolve(false), {once: true});
		});
		const requiredInitial = requiredField.required;
		const lengthInitial = lengthField.maxLength;
		controller.value = 'other';
		controller.dispatchEvent(new Event('change'));
		lengthField.value = 'general report';
		lengthField.dispatchEvent(new Event('input'));
		return {
			loaded,
			requiredInitial,
			requiredUpdated: requiredField.required,
			lengthInitial,
			lengthUpdated: lengthField.maxLength
		};
	})()`, chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatalf("inspect contact field behavior: %v", err)
	}
	if !actual.Loaded || !actual.RequiredInitial || actual.RequiredUpdated || actual.LengthInitial != 20 || actual.LengthUpdated != 80 {
		t.Errorf("contact field enhancement = %#v", actual)
	}
}
