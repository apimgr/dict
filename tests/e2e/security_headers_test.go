//go:build e2e

package e2e

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/dictionary"
	"github.com/apimgr/dict/src/server"
	"github.com/chromedp/cdproto/cdp"
	cdplog "github.com/chromedp/cdproto/log"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

func TestSecurityHeadersInHeadlessBrowser(t *testing.T) {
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
	app.PublicDomains = []string{"dict.example.test"}
	app.SetCORSSettings(server.CORSSettings{
		PublicDomains: []string{"dict.example.test"}, ListenPort: 80,
		CSPEnabled: true, ReportsEnabled: true, NELEnabled: true,
	})
	probe := httptest.NewRecorder()
	app.Handler().ServeHTTP(probe, httptest.NewRequest(http.MethodGet, "http://dict.example.test/", nil))
	for name, want := range map[string]string{
		"X-Content-Type-Options":            "nosniff",
		"X-Frame-Options":                   "SAMEORIGIN",
		"X-XSS-Protection":                  "1; mode=block",
		"X-Permitted-Cross-Domain-Policies": "none",
		"Origin-Agent-Cluster":              "?1",
		"Cross-Origin-Opener-Policy":        "unsafe-none",
		"Cross-Origin-Embedder-Policy":      "unsafe-none",
		"Cross-Origin-Resource-Policy":      "cross-origin",
		"Referrer-Policy":                   "strict-origin-when-cross-origin",
	} {
		if got := probe.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	for _, name := range []string{"Content-Security-Policy", "Permissions-Policy", "Reporting-Endpoints", "Report-To", "NEL", "X-Request-ID"} {
		if probe.Header().Get(name) == "" {
			t.Errorf("required security header %s is missing", name)
		}
	}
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

	unrecognized := make(chan string, 16)
	if err := chromedp.Listen(ctx, func(event any) {
		entry, ok := event.(*cdplog.EventEntryAdded)
		if !ok || entry.Entry == nil || !strings.Contains(strings.ToLower(entry.Entry.Text), "unrecognized feature") {
			return
		}
		select {
		case unrecognized <- entry.Entry.Text:
		default:
		}
	}); err != nil {
		t.Fatalf("listen for browser feature warnings: %v", err)
	}
	if err := chromedp.Do(ctx,
		cdpAction(cdplog.Enable, cdp.Empty{}),
		chromedp.Navigate(serverURL+"/"),
	); err != nil {
		t.Fatalf("open homepage in headless browser: %v", err)
	}
	profiles := []struct {
		name     string
		profile  server.HeaderProfile
		coop     string
		coep     string
		corp     string
		referrer string
		override bool
	}{
		{name: "default", coop: "unsafe-none", coep: "unsafe-none", corp: "cross-origin", referrer: "strict-origin-when-cross-origin"},
		{name: "children", profile: server.HeaderProfile{Audience: "children"}, coop: "same-origin", coep: "unsafe-none", corp: "same-site", referrer: "no-referrer"},
		{name: "financial", profile: server.HeaderProfile{Audience: "financial"}, coop: "same-origin-allow-popups", coep: "require-corp", corp: "cross-origin", referrer: "no-referrer"},
		{name: "health and payment data", profile: server.HeaderProfile{Compliance: []string{"hipaa", "pci-dss"}, DataClass: []string{"phi", "cardholder"}}, coop: "same-origin", coep: "require-corp", corp: "same-origin", referrer: "no-referrer"},
		{name: "education records", profile: server.HeaderProfile{DataClass: []string{"education_records"}}, coop: "unsafe-none", coep: "unsafe-none", corp: "same-origin", referrer: "strict-origin-when-cross-origin"},
		{name: "shared memory", profile: server.HeaderProfile{UsesSharedArrayBuffer: true}, coop: "same-origin", coep: "require-corp", corp: "cross-origin", referrer: "strict-origin-when-cross-origin"},
		{name: "operator overrides", profile: server.HeaderProfile{Audience: "children"}, coop: "unsafe-none", coep: "unsafe-none", corp: "cross-origin", referrer: "strict-origin-when-cross-origin", override: true},
	}
	for _, profile := range profiles {
		settings := server.CORSSettings{
			PublicDomains: []string{"dict.example.test"}, ListenPort: 80,
			CSPEnabled: true, ReportsEnabled: true, NELEnabled: true,
			HeaderProfile: profile.profile,
		}
		if profile.override {
			settings.COOP = profile.coop
			settings.COEP = profile.coep
			settings.CORP = profile.corp
			settings.ReferrerPolicy = profile.referrer
		}
		app.SetCORSSettings(settings)
		actual, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
			COOP     string `json:"coop"`
			COEP     string `json:"coep"`
			CORP     string `json:"corp"`
			Referrer string `json:"referrer"`
		}](`(async () => {
			const response = await fetch(location.href, {cache: "no-store"});
			return {
				coop: response.headers.get("cross-origin-opener-policy") || "",
				coep: response.headers.get("cross-origin-embedder-policy") || "",
				corp: response.headers.get("cross-origin-resource-policy") || "",
				referrer: response.headers.get("referrer-policy") || ""
			};
		})()`, chromedp.EvalAwaitPromise))
		if err != nil {
			t.Fatalf("read %s profile headers in browser: %v", profile.name, err)
		}
		if actual.COOP != profile.coop || actual.COEP != profile.coep || actual.CORP != profile.corp || actual.Referrer != profile.referrer {
			t.Errorf("%s profile headers = %#v, want COOP=%q COEP=%q CORP=%q Referrer-Policy=%q", profile.name, actual, profile.coop, profile.coep, profile.corp, profile.referrer)
		}
	}
	select {
	case warning := <-unrecognized:
		t.Fatalf("browser rejected Permissions-Policy feature: %s", warning)
	case <-time.After(250 * time.Millisecond):
	}
}
