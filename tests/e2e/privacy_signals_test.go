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
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

func TestBrowserPrivacySignalsSuppressOptionalBehavior(t *testing.T) {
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
		Catalog: catalog,
		DICT:    catalog,
		Pages: server.PageSettings{
			Theme: "dark", PreferencesCookiesEnabled: true, AnalyticsCookiesEnabled: true,
			ConsentShowPreferences: true, DataSold: true,
			TrackingType: "matomo", TrackingID: "1", TrackingURL: "https://stats.example.test",
		},
	}
	app.SetCSRFTokenSecret([]byte(strings.Repeat("g", 32)))
	app.SetCORSSettings(server.CORSSettings{HonorDNT: true})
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
	ctx, cancelTimeout := context.WithTimeout(ctx, 10*time.Minute)
	t.Cleanup(cancelTimeout)
	registerE2EFailureArtifacts(t, ctx)

	if err := chromedp.Do(ctx, cdpAction(network.Enable, network.EnableParams{})); err != nil {
		t.Fatalf("enable browser network inspection: %v", err)
	}
	for _, signal := range []struct {
		name   string
		header string
		value  string
		ccpa   bool
	}{
		{name: "GPC", header: "Sec-GPC", value: "1", ccpa: true},
		{name: "honored DNT", header: "DNT", value: "1"},
	} {
		t.Run(signal.name, func(t *testing.T) {
			consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":true,"timestamp":1}`)
			if err := chromedp.Do(ctx,
				cdpAction(network.ClearBrowserCookies, cdp.Empty{}),
				cdpAction(network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{signal.header: signal.value}}),
				cdpAction(network.SetCookie, network.SetCookieParams{Name: "cookie_consent", Value: consent, URL: serverURL}),
				chromedp.Navigate(serverURL+"/server/privacy"),
				chromedp.WaitVisible("[data-privacy-signal]"),
			); err != nil {
				t.Fatalf("open privacy page with %s: %v", signal.name, err)
			}
			page, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Notice              string `json:"notice"`
				Tracking            bool   `json:"tracking"`
				PreferencesSelected bool   `json:"preferencesSelected"`
				AnalyticsSelected   bool   `json:"analyticsSelected"`
				CCPASelected        bool   `json:"ccpaSelected"`
			}](`(() => ({
				notice: document.querySelector('[data-privacy-signal]')?.textContent.trim() || '',
				tracking: Boolean(document.querySelector('script[src$="/server/tracking.js"]')),
				preferencesSelected: Boolean(document.querySelector('input[name="consent_preferences"]:checked')),
				analyticsSelected: Boolean(document.querySelector('input[name="consent_analytics"]:checked')),
				ccpaSelected: Boolean(document.querySelector('input[name="ccpa_opt_out"]:checked'))
			}))()`))
			if err != nil {
				t.Fatalf("read the %s privacy controls: %v", signal.name, err)
			}
			if !strings.Contains(page.Notice, signal.header+": 1") {
				t.Errorf("%s notice = %q", signal.name, page.Notice)
			}
			if page.Tracking || page.PreferencesSelected || page.AnalyticsSelected {
				t.Errorf("%s left optional behavior enabled: tracking=%t preferences=%t analytics=%t", signal.name, page.Tracking, page.PreferencesSelected, page.AnalyticsSelected)
			}
			if page.CCPASelected != signal.ccpa {
				t.Errorf("%s CCPA opt-out selected = %t, want %t", signal.name, page.CCPASelected, signal.ccpa)
			}

			cookies, err := chromedp.Run(ctx, cdpResultAction(network.GetCookies, network.GetCookiesParams{URLs: []string{serverURL}}))
			if err != nil {
				t.Fatalf("read cookies after %s: %v", signal.name, err)
			}
			for _, cookie := range cookies.Cookies {
				if cookie.Name == "theme" || cookie.Name == "lang" || strings.HasPrefix(cookie.Name, "dict_pref_") {
					t.Errorf("%s set non-essential cookie %q", signal.name, cookie.Name)
				}
			}
		})
	}
}
