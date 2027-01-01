//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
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

func TestBrowserPreferenceConsentControls(t *testing.T) {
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
			ConsentShowUntilAcknowledged: true,
			ConsentShowPreferences:       true,
			PreferencesCookiesEnabled:    true,
			AnalyticsCookiesEnabled:      true,
			DataSold:                     true,
		},
	}
	app.SetCSRFTokenSecret([]byte(strings.Repeat("p", 32)))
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

	if err := chromedp.Do(ctx,
		cdpAction(network.Enable, network.EnableParams{}),
		cdpAction(network.ClearBrowserCookies, cdp.Empty{}),
		cdpAction(network.SetBlockedURLs, network.SetBlockedURLsParams{URLPatterns: []*network.BlockPattern{{URLPattern: "*://*:*/*app.js*", Block: true}}}),
	); err != nil {
		t.Fatalf("configure the no-JavaScript browser: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(serverURL+"/")); err != nil {
		t.Fatalf("navigate to the no-JavaScript consent page: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.WaitVisible("#cookie-consent")); err != nil {
		t.Fatalf("wait for the no-JavaScript consent banner: %v", err)
	}
	banner, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Buttons int    `json:"buttons"`
		Link    string `json:"link"`
	}](`(() => ({
		buttons: document.querySelectorAll('#cookie-consent form[action$="/server/consent"] button[type="submit"]').length,
		link: document.querySelector('[data-js-cookie-preferences]')?.getAttribute('href') || ''
	}))()`))
	if err != nil || banner.Buttons != 2 || !strings.Contains(banner.Link, "/server/privacy#cookie-preferences") {
		t.Fatalf("first-visit consent controls = %#v, err=%v", banner, err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click("#cookie-consent form.cookie-button-form button[type=submit]"),
		chromedp.WaitNotPresent("#cookie-consent"),
	); err != nil {
		t.Fatalf("submit the no-JavaScript decline form: %v", err)
	}
	consent, err := readPreferenceTestCookie(ctx, serverURL, "cookie_consent")
	if err != nil {
		t.Fatal(err)
	}
	var declined struct {
		Essential   bool `json:"essential"`
		Preferences bool `json:"preferences"`
		Analytics   bool `json:"analytics"`
	}
	decoded, err := url.PathUnescape(consent)
	if err != nil || json.Unmarshal([]byte(decoded), &declined) != nil || !declined.Essential || declined.Preferences || declined.Analytics {
		t.Fatalf("no-JavaScript decline consent = %q, decoded=%q, err=%v", consent, decoded, err)
	}

	if err := chromedp.Do(ctx,
		cdpAction(network.ClearBrowserCookies, cdp.Empty{}),
		cdpAction(network.SetBlockedURLs, network.SetBlockedURLsParams{}),
		chromedp.Navigate(serverURL+"/server/preferences"),
		chromedp.WaitVisible(`input[name="consent_preferences"]`),
	); err != nil {
		t.Fatalf("open browser preference controls: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`input[name="consent_preferences"]`),
		chromedp.Click(`input[name="consent_analytics"]`),
		chromedp.Click(`button[name="action"][value="save"]`),
		chromedp.WaitVisible(".theme-toggle-form button"),
	); err != nil {
		t.Fatalf("save granular consent preferences: %v", err)
	}
	consent, err = readPreferenceTestCookie(ctx, serverURL, "cookie_consent")
	if err != nil {
		t.Fatal(err)
	}
	var accepted struct {
		Preferences bool `json:"preferences"`
		Analytics   bool `json:"analytics"`
	}
	decoded, err = url.PathUnescape(consent)
	if err != nil || json.Unmarshal([]byte(decoded), &accepted) != nil || !accepted.Preferences || !accepted.Analytics {
		t.Fatalf("saved consent preferences = %q, decoded=%q, err=%v", consent, decoded, err)
	}

	if err := chromedp.Do(ctx,
		chromedp.Navigate(serverURL+"/server/privacy"),
		chromedp.WaitVisible(`form[action="/server/ccpa"] input[name="ccpa_opt_out"]`),
		chromedp.Click(`form[action="/server/ccpa"] input[name="ccpa_opt_out"]`),
		chromedp.Click(`form[action="/server/ccpa"] button[type="submit"]`),
		chromedp.WaitVisible(`form[action="/server/ccpa"] input[name="ccpa_opt_out"]:checked`),
	); err != nil {
		t.Fatalf("save CCPA opt-out control: %v", err)
	}
	ccpa, err := waitPreferenceTestCookie(ctx, serverURL, "ccpa_opt_out")
	if err != nil || ccpa != "true" {
		t.Fatalf("CCPA opt-out cookie = %q, err=%v", ccpa, err)
	}
}

func readPreferenceTestCookie(ctx context.Context, serverURL, name string) (string, error) {
	cookies, err := chromedp.Run(ctx, cdpResultAction(network.GetCookies, network.GetCookiesParams{URLs: []string{serverURL}}))
	if err != nil {
		return "", err
	}
	for _, cookie := range cookies.Cookies {
		if cookie.Name == name {
			return cookie.Value, nil
		}
	}
	return "", fmt.Errorf("cookie %s was not set", name)
}

func waitPreferenceTestCookie(ctx context.Context, serverURL, name string) (string, error) {
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		value, err := readPreferenceTestCookie(waitCtx, serverURL, name)
		if err == nil {
			return value, nil
		}
		select {
		case <-waitCtx.Done():
			return "", waitCtx.Err()
		case <-ticker.C:
		}
	}
}
