//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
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

func TestBrowserLocaleResolutionAndPreferences(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("CHROME_REMOTE_DEBUGGING_ADDRESS"))
	if endpoint == "" {
		t.Fatal("CHROME_REMOTE_DEBUGGING_ADDRESS must point to a headless Chrome DevTools endpoint")
	}
	address := strings.TrimPrefix(strings.TrimPrefix(endpoint, "ws://"), "http://")
	address = strings.TrimPrefix(address, "wss://")
	if host, _, err := net.SplitHostPort(address); err == nil {
		waitForBrowser(t, host, address[strings.LastIndex(address, ":")+1:])
	} else {
		t.Fatalf("invalid Chrome DevTools address %q: %v", endpoint, err)
	}

	catalog, err := dictionary.New()
	if err != nil {
		t.Fatal(err)
	}
	app := &server.Server{
		Catalog: catalog, DICT: catalog, Language: "de",
		Pages: server.PageSettings{PreferencesCookiesEnabled: true},
	}
	app.SetCSRFTokenSecret([]byte(strings.Repeat("k", 32)))
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		_ = http.Serve(listener, app.Handler())
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	serverURL := "http://" + net.JoinHostPort(networkAddress(t), strconv.Itoa(port))

	allocCtx, cancelAllocator := remote.NewAllocator(context.Background(), endpoint)
	t.Cleanup(cancelAllocator)
	ctx, cancelBrowser := chromedp.NewContext(allocCtx)
	t.Cleanup(cancelBrowser)
	ctx, cancelTimeout := context.WithTimeout(ctx, 2*time.Minute)
	t.Cleanup(cancelTimeout)
	registerE2EFailureArtifacts(t, ctx)

	checkDocument := func(target, accept, language, direction string) {
		t.Helper()
		if err := chromedp.Do(ctx, cdpAction(network.ClearBrowserCookies, cdp.Empty{}),
			cdpAction(network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"Accept-Language": accept}}),
			chromedp.Navigate(serverURL+target)); err != nil {
			t.Fatalf("navigate to %s%s: %v", serverURL, target, err)
		}
		var actual struct {
			Language  string `json:"lang"`
			Direction string `json:"dir"`
		}
		actual, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
			Language  string `json:"lang"`
			Direction string `json:"dir"`
		}]("({lang: document.documentElement.lang, dir: document.documentElement.dir})"))
		if err != nil {
			t.Fatalf("read document language for %s: %v", target, err)
		}
		if actual.Language != language || actual.Direction != direction {
			t.Errorf("%s resolved document language = %s/%s, want %s/%s", target, actual.Language, actual.Direction, language, direction)
		}
	}

	checkDocument("/", "", "de", "ltr")
	checkDocument("/", "fr-CA;q=0.9,ar;q=0.8", "fr", "ltr")
	checkDocument("/", "xx-ZZ", "de", "ltr")
	checkDocument("/?lang=ar", "fr", "ar", "rtl")

	if err := chromedp.Do(ctx, cdpAction(network.ClearBrowserCookies, cdp.Empty{}),
		cdpAction(network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"Accept-Language": "fr"}}),
		chromedp.Navigate(serverURL+"/server/preferences")); err != nil {
		t.Fatal(err)
	}
	actualAutomatic, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Value     string `json:"value"`
		Text      string `json:"text"`
		Tag       string `json:"tag"`
		ArabicTag string `json:"arabicTag"`
	}]("(() => { const select = document.querySelector('select[name=\"lang\"]'); return {value: select.value, text: select.options[0].textContent, tag: select.options[0].lang, arabicTag: Array.from(select.options).find(option => option.value === 'ar')?.lang || ''}; })()"))
	if err != nil {
		t.Fatal(err)
	}
	if actualAutomatic.Value != "" || actualAutomatic.Text != "Automatique (Français)" || actualAutomatic.Tag != "fr" || actualAutomatic.ArabicTag != "ar" {
		t.Errorf("automatic language option = %#v", actualAutomatic)
	}

	if err := chromedp.Do(ctx,
		cdpAction(network.ClearBrowserCookies, cdp.Empty{}),
		cdpAction(network.SetCookie, network.SetCookieParams{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":false,"analytics":false,"timestamp":` + strconv.FormatInt(time.Now().Unix(), 10) + `}`), URL: serverURL}),
		chromedp.Navigate(serverURL+"/"),
	); err != nil {
		t.Fatalf("open page without Preferences consent: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { const button = document.querySelector('.theme-toggle-form button'); if (!button) return false; button.click(); return true; })()`)); err != nil {
		t.Fatalf("submit theme change without Preferences consent: %v", err)
	}
	waitCtx, cancelWait := context.WithTimeout(ctx, 15*time.Second)
	_, waitErr := chromedp.Run(waitCtx, chromedp.WaitVisible(".consent-required"))
	cancelWait()
	if waitErr != nil {
		state, stateErr := chromedp.Run(ctx, chromedp.Evaluate[struct {
			Path string `json:"path"`
			Text string `json:"text"`
		}](`({path: location.pathname + location.search, text: document.body.innerText.slice(0, 500)})`))
		t.Fatalf("submit theme change without Preferences consent: %v; page=%#v; inspect=%v", waitErr, state, stateErr)
	}
	blocked, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Notice bool   `json:"notice"`
		Theme  string `json:"theme"`
		Path   string `json:"path"`
	}]("({notice: !!document.querySelector('.consent-required'), theme: document.documentElement.className, path: location.pathname + location.search})"))
	if err != nil || !blocked.Notice || !strings.Contains(blocked.Theme, "theme-dark") || blocked.Path != "/server/preferences?consent_required=1" {
		t.Errorf("unconsented theme change state = %#v, err=%v", blocked, err)
	}

	if _, err := chromedp.Run(ctx, chromedp.Navigate(serverURL+"/server/preferences")); err != nil {
		t.Fatalf("open Preferences consent form: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`input[name="consent_preferences"]`),
		chromedp.Click(`button[name="action"][value="save"]`),
	); err != nil {
		t.Fatalf("submit Preferences consent form: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.WaitVisible(".theme-toggle-form button")); err != nil {
		t.Fatalf("save Preferences consent from the preferences form: %v", err)
	}
	consentCookies, err := chromedp.Run(ctx, cdpResultAction(network.GetCookies, network.GetCookiesParams{URLs: []string{serverURL}}))
	if err != nil {
		t.Fatalf("read saved Preferences consent: %v", err)
	}
	consentEnabled := false
	for _, cookie := range consentCookies.Cookies {
		if cookie.Name != "cookie_consent" {
			continue
		}
		var savedConsent struct {
			Preferences bool `json:"preferences"`
		}
		if decoded, err := url.PathUnescape(cookie.Value); err == nil && json.Unmarshal([]byte(decoded), &savedConsent) == nil {
			consentEnabled = savedConsent.Preferences
		}
	}
	if !consentEnabled {
		t.Fatal("Preferences consent form did not persist Preferences consent in the browser")
	}
	if err := chromedp.Do(ctx, chromedp.Click(".theme-toggle-form button")); err != nil {
		t.Fatalf("submit consented theme change: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var liveTheme string
	for time.Now().Before(deadline) {
		liveTheme, err = chromedp.Run(ctx, chromedp.Evaluate[string]("document.documentElement.className"))
		if err != nil || strings.Contains(liveTheme, "theme-light") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil || !strings.Contains(liveTheme, "theme-light") {
		t.Errorf("consented theme change did not update the page in place: class=%q, err=%v", liveTheme, err)
	}
	themeCookies, err := chromedp.Run(ctx, cdpResultAction(network.GetCookies, network.GetCookiesParams{URLs: []string{serverURL}}))
	if err != nil {
		t.Fatalf("read persisted theme cookie: %v", err)
	}
	persistedTheme := false
	for _, cookie := range themeCookies.Cookies {
		if cookie.Name == "theme" && cookie.Value == "light" {
			persistedTheme = true
		}
	}
	if !persistedTheme {
		t.Error("consented theme change did not persist the theme cookie")
	}

	if err := chromedp.Do(ctx,
		cdpAction(network.SetCookie, network.SetCookieParams{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":` + strconv.FormatInt(time.Now().Unix(), 10) + `}`), URL: serverURL}),
		chromedp.Navigate(serverURL+"/?lang=ar")); err != nil {
		t.Fatal(err)
	}
	cookieResult, err := chromedp.Run(ctx, cdpResultAction(network.GetCookies, network.GetCookiesParams{URLs: []string{serverURL}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range cookieResult.Cookies {
		if cookie.Name == "lang" && cookie.Value == "ar" {
			return
		}
	}
	t.Error("consented ?lang=ar navigation did not persist the language cookie")
}

func cdpAction[P, R any](command cdp.Command[P, R], params P) chromedp.Action[chromedp.Void] {
	return chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		_, err := cdp.Call(ctx, target, command, params)
		return err
	})
}

func cdpResultAction[P, R any](command cdp.Command[P, R], params P) chromedp.Action[R] {
	return func(ctx context.Context, target *chromedp.Target) (R, error) {
		return cdp.Call(ctx, target, command, params)
	}
}

func waitForBrowser(t *testing.T, host, port string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		connection, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), time.Second)
		if err == nil {
			_ = connection.Close()
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("Chrome DevTools endpoint %s:%s did not become ready", host, port)
}

func networkAddress(t *testing.T) string {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		network, ok := address.(*net.IPNet)
		if ok && !network.IP.IsLoopback() && network.IP.To4() != nil {
			return network.IP.String()
		}
	}
	t.Fatal("could not find the test container IPv4 address")
	return ""
}
