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
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

func TestHealthRefreshStartsPausedForReducedMotion(t *testing.T) {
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

	for _, preference := range []struct {
		name       string
		value      string
		wantPaused bool
	}{{name: "no preference", value: "no-preference"}, {name: "reduced motion", value: "reduce", wantPaused: true}} {
		t.Run(preference.name, func(t *testing.T) {
			if err := chromedp.Do(ctx,
				cdpAction(emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-reduced-motion", Value: preference.value}}}),
				chromedp.Navigate(serverURL+"/server/healthz?lang=en"),
			); err != nil {
				t.Fatalf("open health page with %s: %v", preference.name, err)
			}

			state, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				AutoRefreshVisible bool   `json:"autoRefreshVisible"`
				ButtonVisible      bool   `json:"buttonVisible"`
				Pressed            string `json:"pressed"`
				Label              string `json:"label"`
			}](`(() => {
				const autoRefresh = document.querySelector('#health-auto-refresh');
				const button = document.querySelector('[data-health-pause]');
				return {
					autoRefreshVisible: !!autoRefresh && !autoRefresh.hidden,
					buttonVisible: !!button && !button.hidden,
					pressed: button?.getAttribute('aria-pressed') || '',
					label: button?.textContent.trim() || ''
				};
			})()`))
			if err != nil {
				t.Fatalf("inspect health refresh controls: %v", err)
			}
			wantPressed := "false"
			wantLabel := "Pause"
			if preference.wantPaused {
				wantPressed = "true"
				wantLabel = "Resume"
			}
			if !state.AutoRefreshVisible || !state.ButtonVisible || state.Pressed != wantPressed || state.Label != wantLabel {
				t.Errorf("health refresh controls for %s = %#v, want pressed=%q label=%q and both visible", preference.name, state, wantPressed, wantLabel)
			}
		})
	}
}
