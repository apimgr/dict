//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/dictd"
	"github.com/apimgr/dict/src/dictionary"
	"github.com/apimgr/dict/src/server"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

type noJavaScriptDatabase struct{}

func (noJavaScriptDatabase) Name() string        { return "testdb" }
func (noJavaScriptDatabase) Description() string { return "Search test source" }
func (noJavaScriptDatabase) Info() string        { return "Search test source" }
func (noJavaScriptDatabase) Define(_ context.Context, word string) ([]dictd.Definition, error) {
	return []dictd.Definition{{Word: word, Text: "Search result definition"}}, nil
}
func (noJavaScriptDatabase) Match(_ context.Context, strategy, term string) ([]string, error) {
	if strategy != "exact" {
		return nil, nil
	}
	if strings.HasPrefix(term, "word-") {
		return []string{term}, nil
	}
	if term != "all" {
		return nil, nil
	}
	words := make([]string, 251)
	for i := range words {
		words[i] = fmt.Sprintf("word-%03d", i)
	}
	return words, nil
}

type noJavaScriptCatalog struct{}

func (noJavaScriptCatalog) Databases() []dictd.Database {
	return []dictd.Database{noJavaScriptDatabase{}}
}
func (noJavaScriptCatalog) ServerInfo() string { return "Search test catalog" }

func TestSearchResultsPaginationAndEmptyStateWithoutJavaScript(t *testing.T) {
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
	app := &server.Server{Catalog: catalog, DICT: noJavaScriptCatalog{}}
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
	if _, err := chromedp.Run(ctx,
		cdpAction(emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: true}),
	); err != nil {
		t.Fatalf("disable JavaScript: %v", err)
	}

	if _, err := chromedp.Run(ctx, chromedp.Navigate(serverURL+"/search?q=all&database=testdb&strategy=exact&lang=en&page=2&limit=100")); err != nil {
		t.Fatalf("navigate to paginated search results: %v", err)
	}
	results, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Items       int    `json:"items"`
		CurrentTag  string `json:"currentTag"`
		CurrentText string `json:"currentText"`
	}](`(() => ({items: document.querySelectorAll('.result-item').length, currentTag: document.querySelector('.pagination [aria-current="page"]')?.tagName || '', currentText: document.querySelector('.pagination [aria-current="page"]')?.textContent.trim() || ''}))()`))
	if err != nil {
		t.Fatalf("inspect paginated results: %v", err)
	}
	if results.Items != 100 || results.CurrentTag != "A" || results.CurrentText != "2" {
		t.Errorf("no-JavaScript paginated search = %#v", results)
	}
	entryURL, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector('.result-title')?.href || ''`))
	if err != nil {
		t.Fatalf("read search result link: %v", err)
	}
	if entryURL == "" {
		t.Fatal("search result link is missing")
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(entryURL)); err != nil {
		t.Fatalf("open a search result without JavaScript: %v", err)
	}
	entry, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Path       string `json:"path"`
		Database   string `json:"database"`
		Headword   string `json:"headword"`
		Definition string `json:"definition"`
	}](`(() => ({path: location.pathname, database: new URLSearchParams(location.search).get('database') || '', headword: new URLSearchParams(location.search).get('headword') || '', definition: document.querySelector('.result-desc')?.textContent.trim() || ''}))()`))
	if err != nil {
		t.Fatalf("inspect opened search result: %v", err)
	}
	if entry.Path != "/entry" || entry.Database != "testdb" || entry.Headword != "word-100" || entry.Definition != "Search result definition" {
		t.Errorf("no-JavaScript search result entry = %#v", entry)
	}

	if _, err := chromedp.Run(ctx, chromedp.Navigate(serverURL+"/search?q=missing&database=testdb&strategy=exact&lang=en")); err != nil {
		t.Fatalf("navigate to empty search results: %v", err)
	}
	emptyState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Visible bool   `json:"visible"`
		Text    string `json:"text"`
		Link    string `json:"link"`
	}](`(() => { const empty = document.querySelector('.empty-state'); return {visible: !!empty, text: empty?.textContent.trim() || '', link: empty?.querySelector('a')?.getAttribute('href') || ''}; })()`))
	if err != nil {
		t.Fatalf("inspect empty search state: %v", err)
	}
	if !emptyState.Visible || !strings.Contains(emptyState.Text, "missing") || !strings.Contains(emptyState.Link, "/search?q=missing") {
		t.Errorf("no-JavaScript empty search = %#v", emptyState)
	}
}
