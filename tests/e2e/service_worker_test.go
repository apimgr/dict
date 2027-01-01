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
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/dict/src/dictionary"
	"github.com/apimgr/dict/src/server"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/security"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

const previousWorkerScript = `'use strict';
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));
`

func TestOrdinaryTabRemovesPreviousServiceWorkerAndCaches(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("CHROME_REMOTE_DEBUGGING_ADDRESS"))
	if endpoint == "" {
		t.Fatal("CHROME_REMOTE_DEBUGGING_ADDRESS must point to a headless Chrome DevTools endpoint")
	}
	address := strings.TrimPrefix(strings.TrimPrefix(endpoint, "ws://"), "http://")
	address = strings.TrimPrefix(address, "wss://")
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
	servePreviousWorker := atomic.Bool{}
	servePreviousWorker.Store(true)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sw.js":
			if servePreviousWorker.Load() {
				w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				_, _ = w.Write([]byte(previousWorkerScript))
				return
			}
		case "/__e2e/register-old-worker":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<!doctype html><title>Service worker fixture</title>"))
			return
		}
		app.Handler().ServeHTTP(w, r)
	})
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewUnstartedServer(handler)
	httpServer.Listener = listener
	httpServer.StartTLS()
	defer httpServer.Close()
	serverURL := "https://" + net.JoinHostPort(networkAddress(t), strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))

	allocCtx, cancelAllocator := remote.NewAllocator(context.Background(), endpoint)
	t.Cleanup(cancelAllocator)
	ctx, cancelBrowser := chromedp.NewContext(allocCtx)
	t.Cleanup(cancelBrowser)
	registerE2EFailureArtifacts(t, ctx)
	if err := chromedp.Do(ctx, cdpAction(security.SetIgnoreCertificateErrors, security.SetIgnoreCertificateErrorsParams{Ignore: true})); err != nil {
		t.Fatalf("allow test server certificate: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(serverURL+"/__e2e/register-old-worker")); err != nil {
		t.Fatalf("open service worker fixture: %v", err)
	}
	previous, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		WorkerURL string `json:"workerURL"`
		HasCache  bool   `json:"hasCache"`
		Error     string `json:"error"`
		Secure    bool   `json:"secure"`
		Protocol  string `json:"protocol"`
	}]("(async () => { try { const registration = await navigator.serviceWorker.register('/sw.js', {scope: '/'}); await navigator.serviceWorker.ready; await (await caches.open('dict-cache-previous')).put('/previous', new Response('old build')); return {workerURL: registration.active?.scriptURL || '', hasCache: (await caches.keys()).includes('dict-cache-previous'), secure: isSecureContext, protocol: location.protocol}; } catch (error) { return {error: String(error), secure: isSecureContext, protocol: location.protocol}; } })()", chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatalf("install previous service worker: %v", err)
	}
	if previous.WorkerURL == "" || !previous.HasCache {
		t.Fatalf("previous worker fixture did not activate and populate its cache: %#v", previous)
	}

	servePreviousWorker.Store(false)
	if err := chromedp.Do(ctx, chromedp.Navigate(serverURL+"/")); err != nil {
		t.Fatalf("navigate ordinary tab to current build: %v", err)
	}
	var current struct {
		Title             string   `json:"title"`
		DocumentReady     string   `json:"ready"`
		Registrations     int      `json:"registrations"`
		ApplicationCaches []string `json:"applicationCaches"`
		Standalone        bool     `json:"standalone"`
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		current, err = chromedp.Run(ctx, chromedp.Evaluate[struct {
			Title             string   `json:"title"`
			DocumentReady     string   `json:"ready"`
			Registrations     int      `json:"registrations"`
			ApplicationCaches []string `json:"applicationCaches"`
			Standalone        bool     `json:"standalone"`
		}]("(async () => ({title: document.title, ready: document.readyState, registrations: (await navigator.serviceWorker.getRegistrations()).length, applicationCaches: (await caches.keys()).filter(name => name.startsWith('dict-')), standalone: matchMedia('(display-mode: standalone)').matches || navigator.standalone === true}))()", chromedp.EvalAwaitPromise))
		if err != nil {
			t.Fatalf("read current page and worker state: %v", err)
		}
		if current.Registrations == 0 && len(current.ApplicationCaches) == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if current.Standalone || current.DocumentReady != "complete" || current.Title == "" {
		t.Fatalf("ordinary tab did not load the current app page: %#v", current)
	}
	if current.Registrations != 0 || len(current.ApplicationCaches) != 0 {
		t.Fatalf("ordinary tab retained prior worker state: %#v", current)
	}
}

func TestGeneratedThemeCSSUsesNetworkFirstCaching(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("CHROME_REMOTE_DEBUGGING_ADDRESS"))
	if endpoint == "" {
		t.Fatal("CHROME_REMOTE_DEBUGGING_ADDRESS must point to a headless Chrome DevTools endpoint")
	}
	address := strings.TrimPrefix(strings.TrimPrefix(endpoint, "ws://"), "http://")
	address = strings.TrimPrefix(address, "wss://")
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
	var cssRequests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/static/css/runtime.css" && r.URL.Query().Get("network-first-e2e") == "1" {
			cssRequests.Add(1)
		}
		app.Handler().ServeHTTP(w, r)
	})
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewUnstartedServer(handler)
	httpServer.Listener = listener
	httpServer.StartTLS()
	defer httpServer.Close()
	serverURL := "https://" + net.JoinHostPort(networkAddress(t), strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))

	allocCtx, cancelAllocator := remote.NewAllocator(context.Background(), endpoint)
	t.Cleanup(cancelAllocator)
	ctx, cancelBrowser := chromedp.NewContext(allocCtx)
	t.Cleanup(cancelBrowser)
	registerE2EFailureArtifacts(t, ctx)
	if err := chromedp.Do(ctx, cdpAction(security.SetIgnoreCertificateErrors, security.SetIgnoreCertificateErrorsParams{Ignore: true})); err != nil {
		t.Fatalf("allow test server certificate: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(serverURL+"/")); err != nil {
		t.Fatalf("open application page: %v", err)
	}
	result, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Controlled bool  `json:"controlled"`
		Statuses   []int `json:"statuses"`
	}]("(async () => { await navigator.serviceWorker.register('/sw.js', {scope: '/'}); await navigator.serviceWorker.ready; const deadline = Date.now() + 5000; while (!navigator.serviceWorker.controller && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 20)); const controlled = !!navigator.serviceWorker.controller; const url = '/static/css/runtime.css?network-first-e2e=1'; const first = await fetch(url); const second = await fetch(url); return {controlled, statuses: [first.status, second.status]}; })()", chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatalf("fetch generated CSS through service worker: %v", err)
	}
	if !result.Controlled || len(result.Statuses) != 2 || result.Statuses[0] != http.StatusOK || result.Statuses[1] != http.StatusOK {
		t.Fatalf("service worker CSS fetch result = %#v", result)
	}
	if got := cssRequests.Load(); got != 2 {
		t.Fatalf("generated CSS reached the server %d times, want 2 network-first fetches", got)
	}
}

func TestStalledNavigationFallsBackWithinBudget(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("CHROME_REMOTE_DEBUGGING_ADDRESS"))
	if endpoint == "" {
		t.Fatal("CHROME_REMOTE_DEBUGGING_ADDRESS must point to a headless Chrome DevTools endpoint")
	}
	address := strings.TrimPrefix(strings.TrimPrefix(endpoint, "ws://"), "http://")
	address = strings.TrimPrefix(address, "wss://")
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
	started := make(chan struct{})
	release := make(chan struct{})
	var requestStarted atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/__e2e/stalled-navigation", func(w http.ResponseWriter, r *http.Request) {
		if requestStarted.CompareAndSwap(false, true) {
			close(started)
		}
		select {
		case <-release:
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	})
	mux.Handle("/", app.Handler())
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewUnstartedServer(mux)
	httpServer.Listener = listener
	httpServer.StartTLS()
	defer httpServer.Close()
	defer close(release)
	serverURL := "https://" + net.JoinHostPort(networkAddress(t), strconv.Itoa(httpServer.Listener.Addr().(*net.TCPAddr).Port))

	allocCtx, cancelAllocator := remote.NewAllocator(context.Background(), endpoint)
	t.Cleanup(cancelAllocator)
	ctx, cancelBrowser := chromedp.NewContext(allocCtx)
	t.Cleanup(cancelBrowser)
	registerE2EFailureArtifacts(t, ctx)
	if err := chromedp.Do(ctx,
		cdpAction(security.SetIgnoreCertificateErrors, security.SetIgnoreCertificateErrorsParams{Ignore: true}),
		cdpAction(network.Enable, network.EnableParams{}),
		chromedp.Navigate(serverURL+"/?lang=en"),
	); err != nil {
		t.Fatalf("open application page: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(async () => {
	  const existing = await navigator.serviceWorker.getRegistrations();
	  await Promise.all(existing.map(registration => registration.unregister()));
	  const registration = await navigator.serviceWorker.register('/sw.js', {scope: '/', updateViaCache: 'none'});
	  await navigator.serviceWorker.ready;
	  const deadline = Date.now() + 5000;
	  while (!navigator.serviceWorker.controller && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 20));
	  if (!navigator.serviceWorker.controller) throw new Error('service worker did not control the page');
	  return true;
	})()`, chromedp.EvalAwaitPromise)); err != nil {
		t.Fatalf("install current service worker: %v", err)
	}

	stalledURL := "/__e2e/stalled-navigation?e2e-timeout=1"
	startedAt := time.Now()
	navigationCtx, cancelNavigation := context.WithTimeout(ctx, 10*time.Second)
	_, err = chromedp.Run(navigationCtx, chromedp.Navigate(serverURL+stalledURL))
	cancelNavigation()
	if err != nil {
		t.Fatalf("stalled navigation did not receive its fallback response: %v", err)
	}
	elapsed := time.Since(startedAt)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("navigation did not reach the deliberately stalled handler")
	}
	if elapsed > 9*time.Second {
		t.Fatalf("stalled navigation fallback took %s, exceeding the 8-second worker budget and browser scheduling allowance", elapsed)
	}
	state, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Online      bool   `json:"online"`
		Fallback    bool   `json:"fallback"`
		Heading     string `json:"heading"`
		Message     string `json:"message"`
		ColorScheme string `json:"colorScheme"`
		BackHref    string `json:"backHref"`
		BackLabel   string `json:"backLabel"`
		RetryHref   string `json:"retryHref"`
		RetryLabel  string `json:"retryLabel"`
	}](`(() => {
	  const links = Array.from(document.querySelectorAll('main[data-offline-fallback] a'));
	  return {
	    online: navigator.onLine,
	    fallback: !!document.querySelector('[data-offline-fallback]'),
	    heading: document.querySelector('main h1')?.textContent || '',
	    message: document.querySelector('main p')?.textContent || '',
	    colorScheme: document.querySelector('meta[name="color-scheme"]')?.content || '',
	    backHref: links[0]?.getAttribute('href') || '',
	    backLabel: links[0]?.textContent || '',
	    retryHref: links[1]?.getAttribute('href') || '',
	    retryLabel: links[1]?.textContent || ''
	  };
	})()`))
	if err != nil {
		t.Fatalf("read stalled-navigation fallback: %v", err)
	}
	if !state.Online || !state.Fallback || state.Heading != "This page could not be loaded" ||
		!strings.Contains(strings.ToLower(state.Message), "site did not respond") || state.ColorScheme != "dark light" ||
		state.BackHref != stalledURL || state.BackLabel == "" || state.RetryHref != stalledURL || state.RetryLabel != "Retry this page" {
		t.Fatalf("stalled-navigation fallback does not meet the online recovery contract: %#v", state)
	}
}

func TestOfflineFallbackRecoversWhenNetworkReturns(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("CHROME_REMOTE_DEBUGGING_ADDRESS"))
	if endpoint == "" {
		t.Fatal("CHROME_REMOTE_DEBUGGING_ADDRESS must point to a headless Chrome DevTools endpoint")
	}
	address := strings.TrimPrefix(strings.TrimPrefix(endpoint, "ws://"), "http://")
	address = strings.TrimPrefix(address, "wss://")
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
	var rootRequests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			rootRequests.Add(1)
		}
		app.Handler().ServeHTTP(w, r)
	})
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewUnstartedServer(handler)
	httpServer.Listener = listener
	httpServer.StartTLS()
	defer httpServer.Close()
	serverURL := "https://" + net.JoinHostPort(networkAddress(t), strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))

	allocCtx, cancelAllocator := remote.NewAllocator(context.Background(), endpoint)
	t.Cleanup(cancelAllocator)
	ctx, cancelBrowser := chromedp.NewContext(allocCtx)
	t.Cleanup(cancelBrowser)
	registerE2EFailureArtifacts(t, ctx)
	if err := chromedp.Do(ctx,
		cdpAction(security.SetIgnoreCertificateErrors, security.SetIgnoreCertificateErrorsParams{Ignore: true}),
		cdpAction(network.Enable, network.EnableParams{}),
	); err != nil {
		t.Fatalf("configure browser network: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(serverURL+"/")); err != nil {
		t.Fatalf("open application page: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[string](`(async () => {
	  const existing = await navigator.serviceWorker.getRegistrations();
	  await Promise.all(existing.map(registration => registration.unregister()));
	  const registration = await navigator.serviceWorker.register('/sw.js', {scope: '/', updateViaCache: 'none'});
	  await navigator.serviceWorker.ready;
	  const deadline = Date.now() + 5000;
	  while (!navigator.serviceWorker.controller && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 20));
	  if (!navigator.serviceWorker.controller) throw new Error('service worker did not control the page');
	  return registration.scope;
	})()`, chromedp.EvalAwaitPromise)); err != nil {
		t.Fatalf("install current service worker: %v", err)
	}
	if err := chromedp.Do(ctx,
		cdpAction(network.EmulateNetworkConditionsByRule, network.EmulateNetworkConditionsByRuleParams{
			MatchedNetworkConditions: []*network.Conditions{{Offline: true, DownloadThroughput: -1, UploadThroughput: -1}},
		}),
		cdpAction(network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: true, DownloadThroughput: -1, UploadThroughput: -1}),
	); err != nil {
		t.Fatalf("disable browser network: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(serverURL+"/?e2e-network-recovery=1")); err != nil {
		t.Fatalf("open uncached page while offline: %v", err)
	}
	fallback, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Heading      string `json:"heading"`
		Offline      bool   `json:"offline"`
		HasTimer     bool   `json:"hasTimer"`
		HasAppScript bool   `json:"hasAppScript"`
		ScriptLoaded bool   `json:"scriptLoaded"`
	}](`(() => ({
	  heading: document.querySelector('h1')?.textContent || '',
	  offline: navigator.onLine === false,
	  hasTimer: !!document.querySelector('meta[http-equiv="refresh"]'),
	  hasAppScript: !!document.querySelector('script[src*="/static/app.js"]'),
	  scriptLoaded: performance.getEntriesByType('resource').some(resource => resource.name.includes('/static/app.js'))
	}))()`))
	if err != nil {
		t.Fatalf("read offline fallback: %v", err)
	}
	if fallback.Heading == "" || !fallback.Offline || fallback.HasTimer || !fallback.HasAppScript || !fallback.ScriptLoaded {
		t.Fatalf("offline fallback does not meet recovery contract: %#v", fallback)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { window.addEventListener('online', () => sessionStorage.setItem('dict-e2e-online-event', '1'), {once:true}); return true; })()`)); err != nil {
		t.Fatalf("observe browser network restoration event: %v", err)
	}
	time.Sleep(10 * time.Second)
	if err := chromedp.Do(ctx,
		cdpAction(network.EmulateNetworkConditionsByRule, network.EmulateNetworkConditionsByRuleParams{}),
		cdpAction(network.OverrideNetworkState, network.OverrideNetworkStateParams{DownloadThroughput: -1, UploadThroughput: -1}),
	); err != nil {
		t.Fatalf("restore browser network: %v", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		page, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
			Title    string `json:"title"`
			Fallback bool   `json:"fallback"`
		}](`(async () => ({
		  title: document.title,
		  fallback: !!document.querySelector('[data-offline-fallback]')
		}))()`))
		if err != nil {
			t.Fatalf("read recovered page: %v", err)
		}
		if page.Title != "" && !page.Fallback {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	state, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Online   bool   `json:"online"`
		Fallback bool   `json:"fallback"`
		SawEvent bool   `json:"sawEvent"`
		Title    string `json:"title"`
	}](`(() => ({
	  online: navigator.onLine,
	  fallback: !!document.querySelector('[data-offline-fallback]'),
	  sawEvent: sessionStorage.getItem('dict-e2e-online-event') === '1',
	  title: document.title
	}))()`))
	if err != nil {
		t.Fatalf("page did not recover automatically after network restoration: %v", err)
	}
	if state.Online && state.SawEvent && !state.Fallback && state.Title != "" {
		return
	}
	t.Fatalf("page did not recover automatically after network restoration: %#v", state)
}

func TestClientWatchdogRetriesOnceThenShowsTranslatedRecovery(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("CHROME_REMOTE_DEBUGGING_ADDRESS"))
	if endpoint == "" {
		t.Fatal("CHROME_REMOTE_DEBUGGING_ADDRESS must point to a headless Chrome DevTools endpoint")
	}
	address := strings.TrimPrefix(strings.TrimPrefix(endpoint, "ws://"), "http://")
	address = strings.TrimPrefix(address, "wss://")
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
	var rootRequests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			rootRequests.Add(1)
		}
		app.Handler().ServeHTTP(w, r)
	})
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewUnstartedServer(handler)
	httpServer.Listener = listener
	httpServer.StartTLS()
	defer httpServer.Close()
	serverURL := "https://" + net.JoinHostPort(networkAddress(t), strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))

	allocCtx, cancelAllocator := remote.NewAllocator(context.Background(), endpoint)
	t.Cleanup(cancelAllocator)
	ctx, cancelBrowser := chromedp.NewContext(allocCtx)
	t.Cleanup(cancelBrowser)
	registerE2EFailureArtifacts(t, ctx)
	if err := chromedp.Do(ctx, cdpAction(security.SetIgnoreCertificateErrors, security.SetIgnoreCertificateErrorsParams{Ignore: true})); err != nil {
		t.Fatalf("allow test server certificate: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(serverURL+"/")); err != nil {
		t.Fatalf("open application page: %v", err)
	}

	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool]("(async () => { await caches.open('dict-watchdog-e2e').then(cache => cache.put('/watchdog', new Response('stale'))); return true; })()", chromedp.EvalAwaitPromise)); err != nil {
		t.Fatalf("create stale application cache: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool]("(() => { window.recoverStalledPage(); return true; })()")); err != nil {
		t.Fatalf("start first watchdog recovery: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	var first struct {
		Flag          string   `json:"flag"`
		Stored        string   `json:"stored"`
		CacheNames    []string `json:"cacheNames"`
		Registrations int      `json:"registrations"`
		RecoveryReady bool     `json:"recoveryReady"`
	}
	for time.Now().Before(deadline) {
		first, err = chromedp.Run(ctx, chromedp.Evaluate[struct {
			Flag          string   `json:"flag"`
			Stored        string   `json:"stored"`
			CacheNames    []string `json:"cacheNames"`
			Registrations int      `json:"registrations"`
			RecoveryReady bool     `json:"recoveryReady"`
		}]("(async () => ({flag: sessionStorage.getItem('dict_recovered'), stored: sessionStorage.getItem('dict_recovery_strings'), cacheNames: await caches.keys(), registrations: (await navigator.serviceWorker.getRegistrations()).length, recoveryReady: typeof window.recoverStalledPage === 'function'}))()", chromedp.EvalAwaitPromise))
		if err != nil {
			if rootRequests.Load() > 1 {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			t.Fatalf("read first watchdog recovery: %v", err)
		}
		noApplicationCaches := true
		for _, name := range first.CacheNames {
			noApplicationCaches = noApplicationCaches && !strings.HasPrefix(name, "dict-")
		}
		if first.Flag == "1" && first.Stored != "" && noApplicationCaches && first.Registrations == 0 && first.RecoveryReady && rootRequests.Load() > 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if first.Flag != "1" || first.Stored == "" || rootRequests.Load() < 2 {
		t.Fatalf("watchdog did not record its one recovery attempt and reload: %#v", first)
	}
	for _, name := range first.CacheNames {
		if strings.HasPrefix(name, "dict-") {
			t.Fatalf("watchdog retained application cache %q", name)
		}
	}
	if first.Registrations != 0 {
		t.Fatalf("watchdog retained %d service worker registrations", first.Registrations)
	}

	if _, err := chromedp.Run(ctx, chromedp.Navigate(serverURL+"/")); err != nil {
		t.Fatalf("wait for the recovered page to finish loading: %v", err)
	}
	second, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Title   string `json:"title"`
		Heading string `json:"heading"`
		Message string `json:"message"`
		Reload  string `json:"reload"`
		Main    int    `json:"main"`
	}]("(() => { sessionStorage.setItem('dict_recovery_strings', JSON.stringify({title: 'عنوان الاستعادة', heading: 'تعذر استعادة الصفحة', message: 'أعد تحميل الصفحة.', reload: 'إعادة التحميل'})); window.recoverStalledPage(); return {title: document.title, heading: document.querySelector('main h1')?.textContent || '', message: document.querySelector('main p')?.textContent || '', reload: document.querySelector('main a')?.textContent || '', main: document.querySelectorAll('body > main').length}; })()"))
	if err != nil {
		t.Fatalf("run second watchdog recovery: %v", err)
	}
	if second.Title != "عنوان الاستعادة" || second.Heading != "تعذر استعادة الصفحة" || second.Message != "أعد تحميل الصفحة." || second.Reload != "إعادة التحميل" || second.Main != 1 {
		t.Fatalf("watchdog did not render its stored translated recovery panel: %#v", second)
	}
	storageFailure, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Title    string `json:"title"`
		Heading  string `json:"heading"`
		Message  string `json:"message"`
		Reload   string `json:"reload"`
		Main     int    `json:"main"`
		Expected struct {
			Title   string `json:"title"`
			Heading string `json:"heading"`
			Message string `json:"message"`
			Reload  string `json:"reload"`
		} `json:"expected"`
	}](`(() => {
		const expected = {
			title: document.querySelector('meta[name="offline-title"]')?.content || '',
			heading: document.querySelector('meta[name="offline-heading"]')?.content || '',
			message: document.querySelector('meta[name="offline-message"]')?.content || '',
			reload: document.querySelector('meta[name="offline-back"]')?.content || ''
		};
		Object.defineProperty(window, 'sessionStorage', {
			configurable: true,
			get() { throw new DOMException('Storage is unavailable', 'SecurityError'); }
		});
		window.recoverStalledPage();
		return {
			title: document.title,
			heading: document.querySelector('main h1')?.textContent || '',
			message: document.querySelector('main p')?.textContent || '',
			reload: document.querySelector('main a')?.textContent || '',
			main: document.querySelectorAll('body > main').length,
			expected
		};
	})()`))
	if err != nil {
		t.Fatalf("render watchdog recovery when session storage is unavailable: %v", err)
	}
	if storageFailure.Title != storageFailure.Expected.Title || storageFailure.Heading != storageFailure.Expected.Heading || storageFailure.Message != storageFailure.Expected.Message || storageFailure.Reload != storageFailure.Expected.Reload || storageFailure.Main != 1 {
		t.Fatalf("watchdog did not render its fallback when session storage is unavailable: %#v", storageFailure)
	}
}

func TestPreviousBuildWorkerUpdatesAfterAcceptance(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("CHROME_REMOTE_DEBUGGING_ADDRESS"))
	if endpoint == "" {
		t.Fatal("CHROME_REMOTE_DEBUGGING_ADDRESS must point to a headless Chrome DevTools endpoint")
	}
	address := strings.TrimPrefix(strings.TrimPrefix(endpoint, "ws://"), "http://")
	address = strings.TrimPrefix(address, "wss://")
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
	servePreviousWorker := atomic.Bool{}
	servePreviousWorker.Store(true)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sw.js" && servePreviousWorker.Load() {
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write([]byte(previousWorkerScript))
			return
		}
		app.Handler().ServeHTTP(w, r)
	})
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewUnstartedServer(handler)
	httpServer.Listener = listener
	httpServer.StartTLS()
	defer httpServer.Close()
	serverURL := "https://" + net.JoinHostPort(networkAddress(t), strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))

	allocCtx, cancelAllocator := remote.NewAllocator(context.Background(), endpoint)
	t.Cleanup(cancelAllocator)
	ctx, cancelBrowser := chromedp.NewContext(allocCtx)
	t.Cleanup(cancelBrowser)
	registerE2EFailureArtifacts(t, ctx)
	if err := chromedp.Do(ctx,
		cdpAction(security.SetIgnoreCertificateErrors, security.SetIgnoreCertificateErrorsParams{Ignore: true}),
		cdpAction(network.Enable, network.EnableParams{}),
		cdpAction(page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: "Object.defineProperty(Navigator.prototype, 'standalone', {configurable: true, value: true});"}),
		chromedp.Navigate(serverURL+"/"),
	); err != nil {
		t.Fatalf("open installed app with previous worker: %v", err)
	}
	installed, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(async () => {
	  const registration = await navigator.serviceWorker.ready;
	  await (await caches.open('dict-cache-previous')).put('/previous', new Response('old build'));
	  const deadline = Date.now() + 5000;
	  while (!navigator.serviceWorker.controller && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 20));
	  return Boolean(registration.active && navigator.serviceWorker.controller && navigator.standalone === true);
	})()`, chromedp.EvalAwaitPromise))
	if err != nil || !installed {
		t.Fatalf("previous worker did not control installed app: installed=%t err=%v", installed, err)
	}

	servePreviousWorker.Store(false)
	waiting, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(async () => {
	  const registration = await navigator.serviceWorker.getRegistration('/');
	  await registration.update();
	  const deadline = Date.now() + 15000;
	  while (!registration.waiting && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 50));
	  return Boolean(registration.waiting);
	})()`, chromedp.EvalAwaitPromise))
	if err != nil || !waiting {
		t.Fatalf("current worker did not reach the waiting state: waiting=%t err=%v", waiting, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		banner, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`Boolean(document.querySelector('[data-update-banner] button.btn-primary'))`))
		if err != nil {
			t.Fatalf("read service worker update prompt: %v", err)
		}
		if banner {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	shown, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`Boolean(document.querySelector('[data-update-banner] button.btn-primary'))`))
	if err != nil || !shown {
		t.Fatalf("installed app did not show the waiting worker prompt: shown=%t err=%v", shown, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { document.querySelector('[data-update-banner] button.btn-primary').click(); return true; })()`)); err != nil {
		t.Fatalf("accept service worker update: %v", err)
	}

	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		pageState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
			Title             string   `json:"title"`
			Ready             string   `json:"ready"`
			AppScript         string   `json:"appScript"`
			NavigationType    string   `json:"navigationType"`
			ApplicationCaches []string `json:"applicationCaches"`
		}](`(async () => ({
		  title: document.title,
		  ready: document.readyState,
		  appScript: new URL(document.querySelector('script[src*="/static/app.js"]')?.src || location.href).searchParams.get('v') || '',
		  navigationType: performance.getEntriesByType('navigation')[0]?.type || '',
		  applicationCaches: (await caches.keys()).filter(name => name.startsWith('dict-cache-'))
		}))()`, chromedp.EvalAwaitPromise))
		if err != nil {
			t.Fatalf("read updated application state: %v", err)
		}
		if pageState.Ready == "complete" && pageState.Title != "" && pageState.NavigationType == "reload" && len(pageState.ApplicationCaches) == 1 && strings.HasPrefix(pageState.ApplicationCaches[0], "dict-cache-") && pageState.ApplicationCaches[0] != "dict-cache-previous" && pageState.AppScript != "" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("accepted update did not reload onto the current app build with only its cache")
}
