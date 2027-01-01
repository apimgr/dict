package server

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/dictionary"
)

func TestURLResolverUsesDualHTTPSListenerPort(t *testing.T) {
	app := &Server{PublicDomains: []string{"dict.example.test"}}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, ListenPort: 8080, HTTPSListenPort: 8443, BaseURL: "/dict"})
	request := httptest.NewRequest(http.MethodGet, "https://dict.example.test/api", nil)
	request.TLS = &tls.ConnectionState{}
	proto, host, port := app.GetURLVars(request)
	if proto != "https" || host != "dict.example.test" || port != "8443" {
		t.Fatalf("URL vars = %q, %q, %q", proto, host, port)
	}
	if got, want := app.BuildURL(request, "/api"), "https://dict.example.test:8443/dict/api"; got != want {
		t.Fatalf("BuildURL() = %q, want %q", got, want)
	}
}

func TestURLResolverUsesTLSOnlyListenerProtocol(t *testing.T) {
	app := &Server{PublicDomains: []string{"dict.example.test"}}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, ListenPort: 8443, TLSOnly: true})
	request := httptest.NewRequest(http.MethodGet, "https://dict.example.test/api", nil)
	request.TLS = &tls.ConnectionState{}
	if got, want := app.BuildURL(request, "/api"), "https://dict.example.test:8443/api"; got != want {
		t.Fatalf("BuildURL() = %q, want %q", got, want)
	}
	if got, ok := app.BuildStartupURL(""); !ok || got != "https://dict.example.test:8443/" {
		t.Fatalf("BuildStartupURL() = %q, %t", got, ok)
	}
}

func TestURLResolverUsesExactRunningTorAddressBeforeProxyResolution(t *testing.T) {
	const onionAddress = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"
	app := &Server{PublicDomains: []string{"dict.example.test"}}
	app.SetCORSSettings(CORSSettings{
		PublicDomains: app.PublicDomains, ListenPort: 8080, HTTPSListenPort: 8443,
		TLSOnly: true, TrustedProxies: []string{"127.0.0.1"},
	})
	app.SetTorHealth(true, true, "healthy", onionAddress, false)
	request := httptest.NewRequest(http.MethodGet, "http://"+onionAddress+"/api", nil)
	request.RemoteAddr = "127.0.0.1:40000"
	request.Header.Set("X-Forwarded-Host", "dict.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Port", "8443")
	proto, host, port := app.GetURLVars(request)
	if proto != "http" || host != onionAddress || port != "" {
		t.Fatalf("Tor URL vars = %q, %q, %q", proto, host, port)
	}
	if got, want := app.BuildURL(request, "/api"), "http://"+onionAddress+"/api"; got != want {
		t.Fatalf("Tor BuildURL() = %q, want %q", got, want)
	}
}

func TestURLResolverTreatsOnionHostAsClearnetWhenTorAddressUnset(t *testing.T) {
	app := &Server{PublicDomains: []string{"dict.example.test"}}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, ListenPort: 8080, TLSOnly: true})
	request := httptest.NewRequest(http.MethodGet, "http://otherabcdefghijklmnopqrstuvwxyz234567abcdefghijklmnop.onion/api", nil)
	proto, host, port := app.GetURLVars(request)
	if proto != "https" || host != "dict.example.test" || port != "8080" {
		t.Fatalf("unconfigured onion URL vars = %q, %q, %q", proto, host, port)
	}
	request.TLS = &tls.ConnectionState{}
	if !app.httpsRequest(request) {
		t.Fatal("an unrelated .onion Host disabled TLS HTTPS detection")
	}
}

func TestURLResolverUsesExactRunningI2PAddress(t *testing.T) {
	const address = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.b32.i2p"
	app := &Server{PublicDomains: []string{"dict.example.test"}}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, ListenPort: 8080, TLSOnly: true})
	app.SetI2PHealth(true, true, "running", address, "sam", false)
	request := httptest.NewRequest(http.MethodGet, "http://"+address+"/search", nil)
	proto, host, port := app.GetURLVars(request)
	if proto != "http" || host != address || port != "" {
		t.Fatalf("I2P URL vars = %q, %q, %q", proto, host, port)
	}
	if got, want := app.BuildURL(request, "/search"), "http://"+address+"/search"; got != want {
		t.Fatalf("I2P BuildURL() = %q, want %q", got, want)
	}
	if got := app.currentI2PAddress(); got != address {
		t.Fatalf("running I2P address = %q, want %q", got, address)
	}
}

func TestCurrentTorAddressRequiresRunningState(t *testing.T) {
	app := &Server{}
	app.SetTorHealth(true, false, "starting", "pending.onion", false)
	if got := app.currentTorAddress(); got != "" {
		t.Fatalf("starting Tor address = %q, want empty", got)
	}
	app.SetTorHealth(true, true, "healthy", "active.onion", false)
	if got := app.currentTorAddress(); got != "active.onion" {
		t.Fatalf("running Tor address = %q, want active.onion", got)
	}
	app.SetTorHealth(true, false, "unavailable", "", false)
	if got := app.currentTorAddress(); got != "" {
		t.Fatalf("stopped Tor address = %q, want empty", got)
	}
}

func TestStartupOverlayAddressesRequireRunningServices(t *testing.T) {
	app := &Server{}
	app.SetTorHealth(true, false, "starting", "pending.onion", false)
	app.SetI2PHealth(true, false, "building", "pending.b32.i2p", "sam", false)
	if torAddress, i2pAddress := app.StartupOverlayAddresses(); torAddress != "" || i2pAddress != "" {
		t.Fatalf("starting overlay addresses = %q, %q", torAddress, i2pAddress)
	}
	app.SetTorHealth(true, true, "healthy", "ACTIVE.ONION", false)
	app.SetI2PHealth(true, true, "running", "ACTIVE.B32.I2P", "sam", false)
	if torAddress, i2pAddress := app.StartupOverlayAddresses(); torAddress != "active.onion" || i2pAddress != "active.b32.i2p" {
		t.Fatalf("running overlay addresses = %q, %q", torAddress, i2pAddress)
	}
}

func TestURLResolverUsesTrustedProxyHostSchemePortAndPrefix(t *testing.T) {
	server := &Server{}
	server.SetCORSSettings(CORSSettings{Policy: "*", TrustedProxies: []string{"10.0.0.2"}, ListenAddress: "10.0.0.1", ListenPort: 8080, BaseURL: "/configured", MinSamples: 1})
	request := httptest.NewRequest("GET", "/api/v1/dictionaries", nil)
	request.RemoteAddr = "10.0.0.2:4321"
	request.Header.Set("X-Forwarded-Host", "dict.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Port", "443")
	request.Header.Set("X-Forwarded-Prefix", "/public")
	proto, host, port := server.GetURLVars(request)
	if proto != "https" || host != "dict.example.test" || port != "" {
		t.Fatalf("URL vars = %q, %q, %q", proto, host, port)
	}
	if got := server.BuildURL(request, "/api/v1/dictionaries"); got != "https://dict.example.test/public/api/v1/dictionaries" {
		t.Fatalf("BuildURL() = %q", got)
	}
}

func TestURLResolverIgnoresUntrustedProxyHeadersAndHostInjection(t *testing.T) {
	server := &Server{PublicDomains: []string{"dict.example.test"}}
	server.SetCORSSettings(CORSSettings{Policy: "*", ListenPort: 8080, BaseURL: "/configured", MinSamples: 1})
	request := httptest.NewRequest("GET", "/", nil)
	request.Host = "attacker.example.test:9123"
	request.Header.Set("X-Forwarded-Host", "proxy-attacker.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	proto, host, port := server.GetURLVars(request)
	if proto != "http" || host != "dict.example.test" || port != "8080" {
		t.Fatalf("untrusted headers changed URL vars: %q, %q, %q", proto, host, port)
	}
	if got := server.BuildURL(request, "/api"); got != "http://dict.example.test:8080/configured/api" {
		t.Fatalf("BuildURL() = %q", got)
	}
}

func TestURLResolverBuildsConfiguredStartupURLAndRejectsBadPrefixes(t *testing.T) {
	server := &Server{}
	server.SetCORSSettings(CORSSettings{Policy: "*", PublicDomains: []string{"https://dict.example.test"}, ListenPort: 443, BaseURL: "/dict", MinSamples: 1})
	if got, ok := server.BuildStartupURL("/api"); !ok || got != "https://dict.example.test/dict/api" {
		t.Fatalf("BuildStartupURL() = %q, %t", got, ok)
	}
	for _, value := range []string{"//evil.example", "/../admin", "/safe?next=evil", `/safe\\admin`} {
		if validBaseURL(value) {
			t.Errorf("validBaseURL(%q) = true", value)
		}
	}
}

func TestWildcardDomainInferenceUsesRegistrableDomainAndLabelBoundary(t *testing.T) {
	server := &Server{PublicDomains: []string{"myapp.com", "www.myapp.com", "api.myapp.com"}}
	server.SetCORSSettings(CORSSettings{PublicDomains: server.PublicDomains, MinSamples: 1})
	if got := server.GetWildcardDomain(); got != "*.myapp.com" {
		t.Fatalf("GetWildcardDomain() = %q", got)
	}
	if !server.isOwnURLHost("preview.myapp.com") {
		t.Fatal("wildcard subdomain was not treated as an own host")
	}
	if server.isOwnURLHost("notmyapp.com") {
		t.Fatal("suffix without a DNS label boundary was treated as an own host")
	}
	if got := inferredWildcardDomain([]string{"a.example.co.uk", "b.example.co.uk"}); got != "*.example.co.uk" {
		t.Fatalf("publicsuffix-aware inference = %q", got)
	}
	if got := inferredWildcardDomain([]string{"a.co.uk", "b.co.uk"}); got != "" {
		t.Fatalf("public suffix inference = %q, want empty", got)
	}
	if got := inferredWildcardDomain([]string{"myapp.com", "other.net"}); got != "" {
		t.Fatalf("conflicting base domains inferred %q", got)
	}
}

func TestWildcardDomainInferenceIncludesLearnedHosts(t *testing.T) {
	server := &Server{PublicDomains: []string{"myapp.com"}}
	server.originMu.Lock()
	server.learnedHosts = map[string]struct{}{"preview.myapp.com": {}}
	server.originMu.Unlock()
	if got := server.GetWildcardDomain(); got != "*.myapp.com" {
		t.Fatalf("GetWildcardDomain() = %q", got)
	}
}

func TestConfiguredBaseURLMountsApplicationRoutes(t *testing.T) {
	catalog, err := dictionary.New()
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Catalog: catalog, DICT: catalog, PublicDomains: []string{"dict.example.test"}}
	server.SetCORSSettings(CORSSettings{Policy: "*", PublicDomains: server.PublicDomains, BaseURL: "/dict", MinSamples: 1})
	handler := server.Handler()
	for _, test := range []struct {
		path string
		want int
	}{{"/dict/", http.StatusOK}, {"/dict/api/v1/dictionaries", http.StatusOK}, {"/", http.StatusNotFound}} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != test.want {
			t.Errorf("GET %s = %d, want %d", test.path, response.Code, test.want)
		}
		if test.path == "/dict/" {
			for _, expected := range []string{`href="/dict/static/common.css`, `href="/dict/search?lang=`, `action="/dict/search"`, `data-base-url="/dict"`} {
				if !strings.Contains(response.Body.String(), expected) {
					t.Errorf("prefixed homepage is missing %q", expected)
				}
			}
		}
	}
	for _, path := range []string{"/dict/static/common.css", "/dict/sw.js", "/dict/server/docs/swagger", "/dict/server/docs/graphql"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Errorf("GET %s = %d", path, response.Code)
		}
		if strings.Contains(path, "/server/docs/") && !strings.Contains(response.Body.String(), `src="/dict/static/`) {
			t.Errorf("%s did not prefix documentation assets", path)
		}
	}
	server.SetCORSSettings(CORSSettings{Policy: "*", BaseURL: "/new", MinSamples: 1})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/new/", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("reloaded base URL GET /new/ = %d", response.Code)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/dict/", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("old base URL GET /dict/ = %d, want 404", response.Code)
	}
}
