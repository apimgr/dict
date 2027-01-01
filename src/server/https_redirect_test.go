package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPSRedirectHandlerRedirectsOwnHostAndPreservesRequest(t *testing.T) {
	app := &Server{PublicDomains: []string{"dict.example.test"}}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, ListenPort: 8080})
	handler := app.HTTPSRedirectHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), 8443)
	request := httptest.NewRequest(http.MethodPost, "http://dict.example.test/path?q=two", nil)
	request.RemoteAddr = "192.0.2.10:40000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d, want 308", response.Code)
	}
	if got, want := response.Header().Get("Location"), "https://dict.example.test:8443/path?q=two"; got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}
}

func TestHTTPSRedirectHandlerRejectsUntrustedHostAndUsesConfiguredHost(t *testing.T) {
	app := &Server{PublicDomains: []string{"dict.example.test"}}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, ListenPort: 8080})
	handler := app.HTTPSRedirectHandler(http.NotFoundHandler(), 443)
	request := httptest.NewRequest(http.MethodGet, "http://attacker.example/path", nil)
	request.RemoteAddr = "192.0.2.10:40000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got, want := response.Header().Get("Location"), "https://dict.example.test/path"; got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}
}

func TestHTTPSRedirectHandlerServesBypassRequestsOverHTTP(t *testing.T) {
	app := &Server{PublicDomains: []string{"dict.example.test"}}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, ListenPort: 8080})
	app.SetTorHealth(true, true, "healthy", "abc.onion", false)
	handler := app.HTTPSRedirectHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), 8443)
	tests := []struct {
		name       string
		remoteAddr string
		host       string
		path       string
		want       int
	}{
		{name: "loopback", remoteAddr: "127.0.0.1:40000", host: "dict.example.test", path: "/health", want: http.StatusNoContent},
		{name: "ACME challenge", remoteAddr: "192.0.2.10:40000", host: "dict.example.test", path: "/.well-known/acme-challenge/token", want: http.StatusNoContent},
		{name: "Tor", remoteAddr: "192.0.2.10:40000", host: "abc.onion", path: "/", want: http.StatusNoContent},
		{name: "unconfigured I2P host", remoteAddr: "192.0.2.10:40000", host: "abc.b32.i2p", path: "/", want: http.StatusPermanentRedirect},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+test.path, nil)
			request.RemoteAddr = test.remoteAddr
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d", response.Code, test.want)
			}
		})
	}
}
