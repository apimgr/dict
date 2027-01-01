package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/tor"
)

func TestTorInternalStatusRequiresLoopbackAndOperatorToken(t *testing.T) {
	app := testHandler(t)
	const token = "adm_0123456789abcdefghijklmnopqrstuv"
	app.SetOperatorToken(token, true)
	handler := app.Handler()

	for _, test := range []struct {
		name  string
		peer  string
		token string
		want  int
	}{
		{name: "authorized loopback", peer: "127.0.0.1:40000", token: token, want: http.StatusOK},
		{name: "missing token", peer: "127.0.0.1:40000", want: http.StatusNotFound},
		{name: "remote peer", peer: "203.0.113.10:40000", token: token, want: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/tor/status", nil)
			request.RemoteAddr = test.peer
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.want, response.Body.String())
			}
			if test.want == http.StatusOK {
				var envelope struct {
					OK   bool `json:"ok"`
					Data struct {
						Running bool `json:"running"`
						Vanity  struct {
							State string `json:"state"`
						} `json:"vanity"`
					} `json:"data"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
					t.Fatal(err)
				}
				if !envelope.OK || envelope.Data.Running || envelope.Data.Vanity.State != "idle" {
					t.Fatalf("status envelope = %+v", envelope)
				}
			}
		})
	}
	wrongMethod := httptest.NewRequest(http.MethodPost, "/server/tor/status", nil)
	wrongMethod.RemoteAddr = "127.0.0.1:40000"
	wrongMethod.Header.Set("Authorization", "Bearer "+token)
	wrongMethodResponse := httptest.NewRecorder()
	handler.ServeHTTP(wrongMethodResponse, wrongMethod)
	if wrongMethodResponse.Code != http.StatusNotFound {
		t.Fatalf("wrong method status = %d, want concealed 404", wrongMethodResponse.Code)
	}
}

func TestTorInternalValidateReturnsStructuredErrorsAndIsNotPublished(t *testing.T) {
	app := testHandler(t)
	app.SetOperatorToken("adm_0123456789abcdefghijklmnopqrstuv", true)
	app.SetTorConfiguration(tor.Config{Enabled: true, Binary: "/missing/tor", ConfigDir: "/config", DataDir: "/data"})
	handler := app.Handler()
	request := httptest.NewRequest(http.MethodPost, "/server/tor/validate", strings.NewReader(""))
	request.RemoteAddr = "[::1]:40000"
	request.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"field":"binary"`) || !strings.Contains(response.Body.String(), `"valid":false`) {
		t.Fatalf("validation response = %d %s", response.Code, response.Body.String())
	}
	document := httptest.NewRecorder()
	handler.ServeHTTP(document, httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil))
	if document.Code != http.StatusOK || strings.Contains(document.Body.String(), `"/server/tor/`) {
		t.Fatalf("internal Tor routes appeared in public OpenAPI: %d %s", document.Code, document.Body.String())
	}
}

func TestTorVanityEndpointsValidateAndControlBackgroundSearch(t *testing.T) {
	app := testHandler(t)
	const token = "adm_0123456789abcdefghijklmnopqrstuv"
	app.SetOperatorToken(token, true)
	app.SetTorRuntime(tor.NewRuntime(tor.Config{DataDir: t.TempDir()}))
	handler := app.Handler()
	request := httptest.NewRequest(http.MethodPost, "/server/tor/vanity/start", bytes.NewBufferString(`{"prefix":"ABC","extra":true}`))
	request.RemoteAddr = "127.0.0.1:40000"
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "BAD_REQUEST") {
		t.Fatalf("strict vanity body status = %d, body = %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/server/tor/vanity/start", bytes.NewBufferString(`{"prefix":"zzzzzz","workers":1}`))
	request.RemoteAddr = "127.0.0.1:40000"
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"state":"running"`) {
		t.Fatalf("vanity start status = %d, body = %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/server/tor/vanity/stop", nil)
	request.RemoteAddr = "127.0.0.1:40000"
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"stopped":true`) {
		t.Fatalf("vanity stop status = %d, body = %s", response.Code, response.Body.String())
	}
}
