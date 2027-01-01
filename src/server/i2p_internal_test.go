package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/i2p"
)

func TestI2PRegenerationRequiresLoopbackOperatorAndConfirmation(t *testing.T) {
	app := testHandler(t)
	const token = "adm_0123456789abcdefghijklmnopqrstuv"
	app.SetOperatorToken(token, true)
	app.SetI2PRuntime(i2p.NewRuntime(i2p.Config{Enabled: true}))
	handler := app.Handler()

	request := httptest.NewRequest(http.MethodPost, "/server/i2p/regenerate", strings.NewReader(`{"confirm":true}`))
	request.RemoteAddr = "203.0.113.10:40000"
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("remote regeneration status = %d, want concealed 404", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/server/i2p/regenerate", strings.NewReader(`{"confirm":false}`))
	request.RemoteAddr = "127.0.0.1:40000"
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unconfirmed regeneration status = %d, want 422", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/server/i2p/regenerate", strings.NewReader(`{"confirm":true}`))
	request.RemoteAddr = "127.0.0.1:40000"
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"accepted":true`) {
		t.Fatalf("confirmed regeneration status = %d, body = %s", response.Code, response.Body.String())
	}
}
