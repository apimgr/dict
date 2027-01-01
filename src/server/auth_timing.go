package server

import (
	"bytes"
	"net/http"
	"time"
)

const authResponseTimeFloor = 100 * time.Millisecond

type delayedAuthResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newDelayedAuthResponse() *delayedAuthResponse {
	return &delayedAuthResponse{header: make(http.Header)}
}

func (response *delayedAuthResponse) Header() http.Header {
	return response.header
}

func (response *delayedAuthResponse) WriteHeader(status int) {
	if response.status == 0 {
		response.status = status
	}
}

func (response *delayedAuthResponse) Write(body []byte) (int, error) {
	if response.status == 0 {
		response.status = http.StatusOK
	}
	return response.body.Write(body)
}

func authResponseTimingFloor(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		response := newDelayedAuthResponse()
		next(response, r)
		if remaining := authResponseTimeFloor - time.Since(started); remaining > 0 {
			time.Sleep(remaining)
		}
		for key, values := range response.header {
			w.Header().Del(key)
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		if response.status != 0 {
			w.WriteHeader(response.status)
		}
		_, _ = w.Write(response.body.Bytes())
	}
}
