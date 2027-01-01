package server

import (
	"encoding/json"
	"log"
	"net/http"
	"time"
)

type remoteAccessEvent struct {
	Event     string `json:"event"`
	Time      string `json:"time"`
	Level     string `json:"level"`
	IP        string `json:"ip"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Status    int    `json:"status"`
	Bytes     int64  `json:"bytes"`
	UserAgent string `json:"user_agent"`
	RequestID string `json:"request_id"`
}

func (s *Server) recordRemoteAccessEvent(request *http.Request, status int, size int64) {
	writer := s.remoteAccessWriterSnapshot()
	if writer == nil || isHealthRequest(request.URL.Path) && status >= http.StatusOK && status < http.StatusMultipleChoices {
		return
	}
	requestID, _ := request.Context().Value(requestIDContextKey{}).(string)
	level := "info"
	if status >= http.StatusInternalServerError {
		level = "error"
	}
	event := remoteAccessEvent{
		Event: "access", Time: time.Now().UTC().Format(time.RFC3339Nano), Level: level,
		IP: requestClientIP(request, s.currentCORSSettings()), Method: request.Method,
		Path: request.URL.Path, Status: status, Bytes: size, UserAgent: request.UserAgent(), RequestID: requestID,
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return
	}
	if _, err := writer.Write(append(encoded, '\n')); err != nil {
		log.Printf("ERROR: write remote access log failed")
	}
}
