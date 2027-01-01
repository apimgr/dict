package server

import (
	"errors"
	"io"
	"testing"
)

func TestInitializeReportKeyClearsPartialRandomBytesOnError(t *testing.T) {
	key := [32]byte{1}
	wantErr := errors.New("random source failed")
	err := initializeReportKey(&key, func(buffer []byte) (int, error) {
		buffer[0] = 9
		return 1, wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("initializeReportKey() error = %v; want %v", err, wantErr)
	}
	if key != ([32]byte{}) {
		t.Fatalf("partial random key was retained: %x", key)
	}
}

func TestInitializeReportKeyRejectsShortRead(t *testing.T) {
	key := [32]byte{}
	err := initializeReportKey(&key, func(buffer []byte) (int, error) {
		buffer[0] = 9
		return 1, nil
	})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("initializeReportKey() error = %v; want unexpected EOF", err)
	}
	if key != ([32]byte{}) {
		t.Fatalf("short random key was retained: %x", key)
	}
}
