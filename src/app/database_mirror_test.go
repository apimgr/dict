package app

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

func TestDatabaseOptionsFromSettingsIncludesRemoteMirrorAndPool(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	settings := config.Values{
		"db": map[string]any{
			"driver": "postgres", "url": "postgres://db.example/dict", "host": "db.example",
			"port": 5544, "name": "dictionary", "user": "dict-user", "password": "db-password", "token": "libsql-token",
			"pool":  map[string]any{"max_open": 17, "max_idle": 4, "max_lifetime": "7m", "max_idle_time": "45s"},
			"cache": map[string]any{"path": "mirror/cache.db", "sync_interval": "12s", "max_age": "9m"},
			"tls":   map[string]any{"mode": "verify-full", "ca": "/private/ca.pem", "cert": "/private/client.pem", "key": "/private/client-key.pem"},
		},
		"security": map[string]any{"encryption_key": key},
	}
	options, err := databaseOptionsFromSettings(settings, "/srv/dict/db", "dict", databaseCallbacks{})
	if err != nil {
		t.Fatal(err)
	}
	if options.Driver != "postgres" || options.URL != "postgres://db.example/dict" || options.Host != "db.example" || options.Port != 5544 {
		t.Fatalf("remote connection options = %#v", options)
	}
	if options.Name != "dictionary" || options.Username != "dict-user" || options.Password != "db-password" || options.Token != "libsql-token" {
		t.Fatalf("remote credentials/options were not mapped: %#v", options)
	}
	if options.SSLMode != "verify-full" || options.SSLCA != "/private/ca.pem" || options.SSLCert != "/private/client.pem" || options.SSLKey != "/private/client-key.pem" {
		t.Fatalf("remote TLS options = %#v", options)
	}
	if options.MaxOpen != 17 || options.MaxIdle != 4 || options.MaxLifetime != 7*time.Minute || options.MaxIdleTime != 45*time.Second {
		t.Fatalf("pool options = %#v", options)
	}
	if options.MirrorPath != "/srv/dict/db/db.cache.db" || options.MirrorSyncInterval != 30*time.Second || options.MirrorMaxAge != time.Hour || options.MirrorCipher == nil {
		t.Fatalf("mirror options = %#v", options)
	}
}

func TestDatabaseOptionsForSQLiteDoNotRequireMirrorCipher(t *testing.T) {
	options, err := databaseOptionsFromSettings(config.Values{"db.driver": "sqlite3"}, "/srv/dict/db", "dict", databaseCallbacks{})
	if err != nil {
		t.Fatal(err)
	}
	if options.Driver != "sqlite" || options.MirrorCipher != nil {
		t.Fatalf("SQLite options = %#v", options)
	}
}

func TestDatabaseMirrorCipherUsesVersionedAuthenticatedEncoding(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cipher, err := newDatabaseSecretCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := cipher.Encrypt(context.Background(), "private value")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "enc:v1:") {
		t.Fatalf("ciphertext prefix = %q", encoded)
	}
	decoded, err := cipher.Decrypt(context.Background(), encoded)
	if err != nil || decoded != "private value" {
		t.Fatalf("decrypt = %q, %v", decoded, err)
	}
	if _, err := cipher.Decrypt(context.Background(), "enc:v1:invalid"); err == nil {
		t.Fatal("invalid ciphertext was accepted")
	}
}

func TestDatabaseMirrorCallbacksDeliverAuditEventsInOrder(t *testing.T) {
	events := newDatabaseMirrorEvents()
	callbacks := events.callbacks()
	callbacks.degraded(context.DeadlineExceeded)
	callbacks.conflict(database.MirrorConflict{Table: "app_secrets", RowKey: "installation_secret", BaseUpdatedAt: "local", RemoteUpdatedAt: "remote"})
	recovery := database.MirrorRecoveryResult{Applied: 3, AlreadyApplied: 2, Conflicts: 1}
	callbacks.recovered(recovery)
	degradedAt := time.Now().UTC().Add(-time.Minute)
	queued := events.takeAll()
	if len(queued) != 3 {
		t.Fatalf("queued events = %d, want 3", len(queued))
	}
	first := queued[0]
	first.at = degradedAt
	if first.kind != "degraded" {
		t.Fatalf("first event kind = %q", first.kind)
	}
	conflict := queued[1]
	if conflict.kind != "conflict" || conflict.conflict.Table != "app_secrets" {
		t.Fatalf("conflict event = %#v", conflict)
	}
	recovered := queued[2]
	if recovered.kind != "recovered" || recovered.recovery != recovery {
		t.Fatalf("recovery event = %#v", recovered)
	}
}

func TestDatabaseMirrorCallbacksQueueMoreThanSixtyFourConflicts(t *testing.T) {
	const conflictCount = 130
	events := newDatabaseMirrorEvents()
	callbacks := events.callbacks()
	done := make(chan struct{})
	go func() {
		for index := 0; index < conflictCount; index++ {
			callbacks.conflict(database.MirrorConflict{Table: "entries", RowKey: fmt.Sprintf("row-%d", index)})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("conflict callbacks blocked before the dispatcher started")
	}
	select {
	case <-events.wake:
	default:
		t.Fatal("queued conflicts did not signal the dispatcher")
	}
	queued := events.takeAll()
	if len(queued) != conflictCount {
		t.Fatalf("queued conflicts = %d, want %d", len(queued), conflictCount)
	}
	for index, event := range queued {
		if event.kind != "conflict" || event.conflict.RowKey != fmt.Sprintf("row-%d", index) {
			t.Fatalf("queued event %d = %#v", index, event)
		}
	}
}
