package dictionary

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/apimgr/dict/src/data"
)

func TestDecodeIndexNumber(t *testing.T) {
	value, err := ParseIndexOffset("LL2")
	if err != nil {
		t.Fatal(err)
	}
	if value != 45814 {
		t.Fatalf("decoded index offset = %d, want 45814", value)
	}
	if _, err := ParseIndexOffset("bad!"); err == nil {
		t.Fatal("invalid index value was accepted")
	}
}

func TestMatchingStrategiesAndDefinitionBounds(t *testing.T) {
	db := &dictionary{entries: []indexEntry{
		{word: "apple", offset: 0, size: 5},
		{word: "application", offset: 5, size: 11},
		{word: "Robert", offset: 16, size: 6},
		{word: "Rupert", offset: 22, size: 6},
	}, content: []byte("appleapplicationRobertRupert")}
	db.once.Do(func() {})
	for _, query := range []struct{ strategy, value, expected string }{
		{"exact", "APPLE", "apple"},
		{"prefix", "app", "apple"},
		{"substring", "plic", "application"},
		{"suffix", "ation", "application"},
		{"re", `^app`, "apple"},
		{"soundex", "Rupert", "Robert"},
		{"lev", "appl", "apple"},
	} {
		matches, err := db.Match(context.Background(), query.strategy, query.value)
		if err != nil {
			t.Errorf("Match(%s): %v", query.strategy, err)
			continue
		}
		if len(matches) == 0 || matches[0] != query.expected {
			t.Errorf("Match(%s, %q) = %v", query.strategy, query.value, matches)
		}
	}
	definitions, err := db.Define(context.Background(), "APPLE")
	if err != nil || len(definitions) != 1 || definitions[0].Text != "apple" {
		t.Fatalf("Define = %#v, %v", definitions, err)
	}
	if _, err := db.Match(context.Background(), "re", "["); err == nil {
		t.Fatal("invalid regular expression was accepted")
	}
	if _, err := db.Define(context.Background(), "Robert"); err != nil {
		t.Fatalf("valid definition lookup failed: %v", err)
	}
	db.entries[0].offset = len(db.content) + 1
	if _, err := db.Define(context.Background(), "apple"); err == nil {
		t.Fatal("out-of-bounds definition was accepted")
	}
}

func TestEmbeddedCatalogLoadsUnchangedSource(t *testing.T) {
	catalog, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if got := len(catalog.Sources()); got != 322 {
		t.Fatalf("source count = %d, want 322", got)
	}
	var db *dictionary
	for _, candidate := range catalog.dbs {
		if candidate.Name() == "eng-fra" {
			db = candidate
			break
		}
	}
	if db == nil {
		t.Fatal("eng-fra source is missing")
	}
	if err := db.load(context.Background()); err != nil {
		t.Fatalf("load eng-fra: %v", err)
	}
	if len(db.entries) == 0 || len(db.content) == 0 {
		t.Fatal("embedded dictionary data is empty")
	}
	first := db.entries[0]
	definitions, err := db.Define(context.Background(), first.word)
	if err != nil {
		t.Fatal(err)
	}
	if len(definitions) == 0 || definitions[0].Text == "" {
		t.Fatalf("no text returned for indexed headword %q", first.word)
	}
	filename, archive, ok := catalog.Archive("eng-fra")
	if !ok || filename != "eng-fra-0.1.6.src.tar.xz" || len(archive) == 0 {
		t.Fatal("original FreeDict source archive is unavailable")
	}
}

func TestRemoteSourceURLsAreAvailable(t *testing.T) {
	catalog, err := New()
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	first := catalog.Sources()[0]
	probe, err := http.NewRequestWithContext(context.Background(), http.MethodHead, first.Origin, nil)
	if err != nil {
		t.Fatalf("invalid source URL %q: %v", first.Origin, err)
	}
	probeResponse, err := client.Do(probe)
	if err != nil {
		message := fmt.Sprintf("SKIP: network unavailable while checking embedded source URLs (%s at %s): %v", first.Key, first.Origin, err)
		_, _ = fmt.Fprintln(os.Stderr, message)
		t.Skip(message)
	}
	probeStatus := probeResponse.StatusCode
	_ = probeResponse.Body.Close()
	if probeStatus == http.StatusNotFound || probeStatus == http.StatusGone {
		t.Fatalf("source %s URL is gone: %s returned HTTP %d", first.Key, first.Origin, probeStatus)
	}
	for _, source := range catalog.Sources() {
		source := source
		t.Run(source.Key, func(t *testing.T) {
			t.Parallel()
			request, err := http.NewRequestWithContext(context.Background(), http.MethodHead, source.Origin, nil)
			if err != nil {
				t.Fatalf("invalid source URL %q: %v", source.Origin, err)
			}
			request.Header.Set("User-Agent", "dict-source-url-check/1")
			response, requestErr := client.Do(request)
			if requestErr != nil {
				t.Fatalf("check source %s at %s: %v", source.Key, source.Origin, requestErr)
			}
			status := response.StatusCode
			_ = response.Body.Close()
			if status == http.StatusNotFound || status == http.StatusGone {
				t.Fatalf("source %s URL is gone: %s returned HTTP %d", source.Key, source.Origin, status)
			}
			if status >= http.StatusBadRequest {
				request, err = http.NewRequestWithContext(context.Background(), http.MethodGet, source.Origin, nil)
				if err != nil {
					t.Fatalf("invalid source URL %q: %v", source.Origin, err)
				}
				request.Header.Set("Range", "bytes=0-15")
				request.Header.Set("User-Agent", "dict-source-url-check/1")
				response, requestErr = client.Do(request)
				if requestErr != nil {
					t.Fatalf("check source %s at %s with ranged GET: %v", source.Key, source.Origin, requestErr)
				}
				status = response.StatusCode
				_, _ = io.CopyN(io.Discard, response.Body, 16)
				_ = response.Body.Close()
			}
			if status == http.StatusNotFound || status == http.StatusGone {
				t.Fatalf("source %s URL is gone: %s returned HTTP %d", source.Key, source.Origin, status)
			}
		})
	}
}

func TestEveryEmbeddedDictionaryIndexAndDataLoads(t *testing.T) {
	catalog, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, db := range catalog.dbs {
		t.Run(db.Name(), func(t *testing.T) {
			for _, artifact := range []struct{ path, expected string }{
				{db.source.Data, db.source.Checksums.DataSHA512},
				{db.source.Index, db.source.Checksums.IndexSHA512},
				{db.source.SourceArchive, db.source.Checksums.SourceArchiveSHA512},
			} {
				contents, err := data.Files.ReadFile(artifact.path)
				if err != nil {
					t.Fatalf("read embedded file %s: %v", artifact.path, err)
				}
				digest := sha512.Sum512(contents)
				if hex.EncodeToString(digest[:]) != artifact.expected {
					t.Errorf("SHA-512 mismatch for %s", artifact.path)
				}
			}
			if err := db.load(context.Background()); err != nil {
				t.Fatalf("load embedded index/data: %v", err)
			}
			if len(db.entries) == 0 || len(db.content) == 0 {
				t.Fatal("embedded dictionary index or data is empty")
			}
		})
	}
}
