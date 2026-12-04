package dictionary

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"testing"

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
