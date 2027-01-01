package dictionary

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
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
	if got := len(catalog.Sources()); got != 328 {
		t.Fatalf("source count = %d, want 328", got)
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
	filename, mediaType, archive, ok := catalog.Archive("eng-fra")
	if !ok || filename != "eng-fra-0.1.6.src.tar.xz" || mediaType != "application/x-xz" || len(archive) == 0 {
		t.Fatal("original FreeDict source archive is unavailable")
	}
}

func TestApertiumLexiconLookupAndArchive(t *testing.T) {
	catalog, err := New()
	if err != nil {
		t.Fatal(err)
	}
	db, ok := catalog.Source("apertium-eng-70255f5324992ed14922a3cc6d194581cd9145e6")
	if !ok || db.Format != "apertium-dix" || db.License != "GPL-3.0-or-later" {
		t.Fatalf("Apertium source metadata = %#v, found %t", db, ok)
	}
	var lexicon *dictionary
	for _, candidate := range catalog.dbs {
		if candidate.source.Key == db.Key {
			lexicon = candidate
			break
		}
	}
	if lexicon == nil {
		t.Fatal("Apertium dictionary is missing")
	}
	for _, artifact := range []struct {
		path, expected string
	}{
		{db.Data, "753f359289f5823d091bcaa667736fe9d3ee41a0cfa743f94433a07c1b0b0d9cfbcda1c0deadd1489247575a3734132a5fc85d76243c725dadbbd550673111dd"},
		{db.SourceArchive, "abdee34a2d280852837dfa21d0af881b5db0c8dd24821caa37daba0ba1b1c317164bb59b4eae63444545a7427357f90c61fcf3e213f7cbcae07f7a6955a44cd7"},
	} {
		contents, err := data.Files.ReadFile(artifact.path)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha512.Sum512(contents)
		if hex.EncodeToString(digest[:]) != artifact.expected {
			t.Fatalf("Apertium source hash mismatch for %s", artifact.path)
		}
	}
	definitions, err := lexicon.Define(context.Background(), "book")
	if err != nil || len(definitions) == 0 || !strings.Contains(definitions[0].Text, "Lemma: book") {
		t.Fatalf("Apertium definition = %#v, %v", definitions, err)
	}
	filename, mediaType, archive, ok := catalog.Archive(db.Key)
	if !ok || filename != "apertium-eng-70255f5324992ed14922a3cc6d194581cd9145e6.tar.gz" || mediaType != "application/gzip" || len(archive) == 0 {
		t.Fatalf("Apertium source archive = %q %q (%d bytes), found %t", filename, mediaType, len(archive), ok)
	}
}

func TestApertiumPortugueseLexiconLookupAndArchive(t *testing.T) {
	catalog, err := New()
	if err != nil {
		t.Fatal(err)
	}
	db, ok := catalog.Source("apertium-por-ef7d280f1e16b4ec5727418d04e2f9f9a3e71620")
	if !ok || db.Format != "apertium-dix" || db.License != "GPL-3.0-only" || len(db.Languages) != 1 || db.Languages[0] != "pt" {
		t.Fatalf("Apertium Portuguese source metadata = %#v, found %t", db, ok)
	}
	var lexicon *dictionary
	for _, candidate := range catalog.dbs {
		if candidate.source.Key == db.Key {
			lexicon = candidate
			break
		}
	}
	if lexicon == nil {
		t.Fatal("Apertium Portuguese dictionary is missing")
	}
	for _, artifact := range []struct {
		path, expected string
	}{
		{db.Data, "39f75dcfda7aa4a8cc26e28efe6020e5fd1904df23a38f4809222c19c6effb9d63c3cc81a1887eaf6544559003a810e600bfb34658f7de2d04728187ad750dc9"},
		{db.SourceArchive, "e2af7b76acee64d80504d21657ae245bf442160a893085ab457f70eee0e3eeade6e8455d4bd62e2ad3ee4d5a9d20e63947851e08957976abeda5bbe83c9ea11c"},
	} {
		contents, err := data.Files.ReadFile(artifact.path)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha512.Sum512(contents)
		if hex.EncodeToString(digest[:]) != artifact.expected {
			t.Fatalf("Apertium Portuguese source hash mismatch for %s", artifact.path)
		}
	}
	definitions, err := lexicon.Define(context.Background(), "casa")
	if err != nil || len(definitions) == 0 || !strings.Contains(definitions[0].Text, "Lemma: casa") {
		t.Fatalf("Apertium Portuguese definition = %#v, %v", definitions, err)
	}
	filename, mediaType, archive, ok := catalog.Archive(db.Key)
	if !ok || filename != "apertium-por-ef7d280f1e16b4ec5727418d04e2f9f9a3e71620.tar.gz" || mediaType != "application/gzip" || len(archive) == 0 {
		t.Fatalf("Apertium Portuguese archive = %q %q (%d bytes), found %t", filename, mediaType, len(archive), ok)
	}
}

func TestApertiumFrenchLexiconLookupAndArchive(t *testing.T) {
	catalog, err := New()
	if err != nil {
		t.Fatal(err)
	}
	db, ok := catalog.Source("apertium-fra-90591e9234ccb95e6087f169eac2a793d2ff19d3")
	if !ok || db.Format != "apertium-dix" || db.License != "GPL-3.0-only" || len(db.Languages) != 1 || db.Languages[0] != "fr" {
		t.Fatalf("Apertium French source metadata = %#v, found %t", db, ok)
	}
	var lexicon *dictionary
	for _, candidate := range catalog.dbs {
		if candidate.source.Key == db.Key {
			lexicon = candidate
			break
		}
	}
	if lexicon == nil {
		t.Fatal("Apertium French dictionary is missing")
	}
	for _, artifact := range []struct {
		path, expected string
	}{
		{db.Data, "adfe732acafb0bce246e0980e35142bc27b6d6a5d794b39e942d0d7b4f763dc5764ef3ad0e39d9277665e79e8d64366e997bfc8b55a3e8e779eb9d61ad6985b8"},
		{db.SourceArchive, "eaeb46fe190449b9c1e903baad0f7b4f653ef37af9366fafff03d7bf4b320e1ae9e07627481efb10909f86e83caa52fc7347094647463d8a0a04984b67cf3455"},
	} {
		contents, err := data.Files.ReadFile(artifact.path)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha512.Sum512(contents)
		if hex.EncodeToString(digest[:]) != artifact.expected {
			t.Fatalf("Apertium French source hash mismatch for %s", artifact.path)
		}
	}
	definitions, err := lexicon.Define(context.Background(), "bonjour")
	if err != nil || len(definitions) == 0 || !strings.Contains(definitions[0].Text, "Lemma: bonjour") {
		t.Fatalf("Apertium French definition = %#v, %v", definitions, err)
	}
	filename, mediaType, archive, ok := catalog.Archive(db.Key)
	if !ok || filename != "apertium-fra-90591e9234ccb95e6087f169eac2a793d2ff19d3.tar.gz" || mediaType != "application/gzip" || len(archive) == 0 {
		t.Fatalf("Apertium French archive = %q %q (%d bytes), found %t", filename, mediaType, len(archive), ok)
	}
}

func TestApertiumArabicLexiconLookupAndArchive(t *testing.T) {
	catalog, err := New()
	if err != nil {
		t.Fatal(err)
	}
	db, ok := catalog.Source("apertium-ara-e60e50b7dbf59668290c4e63ae3ccb5a374e544c")
	if !ok || db.Format != "apertium-dix" || db.License != "GPL-3.0-only" || len(db.Languages) != 1 || db.Languages[0] != "ar" {
		t.Fatalf("Apertium Arabic source metadata = %#v, found %t", db, ok)
	}
	var lexicon *dictionary
	for _, candidate := range catalog.dbs {
		if candidate.source.Key == db.Key {
			lexicon = candidate
			break
		}
	}
	if lexicon == nil {
		t.Fatal("Apertium Arabic dictionary is missing")
	}
	for _, artifact := range []struct {
		path, expected string
	}{
		{db.Data, "4b23d2b44b6458b6c7653d5fe6305a9996e3b8dd34b736a47a2112e975e0de91882fc0ea9ea4741d47aced9c40968636e7854bff59ca6ec3ae2872adc2807f11"},
		{db.SourceArchive, "f3fac7a0d72b0ac96c49ba49e24c521a14bee27c78f3ba7e524d52dad079ff00408b6cf376c604d1dd2caa50f88522b2dec6a57e29094115ce60f4d28e8b11f3"},
	} {
		contents, err := data.Files.ReadFile(artifact.path)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha512.Sum512(contents)
		if hex.EncodeToString(digest[:]) != artifact.expected {
			t.Fatalf("Apertium Arabic source hash mismatch for %s", artifact.path)
		}
	}
	definitions, err := lexicon.Define(context.Background(), "كتاب")
	if err != nil || len(definitions) == 0 || !strings.Contains(definitions[0].Text, "Lemma: كتاب") {
		t.Fatalf("Apertium Arabic definition = %#v, %v", definitions, err)
	}
	filename, mediaType, archive, ok := catalog.Archive(db.Key)
	if !ok || filename != "apertium-ara-e60e50b7dbf59668290c4e63ae3ccb5a374e544c.tar.gz" || mediaType != "application/gzip" || len(archive) == 0 {
		t.Fatalf("Apertium Arabic archive = %q %q (%d bytes), found %t", filename, mediaType, len(archive), ok)
	}
}

func TestApertiumSpanishLexiconLookupAndArchive(t *testing.T) {
	catalog, err := New()
	if err != nil {
		t.Fatal(err)
	}
	db, ok := catalog.Source("apertium-spa-510bbadf2054b9afea324a59850f9d7d813d9de9")
	if !ok || db.Format != "apertium-dix" || db.License != "GPL-2.0-or-later" || len(db.Languages) != 1 || db.Languages[0] != "es" {
		t.Fatalf("Apertium Spanish source metadata = %#v, found %t", db, ok)
	}
	var lexicon *dictionary
	for _, candidate := range catalog.dbs {
		if candidate.source.Key == db.Key {
			lexicon = candidate
			break
		}
	}
	if lexicon == nil {
		t.Fatal("Apertium Spanish dictionary is missing")
	}
	for _, artifact := range []struct {
		path, expected string
	}{
		{db.Data, "535091d228a5bb9ed82aa9c79a8653b2b12040d33ff3729dc7ccd9c5c75cb4319768362dabaca5e4f9ecc37138366be079c93158a34a3b2058c3efc84fe60975"},
		{db.SourceArchive, "a12b658c813d022174aa3106c4b07d054f20c3bc8aaafbec6db3d8898e220fc20efcd86ec62eb956065279e3afcdbe74097c9e2400dbdae7771435915d865eef"},
	} {
		contents, err := data.Files.ReadFile(artifact.path)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha512.Sum512(contents)
		if hex.EncodeToString(digest[:]) != artifact.expected {
			t.Fatalf("Apertium Spanish source hash mismatch for %s", artifact.path)
		}
	}
	definitions, err := lexicon.Define(context.Background(), "casa")
	if err != nil || len(definitions) == 0 || !strings.Contains(definitions[0].Text, "Lemma: casa") {
		t.Fatalf("Apertium Spanish definition = %#v, %v", definitions, err)
	}
	filename, mediaType, archive, ok := catalog.Archive(db.Key)
	if !ok || filename != "apertium-spa-510bbadf2054b9afea324a59850f9d7d813d9de9.tar.gz" || mediaType != "application/gzip" || len(archive) == 0 {
		t.Fatalf("Apertium Spanish archive = %q %q (%d bytes), found %t", filename, mediaType, len(archive), ok)
	}
}

func TestOpenEnglishWordNetLookupAndArchive(t *testing.T) {
	catalog, err := New()
	if err != nil {
		t.Fatal(err)
	}
	source, ok := catalog.Source("oewn-en-2026-31eff7383c1e4e23e795047ee6ffa5299cc21155")
	if !ok || source.Format != "oewn-yaml" || source.License != "CC-BY-4.0; Princeton WordNet 3.1 notice" {
		t.Fatalf("Open English WordNet source metadata = %#v, found %t", source, ok)
	}
	var wordnet *dictionary
	for _, candidate := range catalog.dbs {
		if candidate.source.Key == source.Key {
			wordnet = candidate
			break
		}
	}
	if wordnet == nil {
		t.Fatal("Open English WordNet dictionary is missing")
	}
	definitions, err := wordnet.Define(context.Background(), "dog")
	hasDomesticatedDefinition := false
	for _, definition := range definitions {
		if strings.Contains(definition.Text, "domesticated by man") {
			hasDomesticatedDefinition = true
			break
		}
	}
	if err != nil || !hasDomesticatedDefinition {
		t.Fatalf("Open English WordNet definition = %#v, %v", definitions, err)
	}

	definitions, err = wordnet.Define(context.Background(), "abstemious")
	if err != nil || len(definitions) == 0 || !strings.Contains(definitions[0].Text, "source: John Galsworthy") {
		t.Fatalf("Open English WordNet sourced example = %#v, %v", definitions, err)
	}
	filename, mediaType, archive, ok := catalog.Archive(source.Key)
	if !ok || filename != "english-wordnet-31eff7383c1e4e23e795047ee6ffa5299cc21155.tar.gz" || mediaType != "application/gzip" || len(archive) != 10653828 {
		t.Fatalf("Open English WordNet archive = %q %q (%d bytes), found %t", filename, mediaType, len(archive), ok)
	}
	digest := sha512.Sum512(archive)
	if got := hex.EncodeToString(digest[:]); got != "c409e4ede9b3d6eb72195d0bfe9c207eba0962c9a048090c9aa465ac7f5c62185bd0a50b249ce9a7240f406ce59ea5848b5ce7e940ae6466530c04dfef13c9c1" {
		t.Fatalf("Open English WordNet archive SHA-512 = %s", got)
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

func TestEveryEmbeddedSourceLoads(t *testing.T) {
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
				if artifact.path == "" {
					continue
				}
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
				t.Fatalf("load embedded source: %v", err)
			}
			if len(db.entries) == 0 || len(db.content) == 0 {
				t.Fatal("embedded source has no searchable entries or definitions")
			}
		})
	}
}
