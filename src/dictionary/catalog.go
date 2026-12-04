// Package dictionary adapts the embedded FreeDict dictd files to the server.
package dictionary

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/apimgr/dict/src/data"
	"github.com/apimgr/dict/src/dictd"
)

const maxResults = 1000
const maxScannedEntries = 500000

// Source describes one independently licensed upstream dictionary.
type Source struct {
	Key           string    `json:"key"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	Languages     []string  `json:"languages"`
	ContentTypes  []string  `json:"content_types"`
	Publisher     string    `json:"publisher"`
	Attribution   string    `json:"attribution"`
	Version       string    `json:"version"`
	License       string    `json:"license"`
	LicenseURL    string    `json:"license_url"`
	Origin        string    `json:"origin"`
	Retrieved     string    `json:"retrieved"`
	Modifications string    `json:"modifications"`
	Index         string    `json:"index"`
	Data          string    `json:"data"`
	SourceArchive string    `json:"source_archive"`
	Checksums     Checksums `json:"checksums"`
}

// Checksums identify the exact embedded source files using SHA-512.
type Checksums struct {
	DataSHA512          string `json:"data_sha512"`
	IndexSHA512         string `json:"index_sha512"`
	SourceArchiveSHA512 string `json:"source_archive_sha512"`
}

type indexEntry struct {
	word   string
	offset int
	size   int
}

type dictionary struct {
	source  Source
	once    sync.Once
	entries []indexEntry
	content []byte
	err     error
}

// Catalog is an immutable collection of embedded dictionaries.
type Catalog struct {
	sources []Source
	dbs     []*dictionary
}

// New loads source metadata and verifies the corresponding embedded paths.
func New() (*Catalog, error) {
	contents, err := data.Files.ReadFile("freedict/catalog.json")
	if err != nil {
		return nil, fmt.Errorf("read embedded FreeDict catalog: %w", err)
	}
	var sources []Source
	if err := json.Unmarshal(contents, &sources); err != nil {
		return nil, fmt.Errorf("parse embedded FreeDict catalog: %w", err)
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].Name < sources[j].Name })
	catalog := &Catalog{sources: sources, dbs: make([]*dictionary, 0, len(sources))}
	seen := make(map[string]bool, len(sources))
	for _, source := range sources {
		if source.Key == "" || source.Name == "" || source.License == "" || source.Publisher == "" || source.Attribution == "" ||
			source.Modifications != "none" || source.Checksums.DataSHA512 == "" ||
			source.Checksums.IndexSHA512 == "" || source.Checksums.SourceArchiveSHA512 == "" ||
			seen[source.Name] {
			return nil, fmt.Errorf("invalid or duplicate FreeDict source %q", source.Name)
		}
		seen[source.Name] = true
		for _, path := range []string{source.Index, source.Data, source.SourceArchive} {
			if _, err := data.Files.Open(path); err != nil {
				return nil, fmt.Errorf("source %s refers to missing embedded file %s: %w", source.Key, path, err)
			}
		}
		catalog.dbs = append(catalog.dbs, &dictionary{source: source})
	}
	return catalog, nil
}

// Databases returns the stable source order used by DICT clients.
func (c *Catalog) Databases() []dictd.Database {
	result := make([]dictd.Database, len(c.dbs))
	for i := range c.dbs {
		result[i] = c.dbs[i]
	}
	return result
}

// ServerInfo returns stable, machine-independent server details for DICT clients.
func (c *Catalog) ServerInfo() string {
	return "dict: self-hosted offline dictionary server\nHTTP about page: /server/about\nRFC 2229 DICT listener: TCP"
}

// Sources returns metadata records in stable database order.
func (c *Catalog) Sources() []Source {
	result := make([]Source, len(c.sources))
	copy(result, c.sources)
	return result
}

// Source finds one source by its stable key or DICT database name.
func (c *Catalog) Source(name string) (Source, bool) {
	for _, source := range c.sources {
		if strings.EqualFold(source.Key, name) || strings.EqualFold(source.Name, name) {
			return source, true
		}
	}
	return Source{}, false
}

// Archive returns the original upstream source archive without modification.
func (c *Catalog) Archive(name string) (string, []byte, bool) {
	source, ok := c.Source(name)
	if !ok {
		return "", nil, false
	}
	contents, err := data.Files.ReadFile(source.SourceArchive)
	if err != nil {
		return "", nil, false
	}
	return source.SourceArchive[strings.LastIndex(source.SourceArchive, "/")+1:], contents, true
}

func (d *dictionary) Name() string        { return d.source.Name }
func (d *dictionary) Description() string { return d.source.Description }
func (d *dictionary) Info() string {
	return strings.Join([]string{
		d.source.Description,
		"Source: " + d.source.Publisher,
		"Attribution: " + d.source.Attribution,
		"Edition: " + d.source.Version,
		"Languages: " + strings.Join(d.source.Languages, ", "),
		"License: " + d.source.License + " (" + d.source.LicenseURL + ")",
		"Original source archive: " + d.source.SourceArchive,
		"Modifications: " + d.source.Modifications,
	}, "\n")
}

func (d *dictionary) Define(ctx context.Context, word string) ([]dictd.Definition, error) {
	if err := d.load(ctx); err != nil {
		return nil, err
	}
	key := strings.ToLower(word)
	start := sort.Search(len(d.entries), func(i int) bool { return strings.ToLower(d.entries[i].word) >= key })
	results := make([]dictd.Definition, 0, 2)
	for i := start; i < len(d.entries) && strings.EqualFold(d.entries[i].word, word); i++ {
		entry := d.entries[i]
		if entry.offset < 0 || entry.size < 0 || entry.offset > len(d.content) || entry.size > len(d.content)-entry.offset {
			return nil, errors.New("FreeDict index entry is outside data bounds")
		}
		results = append(results, dictd.Definition{Word: entry.word, Text: string(d.content[entry.offset : entry.offset+entry.size])})
	}
	return results, nil
}

func (d *dictionary) Match(ctx context.Context, strategy, pattern string) ([]string, error) {
	if err := d.load(ctx); err != nil {
		return nil, err
	}
	var expression *regexp.Regexp
	if strategy == "re" {
		if len(pattern) > 1024 {
			return nil, errors.New("regular expression is too long")
		}
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return nil, err
		}
		expression = compiled
	}
	results := make([]string, 0)
	needle := strings.ToLower(pattern)
	for scanned, entry := range d.entries {
		if scanned >= maxScannedEntries {
			break
		}
		if scanned%2048 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if len(results) >= maxResults {
			break
		}
		word := strings.ToLower(entry.word)
		matched := false
		switch strategy {
		case "exact":
			matched = strings.EqualFold(entry.word, pattern)
		case "prefix":
			matched = strings.HasPrefix(word, needle)
		case "substring":
			matched = strings.Contains(word, needle)
		case "suffix":
			matched = strings.HasSuffix(word, needle)
		case "re":
			matched = expression.MatchString(entry.word)
		case "soundex":
			matched = soundex(entry.word) == soundex(pattern)
		case "lev":
			matched = len([]rune(needle)) <= 32 && len([]rune(word)) <= 64 && levenshteinWithin([]rune(word), []rune(needle), 2)
		}
		if matched {
			results = append(results, entry.word)
		}
	}
	return results, nil
}

func (d *dictionary) load(ctx context.Context) error {
	d.once.Do(func() {
		indexFile, err := data.Files.Open(d.source.Index)
		if err != nil {
			d.err = err
			return
		}
		defer func() { _ = indexFile.Close() }()
		indexBytes, err := io.ReadAll(io.LimitReader(indexFile, 64<<20))
		if err != nil {
			d.err = err
			return
		}
		for _, line := range strings.Split(string(indexBytes), "\n") {
			if err := ctx.Err(); err != nil {
				d.err = err
				return
			}
			fields := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
			if len(fields) < 3 || fields[0] == "" {
				continue
			}
			offset, offsetErr := decodeIndexNumber(fields[1])
			size, sizeErr := decodeIndexNumber(fields[2])
			if offsetErr != nil || sizeErr != nil {
				d.err = errors.New("invalid FreeDict index number")
				return
			}
			d.entries = append(d.entries, indexEntry{word: fields[0], offset: offset, size: size})
		}
		file, err := data.Files.Open(d.source.Data)
		if err != nil {
			d.err = err
			return
		}
		defer func() { _ = file.Close() }()
		compressed, err := io.ReadAll(io.LimitReader(file, 64<<20))
		if err != nil {
			d.err = err
			return
		}
		reader, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			d.err = err
			return
		}
		const maxExpanded = 128 << 20
		d.content, err = io.ReadAll(io.LimitReader(reader, maxExpanded+1))
		closeErr := reader.Close()
		if err == nil {
			err = closeErr
		}
		if err == nil && len(d.content) > maxExpanded {
			err = errors.New("FreeDict data exceeds expansion limit")
		}
		if err != nil {
			d.err = err
			return
		}
		sort.SliceStable(d.entries, func(i, j int) bool {
			return strings.ToLower(d.entries[i].word) < strings.ToLower(d.entries[j].word)
		})
	})
	return d.err
}

func decodeIndexNumber(value string) (int, error) {
	if value == "" {
		return 0, errors.New("empty index value")
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	n := uint64(0)
	for _, r := range value {
		digit := strings.IndexRune(alphabet, r)
		if digit < 0 || n > uint64(^uint(0)>>1)>>6 {
			return 0, errors.New("invalid base64 index number")
		}
		n = n<<6 | uint64(digit)
	}
	return int(n), nil
}

func soundex(value string) string {
	first := rune(0)
	var digits strings.Builder
	last := byte('0')
	for _, r := range strings.ToUpper(value) {
		if r < 'A' || r > 'Z' {
			continue
		}
		if first == 0 {
			first = r
			continue
		}
		code := byte('0')
		switch r {
		case 'B', 'F', 'P', 'V':
			code = '1'
		case 'C', 'G', 'J', 'K', 'Q', 'S', 'X', 'Z':
			code = '2'
		case 'D', 'T':
			code = '3'
		case 'L':
			code = '4'
		case 'M', 'N':
			code = '5'
		case 'R':
			code = '6'
		}
		if code != '0' && code != last {
			digits.WriteByte(code)
		}
		last = code
	}
	result := string(first) + digits.String() + "000"
	return result[:4]
}

func levenshteinWithin(left, right []rune, limit int) bool {
	if len(left)-len(right) > limit || len(right)-len(left) > limit {
		return false
	}
	previous := make([]int, len(right)+1)
	for i := range previous {
		previous[i] = i
	}
	for i, l := range left {
		current := make([]int, len(right)+1)
		current[0] = i + 1
		rowMin := current[0]
		for j, r := range right {
			cost := 0
			if l != r {
				cost = 1
			}
			current[j+1] = min(current[j]+1, previous[j+1]+1, previous[j]+cost)
			rowMin = min(rowMin, current[j+1])
		}
		if rowMin > limit {
			return false
		}
		previous = current
	}
	return previous[len(right)] <= limit
}

// ParseIndexOffset is exported for format-level diagnostics and tests.
func ParseIndexOffset(value string) (int, error) { return decodeIndexNumber(value) }
