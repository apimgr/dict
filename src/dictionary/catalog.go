// Package dictionary adapts embedded lexical sources to the server.
package dictionary

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/apimgr/dict/src/data"
	"github.com/apimgr/dict/src/dictd"
	"gopkg.in/yaml.v3"
)

const maxResults = 1000
const maxScannedEntries = 500000
const maxOEWNFileSize = 16 << 20
const maxOEWNArchiveSize = 64 << 20

// Source describes one independently licensed upstream dictionary.
type Source struct {
	Key              string    `json:"key"`
	Name             string    `json:"name"`
	Description      string    `json:"description"`
	Languages        []string  `json:"languages"`
	ContentTypes     []string  `json:"content_types"`
	Publisher        string    `json:"publisher"`
	Attribution      string    `json:"attribution"`
	Version          string    `json:"version"`
	License          string    `json:"license"`
	LicenseURL       string    `json:"license_url"`
	Origin           string    `json:"origin"`
	Retrieved        string    `json:"retrieved"`
	Modifications    string    `json:"modifications"`
	Index            string    `json:"index"`
	Data             string    `json:"data"`
	SourceArchive    string    `json:"source_archive"`
	Format           string    `json:"format"`
	ArchiveMediaType string    `json:"archive_media_type"`
	Checksums        Checksums `json:"checksums"`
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

type oewnSense struct {
	Synset string `yaml:"synset"`
}

type oewnExample struct {
	Source string
	Text   string
}

func (e *oewnExample) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		e.Text = node.Value
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("open English WordNet example must be text or a source/text mapping")
	}
	var value struct {
		Source string `yaml:"source"`
		Text   string `yaml:"text"`
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	if strings.TrimSpace(value.Text) == "" {
		return errors.New("open English WordNet sourced example has no text")
	}
	e.Source = value.Source
	e.Text = value.Text
	return nil
}

type oewnEntryPart struct {
	Senses []oewnSense `yaml:"sense"`
}

type oewnSynset struct {
	Definition   []string      `yaml:"definition"`
	Examples     []oewnExample `yaml:"example"`
	Members      []string      `yaml:"members"`
	PartOfSpeech string        `yaml:"partOfSpeech"`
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
	var sources []Source
	for _, path := range []string{"freedict/catalog.json", "apertium/catalog.json", "oewn/catalog.json"} {
		contents, err := data.Files.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read embedded source catalog %s: %w", path, err)
		}
		var group []Source
		if err := json.Unmarshal(contents, &group); err != nil {
			return nil, fmt.Errorf("parse embedded source catalog %s: %w", path, err)
		}
		sources = append(sources, group...)
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].Name < sources[j].Name })
	catalog := &Catalog{sources: append([]Source(nil), sources...), dbs: make([]*dictionary, 0, len(sources))}
	seen := make(map[string]bool, len(sources))
	for index := range catalog.sources {
		source := catalog.sources[index]
		if source.Key == "" || source.Name == "" || source.License == "" || source.Publisher == "" || source.Attribution == "" ||
			source.Modifications != "none" || source.Checksums.DataSHA512 == "" ||
			source.Checksums.SourceArchiveSHA512 == "" ||
			seen[source.Name] {
			return nil, fmt.Errorf("invalid or duplicate source %q", source.Name)
		}
		if source.Format == "" {
			source.Format = "dictd"
		}
		if source.ArchiveMediaType == "" {
			source.ArchiveMediaType = "application/x-xz"
		}
		if source.Format != "dictd" && source.Format != "apertium-dix" && source.Format != "oewn-yaml" {
			return nil, fmt.Errorf("unsupported source format %q for %s", source.Format, source.Key)
		}
		if source.Format == "dictd" && (source.Index == "" || source.Checksums.IndexSHA512 == "") {
			return nil, fmt.Errorf("incomplete dictd source %q", source.Key)
		}
		if (source.Format == "apertium-dix" || source.Format == "oewn-yaml") && source.Index != "" {
			return nil, fmt.Errorf("source %q must not have a generated index", source.Key)
		}
		seen[source.Name] = true
		catalog.sources[index] = source
		paths := []string{source.Data, source.SourceArchive}
		if source.Index != "" {
			paths = append(paths, source.Index)
		}
		for _, path := range paths {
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
func (c *Catalog) Archive(name string) (string, string, []byte, bool) {
	source, ok := c.Source(name)
	if !ok {
		return "", "", nil, false
	}
	contents, err := data.Files.ReadFile(source.SourceArchive)
	if err != nil {
		return "", "", nil, false
	}
	return source.SourceArchive[strings.LastIndex(source.SourceArchive, "/")+1:], source.ArchiveMediaType, contents, true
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
		if d.source.Format == "apertium-dix" {
			d.err = d.loadApertium(ctx)
			return
		}
		if d.source.Format == "oewn-yaml" {
			d.err = d.loadOEWN(ctx)
			return
		}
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

func (d *dictionary) loadApertium(ctx context.Context) error {
	file, err := data.Files.Open(d.source.Data)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	decoder := xml.NewDecoder(io.LimitReader(file, 32<<20))
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("parse Apertium lexicon: %w", err)
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "e" {
			continue
		}
		var entry struct {
			Lemma string `xml:"lm,attr"`
			Inner string `xml:",innerxml"`
		}
		if err := decoder.DecodeElement(&entry, &start); err != nil {
			return fmt.Errorf("decode Apertium entry: %w", err)
		}
		if entry.Lemma == "" {
			continue
		}
		var details struct {
			Paradigms []struct {
				Name string `xml:"n,attr"`
			} `xml:"par"`
		}
		if err := xml.Unmarshal([]byte("<entry>"+entry.Inner+"</entry>"), &details); err != nil {
			return fmt.Errorf("decode Apertium entry metadata: %w", err)
		}
		var text strings.Builder
		text.WriteString("Lemma: ")
		text.WriteString(entry.Lemma)
		if len(details.Paradigms) > 0 {
			text.WriteString("\nParadigm: ")
			text.WriteString(details.Paradigms[0].Name)
		}
		text.WriteString("\nLexical entry supplied by the original Apertium .dix source.")
		offset := len(d.content)
		d.content = append(d.content, text.String()...)
		d.entries = append(d.entries, indexEntry{word: entry.Lemma, offset: offset, size: len(d.content) - offset})
	}
	if len(d.entries) == 0 {
		return errors.New("apertium lexicon contains no lemma entries")
	}
	sort.SliceStable(d.entries, func(i, j int) bool {
		return strings.ToLower(d.entries[i].word) < strings.ToLower(d.entries[j].word)
	})
	return nil
}

func (d *dictionary) loadOEWN(ctx context.Context) error {
	archive, err := data.Files.ReadFile(d.source.Data)
	if err != nil {
		return fmt.Errorf("read open English WordNet archive: %w", err)
	}
	if len(archive) > maxOEWNArchiveSize {
		return errors.New("open English WordNet archive exceeds the size limit")
	}
	synsets := make(map[string]oewnSynset)
	if err := visitOEWNYAML(archive, ctx, isOEWNSynsetFile, func(name string, contents []byte) error {
		if len(contents) == 0 {
			return fmt.Errorf("open English WordNet synset file %s is empty", name)
		}
		var file map[string]oewnSynset
		if err := yaml.Unmarshal(contents, &file); err != nil {
			return fmt.Errorf("parse open English WordNet synsets %s: %w", name, err)
		}
		for id, synset := range file {
			if id == "" || len(synset.Definition) == 0 {
				return fmt.Errorf("open English WordNet synset %s has no definition", id)
			}
			if _, exists := synsets[id]; exists {
				return fmt.Errorf("open English WordNet synset %s is duplicated", id)
			}
			synsets[id] = synset
		}
		return nil
	}); err != nil {
		return err
	}
	if len(synsets) == 0 {
		return errors.New("open English WordNet archive contains no synsets")
	}

	if err := visitOEWNYAML(archive, ctx, isOEWNEntryFile, func(name string, contents []byte) error {
		if len(contents) == 0 {
			return fmt.Errorf("open English WordNet entry file %s is empty", name)
		}
		var file map[string]map[string]oewnEntryPart
		if err := yaml.Unmarshal(contents, &file); err != nil {
			return fmt.Errorf("parse open English WordNet entries %s: %w", name, err)
		}
		for lemma, parts := range file {
			if err := ctx.Err(); err != nil {
				return err
			}
			if strings.TrimSpace(lemma) == "" {
				return fmt.Errorf("open English WordNet entry file %s has an empty lemma", name)
			}
			for partOfSpeech, entry := range parts {
				for _, sense := range entry.Senses {
					synset, exists := synsets[sense.Synset]
					if sense.Synset == "" || !exists {
						return fmt.Errorf("open English WordNet lemma %q refers to missing synset %q", lemma, sense.Synset)
					}
					text := formatOEWNDefinition(sense.Synset, partOfSpeech, synset)
					offset := len(d.content)
					d.content = append(d.content, text...)
					d.entries = append(d.entries, indexEntry{word: lemma, offset: offset, size: len(d.content) - offset})
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if len(d.entries) == 0 {
		return errors.New("open English WordNet archive contains no lexical entries")
	}
	sort.SliceStable(d.entries, func(i, j int) bool {
		return strings.ToLower(d.entries[i].word) < strings.ToLower(d.entries[j].word)
	})
	return nil
}

func visitOEWNYAML(archive []byte, ctx context.Context, wanted func(string) bool, visit func(string, []byte) error) error {
	reader, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("open open English WordNet archive: %w", err)
	}
	defer func() { _ = reader.Close() }()
	tarReader := tar.NewReader(reader)
	files := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read open English WordNet archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg || !wanted(header.Name) {
			continue
		}
		if header.Size < 0 || header.Size > maxOEWNFileSize {
			return fmt.Errorf("open English WordNet file %s exceeds the size limit", header.Name)
		}
		contents, err := io.ReadAll(io.LimitReader(tarReader, maxOEWNFileSize+1))
		if err != nil {
			return fmt.Errorf("read open English WordNet file %s: %w", header.Name, err)
		}
		if len(contents) > maxOEWNFileSize || int64(len(contents)) != header.Size {
			return fmt.Errorf("open English WordNet file %s has an invalid size", header.Name)
		}
		if err := visit(header.Name, contents); err != nil {
			return err
		}
		files++
	}
	if files == 0 {
		return errors.New("open English WordNet archive contains no matching YAML files")
	}
	return nil
}

func isOEWNSynsetFile(name string) bool {
	base := name[strings.LastIndex(name, "/")+1:]
	return strings.HasPrefix(base, "noun.") || strings.HasPrefix(base, "verb.") ||
		strings.HasPrefix(base, "adj.") || strings.HasPrefix(base, "adv.") || strings.HasPrefix(base, "name.")
}

func isOEWNEntryFile(name string) bool {
	base := name[strings.LastIndex(name, "/")+1:]
	return strings.HasPrefix(base, "entries-")
}

func formatOEWNDefinition(synsetID, partOfSpeech string, synset oewnSynset) string {
	var text strings.Builder
	text.WriteString("Definition: ")
	text.WriteString(strings.Join(synset.Definition, "; "))
	text.WriteString("\nSynset: ")
	text.WriteString(synsetID)
	text.WriteString("\nPart of speech: ")
	if synset.PartOfSpeech != "" {
		text.WriteString(synset.PartOfSpeech)
	} else {
		text.WriteString(partOfSpeech)
	}
	if len(synset.Members) > 0 {
		text.WriteString("\nSynonyms: ")
		text.WriteString(strings.Join(synset.Members, ", "))
	}
	for _, example := range synset.Examples {
		text.WriteString("\nExample: ")
		text.WriteString(example.Text)
		if source := strings.TrimSpace(example.Source); source != "" {
			text.WriteString(" (source: ")
			text.WriteString(source)
			text.WriteByte(')')
		}
	}
	return text.String()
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
