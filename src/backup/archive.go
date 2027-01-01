package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"gopkg.in/yaml.v3"
)

const archiveVersion = "1.0.0"

var ErrInvalidArchive = errors.New("invalid backup archive")

type File struct {
	Source string
	Path   string
}

type Options struct {
	Destination        string
	AppVersion         string
	SourceDriver       string
	EncryptionPassword string
	Files              []File
	CreatedAt          time.Time
	Type               string
	BaseBackup         string
	BaseSHA256         string
	Deleted            []string
}

type Limits struct {
	MaxArchiveSize  int64
	MaxExpandedSize int64
	MaxFiles        int
	MaxPathLength   int
}

func DefaultLimits() Limits {
	return Limits{MaxArchiveSize: int64(20) << 30, MaxExpandedSize: int64(50) << 30, MaxFiles: 1_000_000, MaxPathLength: 4096}
}

type FileRecord struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	Version          string       `json:"version"`
	CreatedAt        time.Time    `json:"created_at"`
	CreatedBy        string       `json:"created_by"`
	AppVersion       string       `json:"app_version"`
	Contents         []string     `json:"contents"`
	SourceDriver     string       `json:"source_driver"`
	Encrypted        bool         `json:"encrypted"`
	EncryptionMethod string       `json:"encryption_method,omitempty"`
	Type             string       `json:"type"`
	SnapshotAt       time.Time    `json:"snapshot_at"`
	Files            []FileRecord `json:"files"`
	SHA256           string       `json:"sha256"`
	BaseBackup       string       `json:"base_backup,omitempty"`
	BaseSHA256       string       `json:"base_sha256,omitempty"`
	Deleted          []string     `json:"deleted,omitempty"`
}

func Create(ctx context.Context, options Options) (Manifest, error) {
	if strings.TrimSpace(options.Destination) == "" || !filepath.IsAbs(options.Destination) {
		return Manifest{}, errors.New("backup destination must be an absolute path")
	}
	if len(options.Files) == 0 {
		return Manifest{}, errors.New("backup has no selected files")
	}
	createdAt := options.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	records := make([]FileRecord, 0, len(options.Files))
	contents := make([]string, 0, len(options.Files))
	snapshots := make(map[string][]byte, len(options.Files))
	seen := make(map[string]struct{}, len(options.Files))
	for _, selected := range options.Files {
		if err := ctx.Err(); err != nil {
			return Manifest{}, err
		}
		name, err := cleanArchivePath(selected.Path)
		if err != nil {
			return Manifest{}, err
		}
		if name == "manifest.json" {
			return Manifest{}, fmt.Errorf("%w: manifest.json is a reserved archive path", ErrInvalidArchive)
		}
		if _, exists := seen[name]; exists {
			return Manifest{}, fmt.Errorf("duplicate backup path %q", name)
		}
		seen[name] = struct{}{}
		info, err := os.Lstat(selected.Source)
		if err != nil {
			return Manifest{}, fmt.Errorf("inspect selected backup file %s: %w", selected.Source, err)
		}
		if !info.Mode().IsRegular() {
			return Manifest{}, fmt.Errorf("selected backup path %s is not a regular file", selected.Source)
		}
		data, err := os.ReadFile(selected.Source)
		if err != nil {
			return Manifest{}, fmt.Errorf("open selected backup file %s: %w", selected.Source, err)
		}
		if name == "secrets.yml" {
			data, err = redactSecrets(data)
			if err != nil {
				return Manifest{}, fmt.Errorf("redact selected secrets file: %w", err)
			}
		}
		hash := sha256.Sum256(data)
		records = append(records, FileRecord{Path: name, Size: int64(len(data)), MTime: info.ModTime().Unix(), SHA256: hex.EncodeToString(hash[:])})
		snapshots[name] = data
		contents = append(contents, name)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Path < records[j].Path })
	sort.Strings(contents)
	manifest := Manifest{
		Version: archiveVersion, CreatedAt: createdAt, CreatedBy: "operator", AppVersion: options.AppVersion,
		Contents: contents, SourceDriver: options.SourceDriver, Encrypted: options.EncryptionPassword != "",
		Type: "full", SnapshotAt: createdAt, Files: records,
	}
	if options.Type != "" {
		manifest.Type = options.Type
	}
	manifest.BaseBackup = options.BaseBackup
	manifest.BaseSHA256 = options.BaseSHA256
	manifest.Deleted = append([]string(nil), options.Deleted...)
	if manifest.Encrypted {
		manifest.EncryptionMethod = "AES-256-GCM"
	}
	manifest.SHA256 = checksum(records)
	archive, err := makeArchive(ctx, snapshots, manifest)
	if err != nil {
		return Manifest{}, err
	}
	if manifest.Encrypted {
		archive, err = encryptArchive(archive, options.EncryptionPassword, manifest.BaseBackup)
		if err != nil {
			return Manifest{}, err
		}
	}
	if err := writeExclusive(options.Destination, archive); err != nil {
		return Manifest{}, err
	}
	verified, err := Verify(ctx, options.Destination, options.EncryptionPassword)
	if err != nil || verified.SHA256 != manifest.SHA256 {
		removeErr := os.Remove(options.Destination)
		if err != nil {
			return Manifest{}, fmt.Errorf("verify newly created backup: %w", errors.Join(err, removeErr))
		}
		return Manifest{}, errors.Join(errors.New("newly created backup checksum changed during verification"), removeErr)
	}
	return manifest, nil
}

// CreateIncremental writes a cumulative archive containing changed files only.
func CreateIncremental(ctx context.Context, options Options, baseFilename, basePassword string) (Manifest, error) {
	base, _, err := readVerifiedArchive(ctx, baseFilename, basePassword)
	if err != nil {
		return Manifest{}, fmt.Errorf("verify incremental base: %w", err)
	}
	if base.Type != "full" || base.SHA256 == "" {
		return Manifest{}, fmt.Errorf("%w: incremental base is not a full backup", ErrInvalidArchive)
	}
	baseRecords := make(map[string]FileRecord, len(base.Files))
	for _, record := range base.Files {
		baseRecords[record.Path] = record
	}
	current := make(map[string]File, len(options.Files))
	for _, file := range options.Files {
		name, cleanErr := cleanArchivePath(file.Path)
		if cleanErr != nil {
			return Manifest{}, cleanErr
		}
		if _, exists := current[name]; exists {
			return Manifest{}, fmt.Errorf("duplicate backup path %q", name)
		}
		current[name] = file
	}
	changed := make([]File, 0, len(current))
	for name, file := range current {
		info, statErr := os.Lstat(file.Source)
		if statErr != nil {
			return Manifest{}, fmt.Errorf("inspect selected backup file %s: %w", file.Source, statErr)
		}
		if !info.Mode().IsRegular() {
			return Manifest{}, fmt.Errorf("selected backup path %s is not a regular file", file.Source)
		}
		content, readErr := os.ReadFile(file.Source)
		if readErr != nil {
			return Manifest{}, fmt.Errorf("open selected backup file %s: %w", file.Source, readErr)
		}
		if name == "secrets.yml" {
			content, readErr = redactSecrets(content)
			if readErr != nil {
				return Manifest{}, fmt.Errorf("redact selected secrets file: %w", readErr)
			}
		}
		hash := sha256.Sum256(content)
		previous, exists := baseRecords[name]
		if !exists || previous.Size != int64(len(content)) || previous.MTime != info.ModTime().Unix() || previous.SHA256 != hex.EncodeToString(hash[:]) {
			changed = append(changed, file)
		}
	}
	deleted := make([]string, 0)
	for name := range baseRecords {
		if _, exists := current[name]; !exists {
			deleted = append(deleted, name)
		}
	}
	sort.Strings(deleted)
	options.Type = "incremental"
	options.BaseBackup = filepath.Base(baseFilename)
	options.BaseSHA256 = base.SHA256
	options.Deleted = deleted
	options.Files = changed
	if len(changed) == 0 {
		return createEmptyIncremental(ctx, options)
	}
	return Create(ctx, options)
}

// ExtractRestoreSet verifies a full archive or applies a verified incremental
// to its named base before returning the combined restored file set.
func ExtractRestoreSet(ctx context.Context, filename, password, directory string) (Manifest, error) {
	return ExtractRestoreSetWithLimits(ctx, filename, password, directory, DefaultLimits())
}

func ExtractRestoreSetWithLimits(ctx context.Context, filename, password, directory string, limits Limits) (Manifest, error) {
	if err := validateLimits(limits); err != nil {
		return Manifest{}, err
	}
	manifest, _, err := readVerifiedArchiveWithLimits(ctx, filename, password, limits)
	if err != nil {
		return Manifest{}, err
	}
	if manifest.Type == "full" {
		return extractWithLimits(ctx, filename, password, directory, limits)
	}
	basePath := filepath.Join(filepath.Dir(filename), manifest.BaseBackup)
	base, _, err := readVerifiedArchiveWithLimits(ctx, basePath, password, limits)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Manifest{}, fmt.Errorf("ERR_BASE_MISSING: %w", err)
		}
		return Manifest{}, fmt.Errorf("ERR_BASE_CORRUPT: %w", err)
	}
	if base.Type != "full" || base.SHA256 != manifest.BaseSHA256 {
		return Manifest{}, errors.New("ERR_BASE_CORRUPT: incremental base checksum mismatch")
	}
	combined := make(map[string]FileRecord, len(base.Files)+len(manifest.Files))
	for _, record := range base.Files {
		combined[record.Path] = record
	}
	for _, name := range manifest.Deleted {
		delete(combined, name)
	}
	for _, record := range manifest.Files {
		combined[record.Path] = record
	}
	if len(combined) > limits.MaxFiles {
		return Manifest{}, errors.New("ERR_RESTORE_LIMIT: combined file count exceeded")
	}
	var expandedSize int64
	for _, record := range combined {
		if record.Size > limits.MaxExpandedSize-expandedSize {
			return Manifest{}, errors.New("ERR_RESTORE_LIMIT: combined expanded size exceeded")
		}
		expandedSize += record.Size
	}
	if _, err := extractWithLimits(ctx, basePath, password, directory, limits); err != nil {
		return Manifest{}, fmt.Errorf("extract incremental base: %w", err)
	}
	_, changes, err := readVerifiedArchiveWithLimits(ctx, filename, password, limits)
	if err != nil {
		return Manifest{}, err
	}
	for name, content := range changes {
		if name == "manifest.json" {
			continue
		}
		target := filepath.Join(directory, filepath.FromSlash(name))
		if err := ensureSafeParents(directory, filepath.Dir(target)); err != nil {
			return Manifest{}, err
		}
		if info, statErr := os.Lstat(target); statErr == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
			return Manifest{}, fmt.Errorf("%w: incremental target is not a regular file", ErrInvalidArchive)
		} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return Manifest{}, fmt.Errorf("inspect incremental target: %w", statErr)
		}
		if err := os.WriteFile(target, content, 0600); err != nil {
			return Manifest{}, fmt.Errorf("apply incremental file %s: %w", name, err)
		}
	}
	for _, name := range manifest.Deleted {
		clean, cleanErr := cleanArchivePath(name)
		if cleanErr != nil || clean == "manifest.json" {
			return Manifest{}, fmt.Errorf("%w: invalid deleted path", ErrInvalidArchive)
		}
		target := filepath.Join(directory, filepath.FromSlash(clean))
		if err := ensureSafeParents(directory, filepath.Dir(target)); err != nil {
			return Manifest{}, err
		}
		if info, statErr := os.Lstat(target); statErr == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return Manifest{}, fmt.Errorf("%w: deleted path is not a regular file", ErrInvalidArchive)
			}
			if err := os.Remove(target); err != nil {
				return Manifest{}, fmt.Errorf("remove incremental deleted file %s: %w", clean, err)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return Manifest{}, fmt.Errorf("inspect deleted backup file: %w", statErr)
		}
	}
	manifest.Files = make([]FileRecord, 0, len(combined))
	manifest.Contents = make([]string, 0, len(combined))
	for name, record := range combined {
		manifest.Files = append(manifest.Files, record)
		manifest.Contents = append(manifest.Contents, name)
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
	sort.Strings(manifest.Contents)
	manifest.SHA256 = checksum(manifest.Files)
	return manifest, nil
}

func createEmptyIncremental(ctx context.Context, options Options) (Manifest, error) {
	if strings.TrimSpace(options.Destination) == "" || !filepath.IsAbs(options.Destination) {
		return Manifest{}, errors.New("backup destination must be an absolute path")
	}
	createdAt := options.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	manifest := Manifest{Version: archiveVersion, CreatedAt: createdAt, CreatedBy: "operator", AppVersion: options.AppVersion, SourceDriver: options.SourceDriver, Encrypted: options.EncryptionPassword != "", Type: "incremental", SnapshotAt: createdAt, Files: []FileRecord{}, Contents: []string{}, BaseBackup: options.BaseBackup, BaseSHA256: options.BaseSHA256, Deleted: options.Deleted}
	manifest.SHA256 = checksum(manifest.Files)
	if manifest.Encrypted {
		manifest.EncryptionMethod = "AES-256-GCM"
	}
	archive, err := makeArchive(ctx, map[string][]byte{}, manifest)
	if err != nil {
		return Manifest{}, err
	}
	if manifest.Encrypted {
		archive, err = encryptArchive(archive, options.EncryptionPassword, manifest.BaseBackup)
		if err != nil {
			return Manifest{}, err
		}
	}
	if err := writeExclusive(options.Destination, archive); err != nil {
		return Manifest{}, err
	}
	verified, err := Verify(ctx, options.Destination, options.EncryptionPassword)
	if err != nil || verified.SHA256 != manifest.SHA256 {
		removeErr := os.Remove(options.Destination)
		if err != nil {
			return Manifest{}, fmt.Errorf("verify newly created backup: %w", errors.Join(err, removeErr))
		}
		return Manifest{}, errors.Join(errors.New("newly created backup checksum changed during verification"), removeErr)
	}
	return manifest, nil
}

func Verify(ctx context.Context, filename, password string) (Manifest, error) {
	manifest, _, err := readVerifiedArchive(ctx, filename, password)
	return manifest, err
}

func readVerifiedArchive(ctx context.Context, filename, password string) (Manifest, map[string][]byte, error) {
	return readVerifiedArchiveWithLimits(ctx, filename, password, DefaultLimits())
}

func readVerifiedArchiveWithLimits(ctx context.Context, filename, password string, limits Limits) (Manifest, map[string][]byte, error) {
	if err := validateLimits(limits); err != nil {
		return Manifest{}, nil, err
	}
	file, err := os.Open(filename)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("open backup: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("stat backup: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Manifest{}, nil, fmt.Errorf("%w: backup path is not a regular file", ErrInvalidArchive)
	}
	archive, err := io.ReadAll(io.LimitReader(file, limits.MaxArchiveSize+1))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("read backup: %w", err)
	}
	if int64(len(archive)) > limits.MaxArchiveSize {
		return Manifest{}, nil, errors.New("ERR_RESTORE_LIMIT: archive size exceeded")
	}
	encrypted := bytes.HasPrefix(archive, []byte("BKUP1"))
	baseName := ""
	if encrypted {
		baseName, err = encryptedBaseName(archive)
		if err != nil {
			return Manifest{}, nil, err
		}
		if password == "" {
			return Manifest{}, nil, errors.New("encrypted backup needs a password")
		}
		archive, err = decryptArchive(archive, password)
		if err != nil {
			return Manifest{}, nil, err
		}
	}
	manifest, files, err := verifyTarWithLimits(ctx, archive, limits)
	if err != nil {
		return Manifest{}, nil, err
	}
	if manifest.Encrypted != encrypted {
		return Manifest{}, nil, fmt.Errorf("%w: encryption state does not match archive header", ErrInvalidArchive)
	}
	if encrypted && baseName != manifest.BaseBackup {
		return Manifest{}, nil, fmt.Errorf("%w: encrypted base reference does not match manifest", ErrInvalidArchive)
	}
	return manifest, files, nil
}

// Extract verifies an archive before writing its regular files into a new directory.
func Extract(ctx context.Context, filename, password, destination string) (Manifest, error) {
	return extractWithLimits(ctx, filename, password, destination, DefaultLimits())
}

func extractWithLimits(ctx context.Context, filename, password, destination string, limits Limits) (Manifest, error) {
	if destination == "" || !filepath.IsAbs(destination) {
		return Manifest{}, errors.New("backup extraction destination must be absolute")
	}
	manifest, files, err := readVerifiedArchiveWithLimits(ctx, filename, password, limits)
	if err != nil {
		return Manifest{}, err
	}
	if err := os.MkdirAll(destination, 0700); err != nil {
		return Manifest{}, fmt.Errorf("create backup extraction directory: %w", err)
	}
	rootInfo, err := os.Lstat(destination)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return Manifest{}, fmt.Errorf("%w: extraction destination is not a real directory", ErrInvalidArchive)
	}
	for name, content := range files {
		path := filepath.Join(destination, filepath.FromSlash(name))
		if err := ensureSafeParents(destination, filepath.Dir(path)); err != nil {
			return Manifest{}, err
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return Manifest{}, fmt.Errorf("write extracted backup file %s: %w", name, err)
		}
		if _, err := file.Write(content); err != nil {
			_ = file.Close()
			return Manifest{}, fmt.Errorf("write extracted backup file %s: %w", name, err)
		}
		if err := file.Close(); err != nil {
			return Manifest{}, fmt.Errorf("close extracted backup file %s: %w", name, err)
		}
	}
	return manifest, nil
}

func makeArchive(ctx context.Context, files map[string][]byte, manifest Manifest) ([]byte, error) {
	var output bytes.Buffer
	gz := gzip.NewWriter(&output)
	tarWriter := tar.NewWriter(gz)
	names := make([]string, 0, len(files))
	records := make(map[string]FileRecord, len(manifest.Files))
	for _, record := range manifest.Files {
		records[record.Path] = record
	}
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data := files[name]
		header := &tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), ModTime: time.Unix(records[name].MTime, 0).UTC(), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tarWriter.WriteHeader(header); err != nil {
			return nil, err
		}
		if _, err := tarWriter.Write(data); err != nil {
			return nil, err
		}
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("encode backup manifest: %w", err)
	}
	if err := tarWriter.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
		return nil, err
	}
	if _, err := tarWriter.Write(data); err != nil {
		return nil, err
	}
	if err := tarWriter.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func redactSecrets(data []byte) ([]byte, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse secrets YAML: %w", err)
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("secrets YAML must contain a mapping")
	}
	for _, path := range [][]string{{"server", "token"}, {"backup", "encryption", "password"}} {
		mapping := root.Content[0]
		for index, key := range path {
			var child *yaml.Node
			for pair := 0; pair+1 < len(mapping.Content); pair += 2 {
				if mapping.Content[pair].Value == key {
					child = mapping.Content[pair+1]
					break
				}
			}
			if child == nil {
				break
			}
			if index == len(path)-1 {
				child.Kind = yaml.ScalarNode
				child.Tag = "!!str"
				child.Value = ""
				child.Content = nil
				break
			}
			if child.Kind != yaml.MappingNode {
				break
			}
			mapping = child
		}
	}
	result, err := yaml.Marshal(&root)
	if err != nil {
		return nil, fmt.Errorf("encode redacted secrets YAML: %w", err)
	}
	return result, nil
}

func verifyTarWithLimits(ctx context.Context, data []byte, limits Limits) (Manifest, map[string][]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("%w: invalid gzip stream", ErrInvalidArchive)
	}
	defer func() { _ = gz.Close() }()
	reader := tar.NewReader(gz)
	files := make(map[string][]byte)
	var manifestData []byte
	var expandedSize int64
	for {
		if err := ctx.Err(); err != nil {
			return Manifest{}, nil, err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("%w: invalid tar stream", ErrInvalidArchive)
		}
		name, err := cleanArchivePath(header.Name)
		if err != nil || header.Typeflag != tar.TypeReg || header.Size < 0 || len(header.Name) > limits.MaxPathLength {
			return Manifest{}, nil, fmt.Errorf("%w: unsafe archive entry", ErrInvalidArchive)
		}
		expandedSize += header.Size
		if header.Size > limits.MaxExpandedSize-expandedSize || len(files) >= limits.MaxFiles {
			return Manifest{}, nil, errors.New("ERR_RESTORE_LIMIT: expanded archive limits exceeded")
		}
		if _, exists := files[name]; exists || name == "manifest.json" && manifestData != nil {
			return Manifest{}, nil, fmt.Errorf("%w: duplicate archive entry", ErrInvalidArchive)
		}
		content, err := io.ReadAll(io.LimitReader(reader, header.Size+1))
		if err != nil || int64(len(content)) != header.Size {
			return Manifest{}, nil, fmt.Errorf("%w: truncated archive entry", ErrInvalidArchive)
		}
		if name == "manifest.json" {
			manifestData = content
		} else {
			files[name] = content
		}
	}
	if manifestData == nil {
		return Manifest{}, nil, fmt.Errorf("%w: manifest is missing", ErrInvalidArchive)
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		return Manifest{}, nil, fmt.Errorf("%w: manifest is invalid", ErrInvalidArchive)
	}
	if manifest.Version != archiveVersion || manifest.Type != "full" && manifest.Type != "incremental" || manifest.SHA256 != checksum(manifest.Files) {
		return Manifest{}, nil, fmt.Errorf("%w: manifest checksum or version is invalid", ErrInvalidArchive)
	}
	if manifest.Type == "incremental" && (manifest.BaseBackup == "" || filepath.Base(manifest.BaseBackup) != manifest.BaseBackup || manifest.BaseSHA256 == "") {
		return Manifest{}, nil, fmt.Errorf("%w: incremental base reference is invalid", ErrInvalidArchive)
	}
	if len(files) != len(manifest.Files) {
		return Manifest{}, nil, fmt.Errorf("%w: manifest file count does not match archive", ErrInvalidArchive)
	}
	if len(manifest.Contents) != len(manifest.Files) {
		return Manifest{}, nil, fmt.Errorf("%w: manifest contents do not match file list", ErrInvalidArchive)
	}
	contentSet := make(map[string]struct{}, len(manifest.Contents))
	for _, entry := range manifest.Contents {
		name, err := cleanArchivePath(entry)
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("%w: unsafe manifest content path", ErrInvalidArchive)
		}
		if _, exists := contentSet[name]; exists {
			return Manifest{}, nil, fmt.Errorf("%w: duplicate manifest content path", ErrInvalidArchive)
		}
		contentSet[name] = struct{}{}
	}
	for _, record := range manifest.Files {
		name, err := cleanArchivePath(record.Path)
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("%w: unsafe manifest path", ErrInvalidArchive)
		}
		if name == "manifest.json" {
			return Manifest{}, nil, fmt.Errorf("%w: manifest contents do not match file list", ErrInvalidArchive)
		}
		if _, ok := contentSet[name]; !ok {
			return Manifest{}, nil, fmt.Errorf("%w: manifest contents do not match file list", ErrInvalidArchive)
		}
		content, ok := files[name]
		if !ok || int64(len(content)) != record.Size {
			return Manifest{}, nil, fmt.Errorf("%w: manifest file size mismatch for %s", ErrInvalidArchive, name)
		}
		hash := sha256.Sum256(content)
		if hex.EncodeToString(hash[:]) != record.SHA256 {
			return Manifest{}, nil, fmt.Errorf("%w: manifest checksum mismatch for %s", ErrInvalidArchive, name)
		}
	}
	return manifest, files, nil
}

func validateLimits(limits Limits) error {
	if limits.MaxArchiveSize < 1 || limits.MaxExpandedSize < 1 || limits.MaxFiles < 1 || limits.MaxPathLength < 1 {
		return errors.New("restore limits must be positive")
	}
	return nil
}

func ensureSafeParents(root, directory string) error {
	relative, err := filepath.Rel(root, directory)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: extraction path escaped destination", ErrInvalidArchive)
	}
	current := root
	if err := os.MkdirAll(root, 0700); err != nil {
		return fmt.Errorf("create extraction root: %w", err)
	}
	if relative == "." {
		return nil
	}
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(current, 0700); err != nil {
				return fmt.Errorf("create extraction directory: %w", err)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect extraction directory: %w", err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: extraction parent is not a real directory", ErrInvalidArchive)
		}
	}
	return nil
}

func checksum(records []FileRecord) string {
	copyOf := append([]FileRecord(nil), records...)
	sort.Slice(copyOf, func(i, j int) bool { return copyOf[i].Path < copyOf[j].Path })
	hash := sha256.New()
	for _, record := range copyOf {
		_, _ = fmt.Fprintf(hash, "%s  %s\n", record.SHA256, record.Path)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func cleanArchivePath(name string) (string, error) {
	name = filepath.ToSlash(strings.TrimSpace(name))
	clean := filepath.ToSlash(filepath.Clean(name))
	if name == "" || name != clean || strings.HasPrefix(clean, "/") || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, ":") || strings.ContainsRune(clean, 0) {
		return "", fmt.Errorf("%w: unsafe archive path", ErrInvalidArchive)
	}
	return clean, nil
}

func writeExclusive(filename string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create backup file: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(filename)
		return fmt.Errorf("write backup file: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(filename)
		return fmt.Errorf("sync backup file: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(filename)
		return fmt.Errorf("close backup file: %w", err)
	}
	return nil
}

func encryptArchive(plain []byte, password string, baseNames ...string) ([]byte, error) {
	var salt [16]byte
	var nonce [12]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, fmt.Errorf("generate backup salt: %w", err)
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("generate backup nonce: %w", err)
	}
	const memory, iterations, parallelism = uint32(65536), uint32(3), uint8(4)
	key := argon2.IDKey([]byte(password), salt[:], iterations, memory, parallelism, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	keyID := hex.EncodeToString(mac.Sum(nil)[:4])
	baseName := ""
	if len(baseNames) > 0 {
		baseName = baseNames[0]
	}
	if len(baseName) > 255 || baseName != "" && (strings.ContainsAny(baseName, "/\\") || baseName != filepath.Base(baseName)) {
		return nil, fmt.Errorf("%w: encrypted base file name is invalid", ErrInvalidArchive)
	}
	header := make([]byte, 55+len(baseName))
	copy(header[:5], "BKUP1")
	copy(header[5:21], salt[:])
	putUint32(header[21:25], memory)
	putUint32(header[25:29], iterations)
	putUint32(header[29:33], uint32(parallelism))
	copy(header[33:45], nonce[:])
	copy(header[45:53], keyID)
	header[53] = byte(len(baseName) >> 8)
	header[54] = byte(len(baseName))
	copy(header[55:], baseName)
	ciphertext := gcm.Seal(nil, nonce[:], plain, header)
	return append(header, ciphertext...), nil
}

func encryptedBaseName(data []byte) (string, error) {
	if len(data) < 55+16 || string(data[:5]) != "BKUP1" {
		return "", fmt.Errorf("%w: encrypted header is truncated", ErrInvalidArchive)
	}
	baseLength := int(data[53])<<8 | int(data[54])
	if baseLength > 255 || len(data) < 55+baseLength+16 {
		return "", fmt.Errorf("%w: encrypted header is truncated", ErrInvalidArchive)
	}
	name := string(data[55 : 55+baseLength])
	if baseLength > 0 && (filepath.Base(name) != name || strings.ContainsAny(name, "/\\") || strings.ContainsRune(name, 0)) {
		return "", fmt.Errorf("%w: encrypted base file name is invalid", ErrInvalidArchive)
	}
	return name, nil
}

// IncrementalBaseName reads the base reference without decrypting an archive.
func IncrementalBaseName(filename string) (string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	var prefix [5]byte
	if _, err := io.ReadFull(file, prefix[:]); err != nil {
		return "", fmt.Errorf("read backup header: %w", err)
	}
	if string(prefix[:]) == "BKUP1" {
		var header [55]byte
		copy(header[:5], prefix[:])
		if _, err := io.ReadFull(file, header[5:]); err != nil {
			return "", fmt.Errorf("read encrypted backup header: %w", err)
		}
		baseLength := int(header[53])<<8 | int(header[54])
		if baseLength > 255 {
			return "", fmt.Errorf("%w: encrypted base length is invalid", ErrInvalidArchive)
		}
		name := make([]byte, baseLength)
		if _, err := io.ReadFull(file, name); err != nil {
			return "", fmt.Errorf("read encrypted base reference: %w", err)
		}
		if baseLength > 0 && (filepath.Base(string(name)) != string(name) || strings.ContainsAny(string(name), "/\\")) {
			return "", fmt.Errorf("%w: encrypted base reference is invalid", ErrInvalidArchive)
		}
		return string(name), nil
	}
	manifest, err := Verify(context.Background(), filename, "")
	if err != nil {
		return "", err
	}
	if manifest.Type != "incremental" {
		return "", fmt.Errorf("%w: rolling archive is not incremental", ErrInvalidArchive)
	}
	return manifest.BaseBackup, nil
}

func decryptArchive(data []byte, password string) ([]byte, error) {
	baseName, err := encryptedBaseName(data)
	if err != nil {
		return nil, err
	}
	baseLength := len(baseName)
	memory, iterations, parallelism := getUint32(data[21:25]), getUint32(data[25:29]), getUint32(data[29:33])
	if memory < 8192 || memory > 65536 || iterations < 1 || iterations > 3 || parallelism < 1 || parallelism > 4 || memory < 8*parallelism {
		return nil, fmt.Errorf("%w: encrypted header parameters are outside supported limits", ErrInvalidArchive)
	}
	key := argon2.IDKey([]byte(password), data[5:21], iterations, memory, uint8(parallelism), 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	if !hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil)[:4])), data[45:53]) {
		return nil, errors.New("invalid backup password")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, data[33:45], data[55+baseLength:], data[:55+baseLength])
	if err != nil {
		return nil, errors.New("invalid backup password or corrupted archive")
	}
	return plain, nil
}

func putUint32(dst []byte, value uint32) {
	dst[0], dst[1], dst[2], dst[3] = byte(value>>24), byte(value>>16), byte(value>>8), byte(value)
}

func getUint32(src []byte) uint32 {
	return uint32(src[0])<<24 | uint32(src[1])<<16 | uint32(src[2])<<8 | uint32(src[3])
}
