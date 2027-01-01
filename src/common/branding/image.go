package branding

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const MaxImageSize = 256 << 10
const remoteCacheAge = 24 * time.Hour

var allowedImageTypes = map[string]struct{}{
	"image/png": {}, "image/jpeg": {}, "image/webp": {}, "image/x-icon": {}, "image/svg+xml": {},
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"),
}

type Image struct {
	Data      []byte
	MediaType string
}

type remoteCacheMetadata struct {
	MediaType string    `json:"media_type"`
	StoredAt  time.Time `json:"stored_at"`
}

type pinnedFetcher struct {
	mu      sync.RWMutex
	address map[string]netip.Addr
	client  *http.Client
}

func Resolve(ctx context.Context, source, assetDir string) (Image, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return Image{}, errors.New("image source is empty")
	}
	if strings.HasPrefix(strings.ToLower(source), "data:") {
		return decodeDataURI(source)
	}
	if strings.Contains(source, "://") {
		return fetchRemote(ctx, source)
	}
	return readAsset(source, assetDir)
}

func ResolveCached(ctx context.Context, source, assetDir, cacheDir string) (Image, error) {
	parsed, err := url.Parse(strings.TrimSpace(source))
	if err != nil || parsed.Scheme != "https" {
		return Resolve(ctx, source, assetDir)
	}
	if !filepath.IsAbs(cacheDir) {
		return Image{}, errors.New("branding cache directory must be absolute")
	}
	if err := prepareRemoteCacheDir(cacheDir); err != nil {
		return Image{}, errors.New("branding cache directory is unavailable")
	}
	digest := sha256.Sum256([]byte(source))
	key := hex.EncodeToString(digest[:])
	dataPath := filepath.Join(cacheDir, key+".asset")
	metadataPath := filepath.Join(cacheDir, key+".json")
	if image, ok := readRemoteCache(dataPath, metadataPath); ok {
		return image, nil
	}
	image, err := fetchRemote(ctx, source)
	if err != nil {
		return Image{}, err
	}
	if err := writeRemoteCache(cacheDir, dataPath, metadataPath, image); err != nil {
		return Image{}, errors.New("remote image cache could not be written")
	}
	return image, nil
}

func readRemoteCache(dataPath, metadataPath string) (Image, bool) {
	metadataBytes, err := os.ReadFile(metadataPath)
	if err != nil {
		return Image{}, false
	}
	var metadata remoteCacheMetadata
	if json.Unmarshal(metadataBytes, &metadata) != nil || metadata.StoredAt.IsZero() || time.Since(metadata.StoredAt) < 0 || time.Since(metadata.StoredAt) >= remoteCacheAge {
		return Image{}, false
	}
	data, err := os.ReadFile(dataPath)
	if err != nil {
		return Image{}, false
	}
	image, err := validateImage(data, metadata.MediaType)
	return image, err == nil
}

func writeRemoteCache(cacheDir, dataPath, metadataPath string, image Image) error {
	if err := prepareRemoteCacheDir(cacheDir); err != nil {
		return err
	}
	metadata, err := json.Marshal(remoteCacheMetadata{MediaType: image.MediaType, StoredAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	for _, file := range []struct {
		path string
		data []byte
	}{{dataPath, image.Data}, {metadataPath, metadata}} {
		temporary, err := os.CreateTemp(cacheDir, ".branding-image-*")
		if err != nil {
			return err
		}
		name := temporary.Name()
		writeErr := temporary.Chmod(0o600)
		if writeErr == nil {
			_, writeErr = temporary.Write(file.data)
		}
		if writeErr == nil {
			writeErr = temporary.Sync()
		}
		closeErr := temporary.Close()
		if writeErr != nil {
			_ = os.Remove(name)
			return writeErr
		}
		if closeErr != nil {
			_ = os.Remove(name)
			return closeErr
		}
		if err := os.Rename(name, file.path); err != nil {
			_ = os.Remove(name)
			return err
		}
	}
	return nil
}

func prepareRemoteCacheDir(cacheDir string) error {
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(cacheDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("branding cache path is not a directory")
	}
	if err := os.Chmod(cacheDir, 0o700); err != nil {
		return err
	}
	return nil
}

func decodeDataURI(raw string) (Image, error) {
	comma := strings.IndexByte(raw, ',')
	if comma < 0 {
		return Image{}, errors.New("invalid image data URI")
	}
	metadata := raw[5:comma]
	parts := strings.Split(metadata, ";")
	mediaType := strings.ToLower(strings.TrimSpace(parts[0]))
	if _, ok := allowedImageTypes[mediaType]; !ok {
		return Image{}, errors.New("unsupported image type")
	}
	encoded := raw[comma+1:]
	var data []byte
	var err error
	if len(parts) > 1 && strings.EqualFold(parts[len(parts)-1], "base64") {
		if len(encoded) > base64.StdEncoding.EncodedLen(MaxImageSize) {
			return Image{}, errors.New("image exceeds the 256 KiB limit")
		}
		data, err = base64.StdEncoding.DecodeString(encoded)
	} else {
		var decoded string
		decoded, err = url.PathUnescape(encoded)
		data = []byte(decoded)
	}
	if err != nil || len(data) == 0 || len(data) > MaxImageSize {
		return Image{}, errors.New("invalid image data URI")
	}
	return validateImage(data, mediaType)
}

func readAsset(name, assetDir string) (Image, error) {
	if name == "." || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) || !filepath.IsAbs(assetDir) {
		return Image{}, errors.New("invalid image asset name")
	}
	extension := strings.ToLower(filepath.Ext(name))
	if extension != ".png" && extension != ".jpg" && extension != ".jpeg" && extension != ".webp" && extension != ".ico" && extension != ".svg" {
		return Image{}, errors.New("unsupported image asset type")
	}
	path := filepath.Join(assetDir, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > MaxImageSize {
		return Image{}, errors.New("image asset is unavailable")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > MaxImageSize {
		return Image{}, errors.New("image asset is unavailable")
	}
	mediaType := mime.TypeByExtension(extension)
	if extension == ".svg" {
		mediaType = "image/svg+xml"
	}
	if extension == ".ico" {
		mediaType = "image/x-icon"
	}
	return validateImage(data, mediaType)
}

func validateImage(data []byte, declaredType string) (Image, error) {
	if len(data) == 0 || len(data) > MaxImageSize {
		return Image{}, errors.New("image exceeds the 256 KiB limit")
	}
	mediaType, _, err := mime.ParseMediaType(declaredType)
	if err != nil {
		return Image{}, errors.New("invalid image type")
	}
	mediaType = strings.ToLower(mediaType)
	if _, ok := allowedImageTypes[mediaType]; !ok {
		return Image{}, errors.New("unsupported image type")
	}
	if !matchesImageType(data, mediaType) {
		return Image{}, errors.New("image content does not match its type")
	}
	if mediaType == "image/svg+xml" {
		if err := validateSVG(data); err != nil {
			return Image{}, err
		}
	}
	return Image{Data: append([]byte(nil), data...), MediaType: mediaType}, nil
}

func validateSVG(data []byte) error {
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	rootSeen := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			if rootSeen {
				return nil
			}
			return errors.New("invalid SVG image")
		}
		if err != nil {
			return errors.New("invalid SVG image")
		}
		element, ok := token.(xml.StartElement)
		if !ok {
			if _, directive := token.(xml.Directive); directive {
				return errors.New("SVG directives are not allowed")
			}
			continue
		}
		name := strings.ToLower(element.Name.Local)
		if !rootSeen {
			if name != "svg" {
				return errors.New("invalid SVG image")
			}
			rootSeen = true
		}
		if name == "script" || name == "foreignobject" {
			return errors.New("active SVG content is not allowed")
		}
		for _, attribute := range element.Attr {
			key := strings.ToLower(attribute.Name.Local)
			value := strings.TrimSpace(attribute.Value)
			if strings.HasPrefix(key, "on") || strings.Contains(strings.ToLower(value), "url(") {
				return errors.New("active SVG content is not allowed")
			}
			if key == "href" && value != "" && !strings.HasPrefix(value, "#") {
				return errors.New("external SVG references are not allowed")
			}
		}
	}
}

func matchesImageType(data []byte, mediaType string) bool {
	switch mediaType {
	case "image/png":
		return len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n"
	case "image/jpeg":
		return len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff
	case "image/webp":
		return len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
	case "image/x-icon":
		return len(data) >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0
	case "image/svg+xml":
		return true
	default:
		return false
	}
}

func fetchRemote(ctx context.Context, raw string) (Image, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return Image{}, errors.New("invalid remote image URL")
	}
	fetcher := &pinnedFetcher{address: make(map[string]netip.Addr)}
	fetcher.client = &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DialContext: fetcher.dialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second, DisableKeepAlives: true},
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many image redirects")
			}
			return fetcher.pin(request.Context(), request.URL)
		},
	}
	if err := fetcher.pin(ctx, parsed); err != nil {
		return Image{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return Image{}, errors.New("invalid remote image request")
	}
	response, err := fetcher.client.Do(request)
	if err != nil {
		return Image{}, errors.New("remote image fetch failed")
	}
	defer func() {
		_ = response.Body.Close()
	}()
	if response.StatusCode != http.StatusOK || response.ContentLength > MaxImageSize {
		return Image{}, errors.New("remote image response was rejected")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, MaxImageSize+1))
	if err != nil || len(data) == 0 || len(data) > MaxImageSize {
		return Image{}, errors.New("remote image response was rejected")
	}
	return validateImage(data, response.Header.Get("Content-Type"))
}

func (fetcher *pinnedFetcher) pin(ctx context.Context, target *url.URL) error {
	if target == nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil {
		return errors.New("invalid remote image URL")
	}
	host := strings.ToLower(strings.TrimSuffix(target.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return errors.New("remote image destination is not public")
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return errors.New("remote image destination could not be resolved")
	}
	for _, address := range addresses {
		if !publicAddress(address) {
			return errors.New("remote image destination is not public")
		}
	}
	fetcher.mu.Lock()
	fetcher.address[host] = addresses[0]
	fetcher.mu.Unlock()
	return nil
}

func publicAddress(address netip.Addr) bool {
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() || address.Is4In6() {
		return false
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func (fetcher *pinnedFetcher) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port == "" {
		return nil, errors.New("remote image connection was rejected")
	}
	if portNumber, parseErr := strconv.Atoi(port); parseErr != nil || portNumber < 1 || portNumber > 65535 {
		return nil, errors.New("remote image connection was rejected")
	}
	fetcher.mu.RLock()
	ip, ok := fetcher.address[strings.ToLower(strings.TrimSuffix(host, "."))]
	fetcher.mu.RUnlock()
	if !ok {
		return nil, errors.New("remote image destination was not validated")
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
}
