package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

const maxResearcherPGPKeyBytes = 64 * 1024

func normalizeResearcherPGPKey(ctx context.Context, value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	var key []byte
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		fetched, err := fetchResearcherPGPKey(ctx, value)
		if err != nil {
			return nil, err
		}
		key = fetched
	} else {
		key = []byte(value)
	}
	if _, err := parseSecurityPGPPublicKey(key); err != nil {
		return nil, fmt.Errorf("researcher OpenPGP key is invalid: %w", err)
	}
	return bytes.TrimSpace(key), nil
}

func fetchResearcherPGPKey(ctx context.Context, value string) ([]byte, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errors.New("researcher OpenPGP key URL must be an HTTPS URL without credentials or fragment")
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return nil, errors.New("researcher OpenPGP key URL port is invalid")
	}
	addresses, err := resolvePublicPGPHost(ctx, host)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(dialContext context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			for _, address := range addresses {
				connection, dialErr := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dialContext, network, net.JoinHostPort(address.String(), port))
				if dialErr == nil {
					return connection, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	client := &http.Client{
		Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("researcher OpenPGP key URL redirects are not allowed")
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, errors.New("researcher OpenPGP key URL is invalid")
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch researcher OpenPGP key: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("researcher OpenPGP key server returned HTTP %d", response.StatusCode)
	}
	key, err := io.ReadAll(io.LimitReader(response.Body, maxResearcherPGPKeyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read researcher OpenPGP key: %w", err)
	}
	if len(key) > maxResearcherPGPKeyBytes {
		return nil, errors.New("researcher OpenPGP key exceeds its maximum size")
	}
	return key, nil
}

func resolvePublicPGPHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		if !publicPGPAddress(address) {
			return nil, errors.New("researcher OpenPGP key URL host is not public")
		}
		return []netip.Addr{address}, nil
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return nil, errors.New("researcher OpenPGP key URL host could not be resolved")
	}
	for _, address := range addresses {
		if !publicPGPAddress(address) {
			return nil, errors.New("researcher OpenPGP key URL host resolves to a non-public address")
		}
	}
	return addresses, nil
}

func publicPGPAddress(address netip.Addr) bool {
	return address.IsValid() && address.IsGlobalUnicast() && !address.IsPrivate() && !address.IsLoopback() && !address.IsLinkLocalUnicast() && !address.IsMulticast() && !address.IsUnspecified()
}

func readSecurityPGPPublicKey(path string) ([]byte, error) {
	if path == "" {
		return nil, os.ErrNotExist
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("security PGP public key is not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read security PGP public key: %w", err)
	}
	if _, err := parseSecurityPGPPublicKey(data); err != nil {
		return nil, err
	}
	return data, nil
}

func parseSecurityPGPPublicKey(data []byte) (openpgp.EntityList, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse OpenPGP public key: %w", err)
	}
	if len(entities) != 1 || entities[0] == nil || entities[0].PrimaryKey == nil {
		return nil, errors.New("OpenPGP key must contain exactly one public identity")
	}
	if entities[0].PrivateKey != nil {
		return nil, errors.New("security PGP key file must not contain private key material")
	}
	return entities, nil
}

func encryptSecurityPGP(publicKey, plaintext []byte) ([]byte, error) {
	entities, err := parseSecurityPGPPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	var ciphertext bytes.Buffer
	writer, err := armor.Encode(&ciphertext, openpgp.MessageType, nil)
	if err != nil {
		return nil, fmt.Errorf("initialize OpenPGP armor: %w", err)
	}
	message, err := openpgp.Encrypt(writer, entities, nil, nil, nil)
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("initialize OpenPGP encryption: %w", err)
	}
	if _, err := message.Write(plaintext); err != nil {
		_ = message.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("encrypt security report: %w", err)
	}
	if err := message.Close(); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("finish security report encryption: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("finish OpenPGP armor: %w", err)
	}
	return io.ReadAll(&ciphertext)
}
