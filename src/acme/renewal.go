package acme

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/apimgr/dict/src/config"
)

const certificateRenewalWindow = 30 * 24 * time.Hour

// ManagedCertificateForRenewal loads an app-managed certificate and reports whether it is within its fixed renewal window.
func ManagedCertificateForRenewal(configDirectory, domain string, now time.Time) (tls.Certificate, bool, error) {
	domains, err := normalizeDomains([]string{domain})
	if err != nil {
		return tls.Certificate{}, false, err
	}
	directory, err := config.SafeFilePath(configDirectory, filepath.Join("ssl", "letsencrypt", domains[0]))
	if err != nil {
		return tls.Certificate{}, false, errors.New("managed certificate path is invalid")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(directory, "fullchain.pem"), filepath.Join(directory, "privkey.pem"))
	if err != nil {
		if os.IsNotExist(err) {
			return tls.Certificate{}, false, nil
		}
		return tls.Certificate{}, false, errors.New("managed certificate pair is unavailable")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname(domains[0]) != nil {
		return tls.Certificate{}, false, errors.New("managed certificate is invalid")
	}
	pair.Leaf = leaf
	return pair, !leaf.NotAfter.After(now.Add(certificateRenewalWindow)), nil
}
