package acme

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/apimgr/dict/src/config"
	acmeapi "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/registration"
)

var accountLocks sync.Map

// ObtainOptions configures one Let's Encrypt certificate request.
type ObtainOptions struct {
	ConfigDirectory string
	Email           string
	Domains         []string
	UserAgent       string
	Staging         bool
	Challenge       string
	DNSProvider     string
	DNSCredentials  map[string]string
	HTTPProvider    challenge.Provider
	TLSALPNProvider challenge.Provider
}

// Obtain creates or reuses the ACME account and saves a managed certificate.
func Obtain(ctx context.Context, options ObtainOptions) (tls.Certificate, error) {
	if ctx == nil {
		return tls.Certificate{}, errors.New("ACME request context is required")
	}
	if strings.TrimSpace(options.ConfigDirectory) == "" || strings.TrimSpace(options.Email) == "" {
		return tls.Certificate{}, errors.New("ACME configuration directory and email are required")
	}
	domains, err := normalizeDomains(options.Domains)
	if err != nil {
		return tls.Certificate{}, err
	}
	lockValue, _ := accountLocks.LoadOrStore(filepath.Clean(options.ConfigDirectory), &sync.Mutex{})
	lock := lockValue.(*sync.Mutex)
	lock.Lock()
	defer lock.Unlock()

	accountDirectory, err := config.SafeFilePath(filepath.Join(options.ConfigDirectory, "ssl"), filepath.Join("letsencrypt", "account"))
	if err != nil {
		return tls.Certificate{}, errors.New("ACME account path is invalid")
	}
	user, err := loadOrCreateAccount(accountDirectory, options.Email)
	if err != nil {
		return tls.Certificate{}, err
	}
	legoConfig := lego.NewConfig(user)
	legoConfig.UserAgent = strings.TrimSpace(options.UserAgent)
	if options.Staging {
		legoConfig.CADirURL = lego.DirectoryURLLetsEncryptStaging
	}
	client, err := lego.NewClient(legoConfig)
	if err != nil {
		return tls.Certificate{}, errors.New("cannot create ACME client")
	}
	if err := configureChallenge(client, options); err != nil {
		return tls.Certificate{}, err
	}
	if user.registration == nil {
		account, registerErr := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if registerErr != nil {
			return tls.Certificate{}, errors.New("ACME account registration failed")
		}
		user.registration = account
		if err := saveRegistration(accountDirectory, account); err != nil {
			return tls.Certificate{}, fmt.Errorf("save ACME account registration: %w", err)
		}
	}
	resource, err := client.Certificate.Obtain(ctx, certificate.ObtainRequest{
		Domains: domains,
		KeyType: certcrypto.EC256,
		Bundle:  true,
	})
	if err != nil {
		return tls.Certificate{}, errors.New("ACME certificate request failed")
	}
	pair, err := tls.X509KeyPair(resource.Certificate, resource.PrivateKey)
	if err != nil {
		return tls.Certificate{}, errors.New("ACME returned an invalid certificate pair")
	}
	if err := saveManagedCertificate(options.ConfigDirectory, domains[0], resource.Certificate, resource.PrivateKey); err != nil {
		return tls.Certificate{}, fmt.Errorf("save managed ACME certificate: %w", err)
	}
	return pair, nil
}

func configureChallenge(client *lego.Client, options ObtainOptions) error {
	switch strings.ToLower(strings.TrimSpace(options.Challenge)) {
	case "http-01":
		if options.HTTPProvider == nil {
			return errors.New("HTTP-01 challenge provider is required")
		}
		if err := client.Challenge.SetHTTP01Provider(options.HTTPProvider); err != nil {
			return errors.New("cannot configure HTTP-01 challenge provider")
		}
	case "tls-alpn-01":
		if options.TLSALPNProvider == nil {
			return errors.New("TLS-ALPN-01 challenge provider is required")
		}
		if err := client.Challenge.SetTLSALPN01Provider(options.TLSALPNProvider); err != nil {
			return errors.New("cannot configure TLS-ALPN-01 challenge provider")
		}
	case "dns-01":
		provider, err := NewDNSProvider(options.DNSProvider, options.DNSCredentials)
		if err != nil {
			return errors.New("DNS-01 challenge provider validation failed")
		}
		if err := client.Challenge.SetDNS01Provider(provider); err != nil {
			return errors.New("cannot configure DNS-01 challenge provider")
		}
	default:
		return errors.New("unsupported ACME challenge type")
	}
	return nil
}

func normalizeDomains(domains []string) ([]string, error) {
	result := make([]string, 0, len(domains))
	seen := make(map[string]bool, len(domains))
	for _, value := range domains {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
		if domain == "" || strings.ContainsAny(domain, "/\\\x00") {
			return nil, errors.New("ACME certificate domain is invalid")
		}
		if parsed, err := url.Parse("https://" + domain); err != nil || parsed.Hostname() != domain || parsed.User != nil {
			return nil, errors.New("ACME certificate domain is invalid")
		}
		if !seen[domain] {
			seen[domain] = true
			result = append(result, domain)
		}
	}
	if len(result) == 0 {
		return nil, errors.New("at least one ACME certificate domain is required")
	}
	return result, nil
}

type accountUser struct {
	email        string
	privateKey   crypto.Signer
	registration *acmeapi.ExtendedAccount
}

func (u *accountUser) GetEmail() string { return u.email }

func (u *accountUser) GetRegistration() *acmeapi.ExtendedAccount { return u.registration }

func (u *accountUser) GetPrivateKey() crypto.Signer { return u.privateKey }

func loadOrCreateAccount(directory, email string) (*accountUser, error) {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(directory, 0700); err != nil {
			return nil, err
		}
	}
	keyPath := filepath.Join(directory, "account.key")
	keyData, err := os.ReadFile(keyPath)
	if err == nil {
		block, _ := pem.Decode(keyData)
		if block == nil || block.Type != "PRIVATE KEY" {
			return nil, errors.New("ACME account key is invalid")
		}
		key, parseErr := x509.ParsePKCS8PrivateKey(block.Bytes)
		if parseErr != nil {
			return nil, errors.New("ACME account key is invalid")
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("ACME account key is not a signing key")
		}
		user := &accountUser{email: email, privateKey: signer}
		if err := loadRegistration(directory, user); err != nil {
			return nil, err
		}
		return user, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, errors.New("cannot generate ACME account key")
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errors.New("cannot encode ACME account key")
	}
	keyData = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
	if err := writePrivateFile(keyPath, keyData); err != nil {
		return nil, fmt.Errorf("save ACME account key: %w", err)
	}
	return &accountUser{email: email, privateKey: key}, nil
}

func loadRegistration(directory string, user *accountUser) error {
	data, err := os.ReadFile(filepath.Join(directory, "registration.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var account acmeapi.ExtendedAccount
	if err := json.Unmarshal(data, &account); err != nil || account.Location == "" {
		return errors.New("ACME account registration is invalid")
	}
	user.registration = &account
	return nil
}

func saveRegistration(directory string, account *acmeapi.ExtendedAccount) error {
	data, err := json.Marshal(account)
	if err != nil {
		return err
	}
	return writePrivateFile(filepath.Join(directory, "registration.json"), append(data, '\n'))
}

func saveManagedCertificate(configDirectory, domain string, certificate, privateKey []byte) error {
	if strings.ContainsAny(domain, "/\\\x00") || domain == "." || domain == ".." {
		return errors.New("certificate domain path is invalid")
	}
	directory, err := config.SafeFilePath(filepath.Join(configDirectory, "ssl"), filepath.Join("letsencrypt", domain))
	if err != nil {
		return errors.New("certificate domain path is invalid")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(directory, 0700); err != nil {
			return err
		}
	}
	if err := writePrivateFile(filepath.Join(directory, "fullchain.pem"), certificate); err != nil {
		return err
	}
	if err := writePrivateFile(filepath.Join(directory, "privkey.pem"), privateKey); err != nil {
		return err
	}
	return nil
}

func writePrivateFile(path string, data []byte) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".acme-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if runtime.GOOS != "windows" {
		if err := file.Chmod(0600); err != nil {
			_ = file.Close()
			return err
		}
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	return nil
}
