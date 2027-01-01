package notify

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/netip"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

func TestEmailSenderAddressReportsOnlyAvailableRelay(t *testing.T) {
	var unavailable *EmailSender
	if got := unavailable.Address(); got != "" {
		t.Fatalf("unavailable SMTP address = %q, want empty", got)
	}
	sender := &EmailSender{addr: "smtp.example.test:587"}
	if got := sender.Address(); got != "smtp.example.test:587" {
		t.Fatalf("SMTP address = %q, want probed relay", got)
	}
}

func TestBuildMessageIncludesRequiredHeadersAndAlternativeBodies(t *testing.T) {
	sender := &EmailSender{config: EmailConfig{FromName: "Dictionär", FromEmail: "no-reply@example.test", FQDN: "example.test"}}
	body, err := sender.buildMessage(EmailMessage{
		To: "owner@example.test", ReplyTo: "reporter@example.test", Subject: "Résumé reçu",
		Text: "Plain message", HTML: "<p>Plain message</p>",
	}, time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := textproto.NewReader(bufio.NewReader(strings.NewReader(string(body)))).ReadMIMEHeader()
	if err != nil {
		t.Fatal(err)
	}
	if reader.Get("MIME-Version") != "1.0" || reader.Get("Auto-Submitted") != "auto-generated" || reader.Get("Reply-To") != "reporter@example.test" {
		t.Fatalf("required headers = %#v", reader)
	}
	decoded, err := new(mime.WordDecoder).DecodeHeader(reader.Get("Subject"))
	if err != nil || decoded != "Résumé reçu" {
		t.Fatalf("decoded subject = %q, error = %v", decoded, err)
	}
	from, err := mail.ParseAddress(reader.Get("From"))
	if err != nil || from.Name != "Dictionär" || from.Address != "no-reply@example.test" {
		t.Fatalf("decoded From = %#v, error = %v", from, err)
	}
	mediaType, params, err := mime.ParseMediaType(reader.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatalf("Content-Type = %q, error = %v", mediaType, err)
	}
	multipartReader := multipart.NewReader(strings.NewReader(string(body)[strings.Index(string(body), "\r\n\r\n")+4:]), params["boundary"])
	for index, expected := range []string{"text/plain", "text/html"} {
		part, err := multipartReader.NextRawPart()
		if err != nil {
			t.Fatal(err)
		}
		partType, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil || partType != expected || part.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
			t.Fatalf("part %d headers = %#v, error = %v", index, part.Header, err)
		}
		content, err := io.ReadAll(part)
		if err != nil || len(strings.TrimSpace(string(content))) == 0 {
			t.Fatalf("part %d is empty or unreadable: %v", index, err)
		}
	}
	if _, err := multipartReader.NextPart(); err == nil {
		t.Fatal("unexpected third message part")
	}
}

func TestBuildMessageSupportsPlainTextOnlyBodies(t *testing.T) {
	sender := &EmailSender{config: EmailConfig{FromName: "dict", FromEmail: "no-reply@example.test", FQDN: "example.test"}}
	body, err := sender.buildMessage(EmailMessage{
		To: "owner@example.test", Subject: "[dict contact] Report", Text: "Message: <script>", TextOnly: true,
	}, time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	header, content, found := strings.Cut(string(body), "\r\n\r\n")
	if !found || !strings.Contains(header, "Content-Type: text/plain; charset=UTF-8") || strings.Contains(header, "multipart/") {
		t.Fatalf("plain-text message headers = %q", header)
	}
	if !strings.Contains(content, "Message: <script>") || strings.Contains(content, "Content-Type: text/html") {
		t.Fatalf("plain-text message body = %q", content)
	}
}

func TestBuildMessageCarriesEncryptedAttachmentInMultipartMessage(t *testing.T) {
	sender := &EmailSender{config: EmailConfig{FromName: "dict", FromEmail: "no-reply@example.test", FQDN: "example.test"}}
	ciphertext := []byte{0x00, 0x01, 0x02, 0xff, 0x10}
	body, err := sender.buildMessage(EmailMessage{
		To: "security@example.test", Subject: "Encrypted report received", Text: "The report is attached as an AES-encrypted file.",
		TextOnly: true, Attachments: []EmailAttachment{{Filename: "security-report.asc", ContentType: "application/pgp-encrypted", Data: ciphertext}},
	}, time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	header, content, found := strings.Cut(string(body), "\r\n\r\n")
	if !found {
		t.Fatal("MIME headers are missing")
	}
	messageHeaders, err := textproto.NewReader(bufio.NewReader(strings.NewReader(header + "\r\n\r\n"))).ReadMIMEHeader()
	if err != nil {
		t.Fatal(err)
	}
	mediaType, params, err := mime.ParseMediaType(messageHeaders.Get("Content-Type"))
	if err != nil || mediaType != "multipart/mixed" {
		t.Fatalf("message Content-Type = %q, error = %v", mediaType, err)
	}
	multipartReader := multipart.NewReader(strings.NewReader(content), params["boundary"])
	bodyPart, err := multipartReader.NextRawPart()
	if err != nil {
		t.Fatal(err)
	}
	bodyText, err := io.ReadAll(bodyPart)
	if err != nil || !strings.Contains(string(bodyText), "AES-encrypted") {
		t.Fatalf("message text = %q, error = %v", bodyText, err)
	}
	attachmentPart, err := multipartReader.NextRawPart()
	if err != nil {
		t.Fatal(err)
	}
	attachmentType, _, err := mime.ParseMediaType(attachmentPart.Header.Get("Content-Type"))
	if err != nil || attachmentType != "application/pgp-encrypted" || attachmentPart.Header.Get("Content-Transfer-Encoding") != "base64" {
		t.Fatalf("attachment headers = %#v, error = %v", attachmentPart.Header, err)
	}
	disposition, params, err := mime.ParseMediaType(attachmentPart.Header.Get("Content-Disposition"))
	if err != nil || disposition != "attachment" || params["filename"] != "security-report.asc" {
		t.Fatalf("attachment disposition = %#v, error = %v", attachmentPart.Header, err)
	}
	encoded, err := io.ReadAll(attachmentPart)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || string(decoded) != string(ciphertext) {
		t.Fatalf("attachment bytes = %x, error = %v", decoded, err)
	}
	if _, err := multipartReader.NextRawPart(); err == nil {
		t.Fatal("unexpected extra MIME part")
	}
}

func TestBuildMessageCarriesPGPEncryptedBodyAsPGPMIME(t *testing.T) {
	sender := &EmailSender{config: EmailConfig{FromName: "dict", FromEmail: "no-reply@example.test", FQDN: "example.test"}}
	ciphertext := []byte("-----BEGIN PGP MESSAGE-----\nopaque\n-----END PGP MESSAGE-----\n")
	body, err := sender.buildMessage(EmailMessage{
		To: "security@example.test", Subject: "Encrypted report received", TextOnly: true, PGPEncrypted: ciphertext,
	}, time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	header, content, found := strings.Cut(string(body), "\r\n\r\n")
	if !found {
		t.Fatal("MIME headers are missing")
	}
	messageHeaders, err := textproto.NewReader(bufio.NewReader(strings.NewReader(header + "\r\n\r\n"))).ReadMIMEHeader()
	if err != nil {
		t.Fatal(err)
	}
	mediaType, params, err := mime.ParseMediaType(messageHeaders.Get("Content-Type"))
	if err != nil || mediaType != "multipart/encrypted" || params["protocol"] != "application/pgp-encrypted" {
		t.Fatalf("message Content-Type = %q, error = %v", messageHeaders.Get("Content-Type"), err)
	}
	parts := multipart.NewReader(strings.NewReader(content), params["boundary"])
	versionPart, err := parts.NextRawPart()
	if err != nil || versionPart.Header.Get("Content-Type") != "application/pgp-encrypted" {
		t.Fatalf("PGP/MIME version part = %#v, error = %v", versionPart, err)
	}
	version, err := io.ReadAll(versionPart)
	if err != nil || strings.TrimSpace(string(version)) != "Version: 1" {
		t.Fatalf("PGP/MIME version = %q, error = %v", version, err)
	}
	encryptedPart, err := parts.NextRawPart()
	if err != nil || encryptedPart.Header.Get("Content-Type") != "application/octet-stream; name=\"encrypted.asc\"" || encryptedPart.Header.Get("Content-Transfer-Encoding") != "base64" {
		t.Fatalf("encrypted PGP/MIME part = %#v, error = %v", encryptedPart, err)
	}
	decoded, err := io.ReadAll(encryptedPart)
	if err != nil {
		t.Fatal(err)
	}
	contentBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(decoded)))
	if err != nil || string(contentBytes) != string(ciphertext) {
		t.Fatalf("encrypted MIME payload = %q, error = %v", contentBytes, err)
	}
	if _, err := parts.NextRawPart(); err == nil {
		t.Fatal("unexpected third PGP/MIME part")
	}
}

func TestEmailAttachmentRejectsHeaderAndPathInjection(t *testing.T) {
	for _, attachment := range []EmailAttachment{
		{Filename: "../report.asc", ContentType: "application/octet-stream", Data: []byte{1}},
		{Filename: "report\r\nBcc:bad", ContentType: "application/octet-stream", Data: []byte{1}},
		{Filename: "report.asc", ContentType: "application/octet-stream\r\nBcc:bad", Data: []byte{1}},
	} {
		if err := validateEmailAttachment(attachment); err == nil {
			t.Errorf("unsafe attachment was accepted: %#v", attachment)
		}
	}
}

func TestSendRejectsHeaderInjectionBeforeConnecting(t *testing.T) {
	sender := &EmailSender{config: EmailConfig{FromName: "dict", FromEmail: "no-reply@example.test", FQDN: "example.test"}, addr: "127.0.0.1:1"}
	err := sender.Send(context.Background(), EmailMessage{
		To: "owner@example.test", Subject: "valid\r\nBcc: attacker@example.test", Text: "body", HTML: "<p>body</p>",
	})
	if err == nil || !strings.Contains(err.Error(), "line break") {
		t.Fatalf("header injection error = %v", err)
	}
}

func TestSMTPPrivateAddressTLSVerificationPolicy(t *testing.T) {
	privateAddresses := []string{
		"10.1.2.3", "172.16.1.2", "192.168.1.2", "100.64.1.2", "127.0.0.1",
		"169.254.1.2", "::1", "fd00::1", "fe80::1",
	}
	for _, value := range privateAddresses {
		address := netip.MustParseAddr(value)
		if !privateSMTPAddress(address) {
			t.Errorf("private SMTP address %s was not classified private", value)
		}
	}
	for _, value := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		if privateSMTPAddress(netip.MustParseAddr(value)) {
			t.Errorf("public SMTP address %s was classified private", value)
		}
	}
	for _, host := range []string{"relay.example.test", "203.0.113.7"} {
		sender := &EmailSender{config: EmailConfig{Host: host}}
		if sender.tlsConfig().InsecureSkipVerify {
			t.Errorf("public or named relay %q skips certificate verification", host)
		}
	}
}

func TestSMTPAutoDetectionCandidateOrder(t *testing.T) {
	got := smtpHostCandidates("example.test", "192.168.1.1", "203.0.113.7")
	want := []string{"127.0.0.1", "172.17.0.1", "192.168.1.1", "example.test", "203.0.113.7", "mail.example.test", "smtp.example.test"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("SMTP candidates = %#v, want %#v", got, want)
	}
}

func TestSMTPImplicitTLSSelection(t *testing.T) {
	tests := []struct {
		mode string
		port int
		want bool
	}{
		{"auto", 25, false}, {"auto", 587, false}, {"auto", 465, true},
		{"tls", 25, true}, {"starttls", 465, false}, {"none", 465, false},
	}
	for _, test := range tests {
		if got := smtpUsesImplicitTLS(test.mode, test.port); got != test.want {
			t.Errorf("implicit TLS for %s/%d = %t, want %t", test.mode, test.port, got, test.want)
		}
	}
}

func TestSMTPStartTLSModeRequiresServerAdvertisement(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_, _ = io.WriteString(connection, "220 test SMTP\r\n")
		reader := bufio.NewReader(connection)
		_, _ = reader.ReadString('\n')
		_, _ = io.WriteString(connection, "250-test\r\n250 SIZE 1000000\r\n")
		_, _ = reader.ReadString('\n')
	}()
	sender := &EmailSender{
		config: EmailConfig{Host: "127.0.0.1", Port: 587, TLSMode: "starttls"},
		addr:   listener.Addr().String(),
	}
	client, err := sender.connect(context.Background())
	if client != nil {
		_ = client.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "does not offer STARTTLS") {
		t.Fatalf("STARTTLS requirement error = %v", err)
	}
	<-serverDone
}

func TestSMTPAutoOnPlainPortsStartsWithSMTPAndNegotiatesSTARTTLS(t *testing.T) {
	for _, port := range []int{25, 587} {
		for _, offerSTARTTLS := range []bool{false, true} {
			name := fmt.Sprintf("port_%d_starttls_%t", port, offerSTARTTLS)
			t.Run(name, func(t *testing.T) {
				certificate := testSMTPCertificate(t)
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = listener.Close() }()
				serverDone := make(chan error, 1)
				go func() {
					connection, acceptErr := listener.Accept()
					if acceptErr != nil {
						serverDone <- acceptErr
						return
					}
					defer func() { _ = connection.Close() }()
					reader := bufio.NewReader(connection)
					writer := bufio.NewWriter(connection)
					if _, err := io.WriteString(writer, "220 test SMTP\r\n"); err != nil {
						serverDone <- err
						return
					}
					if err := writer.Flush(); err != nil {
						serverDone <- err
						return
					}
					command, err := reader.ReadString('\n')
					if err != nil || !strings.HasPrefix(command, "EHLO ") {
						serverDone <- fmt.Errorf("first SMTP command = %q, error = %v", command, err)
						return
					}
					if offerSTARTTLS {
						_, err = io.WriteString(writer, "250-test\r\n250 STARTTLS\r\n")
					} else {
						_, err = io.WriteString(writer, "250 test without STARTTLS\r\n")
					}
					if err != nil || writer.Flush() != nil {
						serverDone <- fmt.Errorf("write SMTP capabilities: %v", err)
						return
					}
					if offerSTARTTLS {
						command, err = reader.ReadString('\n')
						if err != nil || strings.TrimSpace(command) != "STARTTLS" {
							serverDone <- fmt.Errorf("STARTTLS command = %q, error = %v", command, err)
							return
						}
						_, _ = io.WriteString(writer, "220 ready for TLS\r\n")
						_ = writer.Flush()
						tlsConnection := tls.Server(connection, &tls.Config{Certificates: []tls.Certificate{certificate}})
						if err := tlsConnection.Handshake(); err != nil {
							serverDone <- err
							return
						}
						reader = bufio.NewReader(tlsConnection)
						command, err = reader.ReadString('\n')
						if err != nil || !strings.HasPrefix(command, "EHLO ") {
							serverDone <- fmt.Errorf("post-TLS SMTP command = %q, error = %v", command, err)
							return
						}
						_, err = io.WriteString(tlsConnection, "250 test after STARTTLS\r\n")
						if err != nil {
							serverDone <- err
							return
						}
					}
					serverDone <- nil
				}()
				sender := &EmailSender{
					config: EmailConfig{Host: "127.0.0.1", Port: port, TLSMode: "auto"},
					addr:   listener.Addr().String(),
				}
				client, err := sender.connect(context.Background())
				if err != nil {
					if serverErr := <-serverDone; serverErr != nil {
						t.Fatalf("SMTP connect error: %v; server error: %v", err, serverErr)
					}
					t.Fatal(err)
				}
				_ = client.Close()
				if err := <-serverDone; err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestSMTPAutoNeverSendsAuthenticationWithoutTLS(t *testing.T) {
	for _, port := range []int{25, 587} {
		t.Run(fmt.Sprintf("port_%d", port), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = listener.Close() }()
			commands := make(chan []string, 1)
			go func() {
				connection, acceptErr := listener.Accept()
				if acceptErr != nil {
					commands <- []string{"accept error: " + acceptErr.Error()}
					return
				}
				defer func() { _ = connection.Close() }()
				reader := bufio.NewReader(connection)
				writer := bufio.NewWriter(connection)
				_, _ = io.WriteString(writer, "220 test SMTP\r\n")
				_ = writer.Flush()
				greeting, _ := reader.ReadString('\n')
				_, _ = io.WriteString(writer, "250-test\r\n250-AUTH PLAIN\r\n250 SIZE 1000000\r\n")
				_ = writer.Flush()
				remaining, _ := io.ReadAll(reader)
				commands <- []string{strings.TrimSpace(greeting), string(remaining)}
			}()
			sender := &EmailSender{
				config: EmailConfig{Host: "127.0.0.1", Port: port, TLSMode: "auto", Username: "user", Password: "password"},
				addr:   listener.Addr().String(),
			}
			client, err := sender.connect(context.Background())
			if client != nil {
				_ = client.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "authentication requires TLS") {
				t.Fatalf("cleartext authentication error = %v", err)
			}
			if got := <-commands; len(got) != 2 || !strings.HasPrefix(got[0], "EHLO ") || strings.Contains(strings.ToUpper(got[1]), "AUTH") {
				t.Fatalf("commands sent without TLS = %#v", got)
			}
		})
	}
}

func TestSMTPAutoOnPort465UsesImplicitTLS(t *testing.T) {
	certificate := testSMTPCertificate(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_, _ = io.WriteString(connection, "220 test SMTP\r\n")
		reader := bufio.NewReader(connection)
		_, _ = reader.ReadString('\n')
		_, _ = io.WriteString(connection, "250 test\r\n")
		_, _ = reader.ReadString('\n')
	}()
	sender := &EmailSender{
		config: EmailConfig{Host: "127.0.0.1", Port: 465, TLSMode: "auto"},
		addr:   listener.Addr().String(),
	}
	client, err := sender.connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	<-serverDone
}

func testSMTPCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func TestSendUsesOneRecipientAndConfiguredEnvelopeSender(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	commands := make(chan []string, 1)
	go func() {
		var recorded []string
		for connection := 0; connection < 1; connection++ {
			client, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			reader := bufio.NewReader(client)
			writer := bufio.NewWriter(client)
			_, _ = writer.WriteString("220 test SMTP\r\n")
			_ = writer.Flush()
			inData := false
			for {
				line, readErr := reader.ReadString('\n')
				if readErr != nil {
					_ = client.Close()
					break
				}
				line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
				if inData {
					if line == "." {
						inData = false
						_, _ = writer.WriteString("250 accepted\r\n")
					} else {
						recorded = append(recorded, line)
					}
					_ = writer.Flush()
					continue
				}
				switch {
				case strings.HasPrefix(line, "EHLO "):
					_, _ = writer.WriteString("250-test\r\n250 SIZE 1000000\r\n")
				case strings.HasPrefix(line, "MAIL FROM:") || strings.HasPrefix(line, "RCPT TO:"):
					recorded = append(recorded, line)
					_, _ = writer.WriteString("250 accepted\r\n")
				case line == "DATA":
					inData = true
					_, _ = writer.WriteString("354 continue\r\n")
				case line == "QUIT":
					_, _ = writer.WriteString("221 goodbye\r\n")
					_ = writer.Flush()
					_ = client.Close()
					commands <- recorded
				default:
					_, _ = writer.WriteString("250 accepted\r\n")
				}
				_ = writer.Flush()
				if line == "QUIT" {
					break
				}
			}
		}
	}()
	sender := &EmailSender{
		config: EmailConfig{Host: "127.0.0.1", Port: 25, TLSMode: "auto", FromName: "dict", FromEmail: "no-reply@example.test", FQDN: "example.test"},
		addr:   listener.Addr().String(),
	}
	if err := sender.Send(context.Background(), EmailMessage{
		To: "owner@example.test", ReplyTo: "reporter@example.test", Subject: "Report",
		Text: "Report body", HTML: "<p>Report body</p>",
	}); err != nil {
		t.Fatal(err)
	}
	got := <-commands
	if len(got) < 3 || got[0] != "MAIL FROM:<no-reply@example.test>" || got[1] != "RCPT TO:<owner@example.test>" {
		t.Fatalf("SMTP envelope = %#v", got)
	}
	joined := strings.Join(got, "\n")
	if strings.Contains(joined, "RCPT TO:<reporter@example.test>") || !strings.Contains(joined, "Reply-To: reporter@example.test") {
		t.Fatalf("recipient and Reply-To headers = %#v", got)
	}
}
