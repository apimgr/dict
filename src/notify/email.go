package notify

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

type EmailConfig struct {
	Host      string
	Port      int
	Username  string
	Password  string
	TLSMode   string
	FromName  string
	FromEmail string
	FQDN      string
}

type EmailMessage struct {
	To           string
	ReplyTo      string
	Subject      string
	Text         string
	HTML         string
	PGPEncrypted []byte
	// TextOnly emits a single text/plain body without an HTML alternative.
	TextOnly    bool
	Attachments []EmailAttachment
}

type EmailAttachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

type EmailSender struct {
	config EmailConfig
	addr   string
}

func NewEmailSender(ctx context.Context, config EmailConfig) (*EmailSender, error) {
	config.Host = strings.TrimSpace(config.Host)
	config.FromName = strings.TrimSpace(config.FromName)
	config.FromEmail = strings.TrimSpace(config.FromEmail)
	config.FQDN = strings.TrimSpace(config.FQDN)
	config.TLSMode = strings.ToLower(strings.TrimSpace(config.TLSMode))
	if config.Port < 1 || config.Port > 65535 {
		config.Port = 587
	}
	if config.TLSMode == "" {
		config.TLSMode = "auto"
	}
	if config.TLSMode != "auto" && config.TLSMode != "starttls" && config.TLSMode != "tls" && config.TLSMode != "none" {
		config.TLSMode = "auto"
	}
	if config.FQDN == "" || strings.ContainsAny(config.FQDN, "\r\n<> ") {
		return nil, errors.New("SMTP message ID domain is unavailable")
	}
	from, err := mail.ParseAddress(config.FromEmail)
	if err != nil || from.Address != config.FromEmail || strings.ContainsAny(config.FromEmail, "\r\n") {
		return nil, errors.New("SMTP sender address is invalid")
	}
	if config.FromName == "" {
		config.FromName = "dict"
	}
	if strings.ContainsAny(config.FromName, "\r\n") {
		return nil, errors.New("SMTP sender name is invalid")
	}
	if config.Host != "" {
		return configuredEmailSender(ctx, config)
	}
	for _, host := range smtpHostCandidates(config.FQDN, defaultGatewayIPv4(), globalIPv4()) {
		for _, port := range []int{25, 465, 587} {
			candidate := config
			candidate.Host = host
			candidate.Port = port
			probeContext, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			sender, err := configuredEmailSender(probeContext, candidate)
			cancel()
			if err == nil {
				log.Printf("INFO: detected SMTP server %s:%d", host, port)
				return sender, nil
			}
		}
	}
	return nil, nil
}

func configuredEmailSender(ctx context.Context, config EmailConfig) (*EmailSender, error) {
	if config.Port < 1 || config.Port > 65535 {
		config.Port = 587
	}
	sender := &EmailSender{config: config, addr: net.JoinHostPort(config.Host, strconv.Itoa(config.Port))}
	client, err := sender.connect(ctx)
	if err != nil {
		return nil, err
	}
	return sender, client.Close()
}

func smtpHostCandidates(fqdn, gateway, global string) []string {
	candidates := []string{"127.0.0.1", "172.17.0.1", gateway, fqdn, global}
	if fqdn != "" {
		candidates = append(candidates, "mail."+fqdn, "smtp."+fqdn)
	}
	seen := make(map[string]struct{}, len(candidates))
	result := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(strings.TrimSuffix(candidate, "."))
		key := strings.ToLower(candidate)
		if candidate == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, candidate)
	}
	return result
}

func globalIPv4() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, networkInterface := range interfaces {
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				continue
			}
			ip := prefix.Addr()
			if ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return ip.String()
			}
		}
	}
	return ""
}

func (s *EmailSender) Available() bool { return s != nil }

// Address returns the probed SMTP relay address, or an empty string when unavailable.
func (s *EmailSender) Address() string {
	if s == nil {
		return ""
	}
	return s.addr
}

func (s *EmailSender) Send(ctx context.Context, message EmailMessage) error {
	if s == nil {
		return errors.New("SMTP is unavailable")
	}
	if strings.ContainsAny(message.To+message.ReplyTo+message.Subject, "\r\n") {
		return errors.New("email header contains a line break")
	}
	to, err := mail.ParseAddress(message.To)
	if err != nil || to.Address != message.To {
		return errors.New("email recipient is invalid")
	}
	if message.ReplyTo != "" {
		replyTo, parseErr := mail.ParseAddress(message.ReplyTo)
		if parseErr != nil || replyTo.Address != message.ReplyTo {
			return errors.New("email reply-to address is invalid")
		}
	}
	pgpEncrypted := len(message.PGPEncrypted) > 0
	if strings.TrimSpace(message.Subject) == "" || (!pgpEncrypted && strings.TrimSpace(message.Text) == "") ||
		(!pgpEncrypted && !message.TextOnly && strings.TrimSpace(message.HTML) == "") ||
		(message.TextOnly && message.HTML != "") || (pgpEncrypted && (message.Text != "" || message.HTML != "" || len(message.Attachments) != 0 || !message.TextOnly)) {
		return errors.New("email subject and configured body format are required")
	}
	for _, attachment := range message.Attachments {
		if err := validateEmailAttachment(attachment); err != nil {
			return err
		}
	}
	body, err := s.buildMessage(message, time.Now())
	if err != nil {
		return err
	}
	client, err := s.connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	if err := client.Mail(s.config.FromEmail); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	if err := client.Rcpt(to.Address); err != nil {
		return fmt.Errorf("SMTP RCPT TO: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	if _, err := writer.Write(body); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write email message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish email message: %w", err)
	}
	_ = client.Quit()
	return nil
}

func (s *EmailSender) buildMessage(message EmailMessage, now time.Time) ([]byte, error) {
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, fmt.Errorf("create email message ID: %w", err)
	}
	from := (&mail.Address{Name: s.config.FromName, Address: s.config.FromEmail}).String()
	encodedSubject := mime.QEncoding.Encode("UTF-8", message.Subject)
	boundary := "dict-" + hex.EncodeToString(idBytes[:])
	var output strings.Builder
	fmt.Fprintf(&output, "From: %s\r\n", from)
	fmt.Fprintf(&output, "To: %s\r\n", message.To)
	fmt.Fprintf(&output, "Subject: %s\r\n", encodedSubject)
	fmt.Fprintf(&output, "Date: %s\r\n", now.Format(time.RFC1123Z))
	fmt.Fprintf(&output, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(idBytes[:]), s.config.FQDN)
	output.WriteString("MIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\n")
	if message.ReplyTo != "" {
		fmt.Fprintf(&output, "Reply-To: %s\r\n", message.ReplyTo)
	}
	if len(message.PGPEncrypted) > 0 {
		fmt.Fprintf(&output, "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"%s\"\r\n\r\n", boundary)
		fmt.Fprintf(&output, "--%s\r\nContent-Type: application/pgp-encrypted\r\nContent-Description: PGP/MIME version identification\r\nContent-Transfer-Encoding: 7bit\r\n\r\nVersion: 1\r\n", boundary)
		fmt.Fprintf(&output, "--%s\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\nContent-Description: OpenPGP encrypted message\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\nContent-Transfer-Encoding: base64\r\n\r\n", boundary)
		encoded := base64.StdEncoding.EncodeToString(message.PGPEncrypted)
		for len(encoded) > 76 {
			output.WriteString(encoded[:76] + "\r\n")
			encoded = encoded[76:]
		}
		output.WriteString(encoded + "\r\n")
		fmt.Fprintf(&output, "--%s--\r\n", boundary)
		return []byte(output.String()), nil
	}
	if message.TextOnly && len(message.Attachments) == 0 {
		output.WriteString("Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
		quoted := quotedprintable.NewWriter(&output)
		if _, err := io.WriteString(quoted, normalizeCRLF(message.Text)); err != nil {
			return nil, err
		}
		if err := quoted.Close(); err != nil {
			return nil, err
		}
		return []byte(output.String()), nil
	}
	if len(message.Attachments) > 0 {
		fmt.Fprintf(&output, "Content-Type: multipart/mixed; boundary=\"%s\"\r\n\r\n", boundary)
		fmt.Fprintf(&output, "--%s\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary)
		quoted := quotedprintable.NewWriter(&output)
		if _, err := io.WriteString(quoted, normalizeCRLF(message.Text)); err != nil {
			return nil, err
		}
		if err := quoted.Close(); err != nil {
			return nil, err
		}
		output.WriteString("\r\n")
		for _, attachment := range message.Attachments {
			disposition := mime.FormatMediaType("attachment", map[string]string{"filename": attachment.Filename})
			fmt.Fprintf(&output, "--%s\r\nContent-Type: %s\r\nContent-Disposition: %s\r\nContent-Transfer-Encoding: base64\r\n\r\n", boundary, attachment.ContentType, disposition)
			encoded := base64.StdEncoding.EncodeToString(attachment.Data)
			for len(encoded) > 76 {
				output.WriteString(encoded[:76] + "\r\n")
				encoded = encoded[76:]
			}
			output.WriteString(encoded + "\r\n")
		}
		fmt.Fprintf(&output, "--%s--\r\n", boundary)
		return []byte(output.String()), nil
	}
	fmt.Fprintf(&output, "Content-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n", boundary)
	for _, part := range []struct{ mediaType, content string }{{"text/plain", message.Text}, {"text/html", message.HTML}} {
		fmt.Fprintf(&output, "--%s\r\nContent-Type: %s; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary, part.mediaType)
		quoted := quotedprintable.NewWriter(&output)
		if _, err := io.WriteString(quoted, normalizeCRLF(part.content)); err != nil {
			return nil, err
		}
		if err := quoted.Close(); err != nil {
			return nil, err
		}
		output.WriteString("\r\n")
	}
	fmt.Fprintf(&output, "--%s--\r\n", boundary)
	return []byte(output.String()), nil
}

func validateEmailAttachment(attachment EmailAttachment) error {
	if attachment.Filename == "" || attachment.Filename == "." || attachment.Filename == ".." ||
		strings.ContainsAny(attachment.Filename, "/\\\r\n\x00") || strings.TrimSpace(attachment.Filename) != attachment.Filename ||
		attachment.ContentType == "" || len(attachment.Data) == 0 {
		return errors.New("email attachment is invalid")
	}
	mediaType, _, err := mime.ParseMediaType(attachment.ContentType)
	if err != nil || mediaType == "" || strings.ContainsAny(attachment.ContentType, "\r\n") {
		return errors.New("email attachment content type is invalid")
	}
	return nil
}

func (s *EmailSender) connect(ctx context.Context) (*smtp.Client, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	mode := s.config.TLSMode
	implicitTLS := smtpUsesImplicitTLS(mode, s.config.Port)
	tlsConfig := s.tlsConfig()
	conn, err := dialer.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return nil, fmt.Errorf("connect to SMTP server: %w", err)
	}
	if implicitTLS {
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("SMTP TLS handshake: %w", err)
		}
		conn = tlsConn
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = conn.SetDeadline(deadline)
	client, err := smtp.NewClient(conn, s.config.Host)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SMTP greeting: %w", err)
	}
	secure := implicitTLS
	if !implicitTLS && (mode == "starttls" || mode == "auto") {
		if supported, _ := client.Extension("STARTTLS"); supported {
			if err := client.StartTLS(tlsConfig); err != nil {
				_ = client.Close()
				return nil, fmt.Errorf("SMTP STARTTLS: %w", err)
			}
			secure = true
		} else if mode == "starttls" {
			_ = client.Close()
			return nil, errors.New("SMTP server does not offer STARTTLS")
		}
	}
	if s.config.Username != "" {
		if !secure {
			_ = client.Close()
			return nil, errors.New("SMTP authentication requires TLS")
		}
		if supported, _ := client.Extension("AUTH"); !supported {
			_ = client.Close()
			return nil, errors.New("SMTP server does not offer authentication")
		}
		if err := client.Auth(smtp.PlainAuth("", s.config.Username, s.config.Password, s.config.Host)); err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("SMTP authentication: %w", err)
		}
	}
	return client, nil
}

func smtpUsesImplicitTLS(mode string, port int) bool {
	return mode == "tls" || mode == "auto" && port == 465
}

func (s *EmailSender) tlsConfig() *tls.Config {
	config := &tls.Config{ServerName: s.config.Host, MinVersion: tls.VersionTLS12}
	address, err := netip.ParseAddr(strings.Trim(s.config.Host, "[]"))
	if err == nil && privateSMTPAddress(address) {
		// The SMTP specification permits private IP relays with self-signed certificates.
		config.InsecureSkipVerify = true
	}
	return config
}

func privateSMTPAddress(address netip.Addr) bool {
	shared := netip.MustParsePrefix("100.64.0.0/10")
	return address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || shared.Contains(address)
}

func normalizeCRLF(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return strings.ReplaceAll(value, "\n", "\r\n")
}
