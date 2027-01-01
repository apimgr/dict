package i2p

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const samBase64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~"

var samBase64 = base64.NewEncoding(samBase64Alphabet)

type samReply struct {
	topic  string
	action string
	values map[string]string
}

func parseSAMReply(line string) (*samReply, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, errors.New("empty SAM reply")
	}
	reply := &samReply{values: make(map[string]string)}
	fields, err := splitSAMFields(line)
	if err != nil || len(fields) < 2 {
		return nil, errors.New("malformed SAM reply")
	}
	reply.topic, reply.action = fields[0], fields[1]
	for _, field := range fields[2:] {
		key, value, ok := strings.Cut(field, "=")
		if ok && key != "" {
			reply.values[key] = value
		}
	}
	return reply, nil
}

func splitSAMFields(line string) ([]string, error) {
	fields := make([]string, 0, 8)
	var field strings.Builder
	quoted := false
	active := false
	for _, char := range line {
		if char == '"' {
			quoted = !quoted
			active = true
			continue
		}
		if !quoted && (char == ' ' || char == '\t') {
			if active {
				fields = append(fields, field.String())
				field.Reset()
				active = false
			}
			continue
		}
		field.WriteRune(char)
		active = true
	}
	if quoted {
		return nil, errors.New("unterminated quoted SAM field")
	}
	if active {
		fields = append(fields, field.String())
	}
	return fields, nil
}

func samCommand(conn net.Conn, reader *bufio.Reader, timeout time.Duration, format string, args ...any) (*samReply, error) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("set SAM deadline: %w", err)
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	if _, err := fmt.Fprintf(conn, format+"\n", args...); err != nil {
		return nil, fmt.Errorf("write SAM command: %w", err)
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read SAM reply: %w", err)
	}
	reply, err := parseSAMReply(line)
	if err != nil {
		return nil, err
	}
	return reply, nil
}

func dialSAM(ctx context.Context, address string) (net.Conn, *bufio.Reader, error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, fmt.Errorf("connect to SAM: %w", err)
	}
	reader := bufio.NewReader(conn)
	reply, err := samCommand(conn, reader, 10*time.Second, "HELLO VERSION MIN=3.1 MAX=3.3")
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if reply.topic != "HELLO" || reply.action != "REPLY" || reply.values["RESULT"] != "OK" {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("SAM HELLO rejected with result %q", reply.values["RESULT"])
	}
	return conn, reader, nil
}

func decodeDestination(privateKey string) ([]byte, error) {
	decoded, err := samBase64.DecodeString(strings.TrimSpace(privateKey))
	if err != nil {
		return nil, errors.New("invalid I2P private destination")
	}
	if len(decoded) < 387 {
		return nil, errors.New("truncated I2P private destination")
	}
	destinationLength := 387 + int(binary.BigEndian.Uint16(decoded[385:387]))
	if destinationLength > len(decoded) {
		return nil, errors.New("truncated I2P private destination")
	}
	return decoded[:destinationLength], nil
}

func encodeI2PBase64(value []byte) string {
	return samBase64.EncodeToString(value)
}

func decodeI2PBase64(value string) ([]byte, error) {
	return samBase64.DecodeString(value)
}

func b32Address(destination []byte) string {
	digest := sha256.Sum256(destination)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:])) + ".b32.i2p"
}
