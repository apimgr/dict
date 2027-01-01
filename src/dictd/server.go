package dictd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxCommandBytes  = 6144
	maxCommandRunes  = 1024
	maxTextLineRunes = 1024
	defaultTimeout   = 30 * time.Second
)

var (
	atomRE     = regexp.MustCompile(`^[^\x00-\x20\x7f'"\\]+$`)
	errTooLong = errors.New("DICT command exceeds the RFC 2229 line limit")
	messageID  atomic.Uint64
)

// Definition is one immutable entry returned by a source database.
type Definition struct {
	Word string
	Text string
}

// Database provides read-only lexical operations for one source.
type Database interface {
	Name() string
	Description() string
	Info() string
	Define(context.Context, string) ([]Definition, error)
	Match(context.Context, string, string) ([]string, error)
}

// Catalog exposes the source databases in their stable display order.
type Catalog interface {
	Databases() []Database
	ServerInfo() string
}

// Server handles one RFC 2229 DICT connection at a time.
type Server struct {
	Catalog        Catalog
	CommandTimeout time.Duration
	MaxResponse    int
	logMu          sync.RWMutex
	logEvent       func(ProtocolLogEvent)
}

type ProtocolLogEvent struct {
	Stream   string
	Peer     string
	Command  string
	Status   int
	Outcome  string
	Reason   string
	Duration time.Duration
}

// ServeConn serves one client connection and always closes it on return.
func (s *Server) ServeConn(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return errors.New("DICT connection is required")
	}
	if s == nil || s.Catalog == nil {
		_ = conn.Close()
		return errors.New("DICT catalog is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	defer func() { _ = conn.Close() }()
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	timeout := s.CommandTimeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxResponse := s.MaxResponse
	if maxResponse <= 0 {
		maxResponse = 8 << 20
	}
	reader := bufio.NewReaderSize(conn, maxCommandBytes)
	statusWriter := &responseStatusWriter{writer: conn, atLineStart: true}
	writer := bufio.NewWriter(statusWriter)
	peer := ""
	if conn.RemoteAddr() != nil {
		peer = conn.RemoteAddr().String()
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "CONNECTION", Outcome: "failed", Reason: "deadline_failed"})
		return fmt.Errorf("set DICT connection deadline: %w", err)
	}
	greeting := fmt.Sprintf("220 dict <mime> <%d.%d@localhost>\r\n", time.Now().Unix(), messageID.Add(1))
	if _, err := fmt.Fprint(writer, greeting); err != nil {
		s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "CONNECTION", Outcome: "failed", Reason: "greeting_write_failed"})
		return fmt.Errorf("write DICT greeting: %w", err)
	}
	if err := writer.Flush(); err != nil {
		s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "CONNECTION", Outcome: "failed", Reason: "greeting_write_failed"})
		return fmt.Errorf("flush DICT greeting: %w", err)
	}

	state := connectionState{}
	for {
		started := time.Now()
		statusWriter.reset()
		if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "CONNECTION", Outcome: "failed", Reason: "deadline_failed"})
			return fmt.Errorf("refresh DICT connection deadline: %w", err)
		}
		line, err := readCommandLine(reader)
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return nil
		}
		if err != nil {
			if errors.Is(err, errTooLong) {
				if statusErr := writeStatus(writer, 501, "Syntax error, command line too long"); statusErr != nil {
					return statusErr
				}
				if flushErr := writer.Flush(); flushErr != nil {
					s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "UNKNOWN", Status: statusWriter.status, Outcome: "failed", Reason: "response_write_failed", Duration: time.Since(started)})
					return fmt.Errorf("flush DICT oversized-line response: %w", flushErr)
				}
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "UNKNOWN", Status: statusWriter.status, Outcome: "rejected", Reason: "command_line_too_long", Duration: time.Since(started)})
				return err
			}
			if !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "CRLF") {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "CONNECTION", Outcome: "failed", Reason: "command_read_failed", Duration: time.Since(started)})
				return fmt.Errorf("read DICT command: %w", err)
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			if statusErr := writeStatus(writer, 501, "Syntax error, illegal command line"); statusErr != nil {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "UNKNOWN", Outcome: "failed", Reason: "response_write_failed", Duration: time.Since(started)})
				return statusErr
			}
			if flushErr := writer.Flush(); flushErr != nil {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "UNKNOWN", Status: statusWriter.status, Outcome: "failed", Reason: "response_write_failed", Duration: time.Since(started)})
				return fmt.Errorf("flush DICT syntax response: %w", flushErr)
			}
			s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "UNKNOWN", Status: statusWriter.status, Outcome: "rejected", Reason: "invalid_command_line", Duration: time.Since(started)})
			continue
		}
		if len(line) == 0 {
			if err := writeStatus(writer, 501, "Syntax error, empty command"); err != nil {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "UNKNOWN", Outcome: "failed", Reason: "response_write_failed", Duration: time.Since(started)})
				return err
			}
			if err := writer.Flush(); err != nil {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "UNKNOWN", Status: statusWriter.status, Outcome: "failed", Reason: "response_write_failed", Duration: time.Since(started)})
				return fmt.Errorf("flush DICT syntax response: %w", err)
			}
			s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "UNKNOWN", Status: statusWriter.status, Outcome: "rejected", Reason: "empty_command", Duration: time.Since(started)})
			continue
		}
		command, parseErr := tokenize(line)
		if parseErr != nil {
			if err := writeStatus(writer, 501, "Syntax error, illegal parameters"); err != nil {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "UNKNOWN", Outcome: "failed", Reason: "response_write_failed", Duration: time.Since(started)})
				return err
			}
			commandName := "UNKNOWN"
			if parts := strings.Fields(line); len(parts) > 0 {
				commandName = logCommandName(parts[0])
			}
			if err := writer.Flush(); err != nil {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: commandName, Status: statusWriter.status, Outcome: "failed", Reason: "response_write_failed", Duration: time.Since(started)})
				return fmt.Errorf("flush DICT syntax response: %w", err)
			}
			s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: commandName, Status: statusWriter.status, Outcome: "rejected", Reason: "invalid_parameters", Duration: time.Since(started)})
		} else {
			commandName := logCommandName(command[0])
			commandCtx, cancel := context.WithTimeout(ctx, timeout)
			quit, commandErr := s.handle(commandCtx, writer, &state, command, maxResponse)
			cancel()
			if commandErr != nil {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: commandName, Status: statusWriter.status, Outcome: "failed", Reason: "command_failed", Duration: time.Since(started)})
				return commandErr
			}
			if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: commandName, Status: statusWriter.status, Outcome: "failed", Reason: "deadline_failed", Duration: time.Since(started)})
				return fmt.Errorf("set DICT response deadline: %w", err)
			}
			if err := writer.Flush(); err != nil {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: commandName, Status: statusWriter.status, Outcome: "failed", Reason: "response_write_failed", Duration: time.Since(started)})
				return fmt.Errorf("flush DICT response: %w", err)
			}
			if statusWriter.status >= 400 {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: commandName, Status: statusWriter.status, Outcome: "rejected", Reason: "protocol_rejection", Duration: time.Since(started)})
			} else {
				s.recordProtocolLog(ProtocolLogEvent{Stream: "access", Peer: peer, Command: commandName, Status: statusWriter.status, Outcome: "completed", Duration: time.Since(started)})
			}
			if quit {
				return nil
			}
			continue
		}
		if err := writer.Flush(); err != nil {
			s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "UNKNOWN", Status: statusWriter.status, Outcome: "failed", Reason: "response_write_failed", Duration: time.Since(started)})
			return fmt.Errorf("flush DICT syntax response: %w", err)
		}
		s.recordProtocolLog(ProtocolLogEvent{Stream: "error", Peer: peer, Command: "UNKNOWN", Status: statusWriter.status, Outcome: "rejected", Reason: "invalid_parameters", Duration: time.Since(started)})
	}
}

func (s *Server) recordProtocolLog(event ProtocolLogEvent) {
	if s == nil {
		return
	}
	s.logMu.RLock()
	logger := s.logEvent
	s.logMu.RUnlock()
	if logger != nil {
		logger(event)
	}
}

func (s *Server) SetLogger(logger func(ProtocolLogEvent)) {
	if s == nil {
		return
	}
	s.logMu.Lock()
	s.logEvent = logger
	s.logMu.Unlock()
}

func logCommandName(value string) string {
	name := strings.ToUpper(value)
	switch name {
	case "CLIENT", "DEFINE", "HELP", "MATCH", "OPTION", "QUIT", "SHOW", "STATUS":
		return name
	default:
		return "UNKNOWN"
	}
}

type responseStatusWriter struct {
	writer      io.Writer
	status      int
	atLineStart bool
	prefix      [4]byte
	prefixLen   int
}

func (writer *responseStatusWriter) reset() {
	writer.status = 0
}

func (writer *responseStatusWriter) Write(value []byte) (int, error) {
	for _, character := range value {
		if character == '\n' {
			writer.atLineStart = true
			writer.prefixLen = 0
			continue
		}
		if !writer.atLineStart {
			continue
		}
		if writer.prefixLen >= len(writer.prefix) {
			writer.atLineStart = false
			continue
		}
		writer.prefix[writer.prefixLen] = character
		writer.prefixLen++
		if writer.prefixLen == len(writer.prefix) {
			if writer.prefix[3] == ' ' || writer.prefix[3] == '-' {
				if writer.prefix[0] >= '0' && writer.prefix[0] <= '9' && writer.prefix[1] >= '0' && writer.prefix[1] <= '9' && writer.prefix[2] >= '0' && writer.prefix[2] <= '9' {
					writer.status = int(writer.prefix[0]-'0')*100 + int(writer.prefix[1]-'0')*10 + int(writer.prefix[2]-'0')
				}
			}
			writer.atLineStart = false
		}
	}
	return writer.writer.Write(value)
}

type connectionState struct {
	mime bool
}

func (s *Server) handle(ctx context.Context, w *bufio.Writer, state *connectionState, args []string, maxResponse int) (bool, error) {
	command := strings.ToUpper(args[0])
	params := args[1:]
	switch command {
	case "DEFINE":
		if len(params) != 2 {
			return false, writeStatus(w, 501, "Syntax error, illegal parameters")
		}
		return false, s.define(ctx, w, state.mime, params[0], params[1], maxResponse)
	case "MATCH":
		if len(params) != 3 {
			return false, writeStatus(w, 501, "Syntax error, illegal parameters")
		}
		return false, s.match(ctx, w, state.mime, params[0], params[1], params[2], maxResponse)
	case "SHOW":
		if len(params) < 1 {
			return false, writeStatus(w, 501, "Syntax error, illegal parameters")
		}
		return s.show(ctx, w, state, params, maxResponse)
	case "CLIENT":
		if len(params) == 0 {
			return false, writeStatus(w, 501, "Syntax error, illegal parameters")
		}
		return false, writeStatus(w, 250, "ok")
	case "STATUS":
		if len(params) != 0 {
			return false, writeStatus(w, 501, "Syntax error, illegal parameters")
		}
		return false, writeStatus(w, 210, fmt.Sprintf("Server ready; %d dictionaries available", len(s.Catalog.Databases())+2))
	case "HELP":
		if len(params) != 0 {
			return false, writeStatus(w, 501, "Syntax error, illegal parameters")
		}
		return false, writeText(w, state.mime, 113, "help text follows", serverDisclosureLines(s.Catalog), 250, "ok", maxResponse)
	case "OPTION":
		if len(params) != 1 || !strings.EqualFold(params[0], "MIME") {
			return false, writeStatus(w, 501, "Syntax error, illegal parameters")
		}
		state.mime = true
		return false, writeStatus(w, 250, "ok")
	case "QUIT":
		if len(params) != 0 {
			return false, writeStatus(w, 501, "Syntax error, illegal parameters")
		}
		return true, writeStatus(w, 221, "Closing Connection")
	case "AUTH", "SASLAUTH", "SASLRESP":
		return false, writeStatus(w, 502, "Command not implemented")
	default:
		return false, writeStatus(w, 500, "Syntax error, command not recognized")
	}
}

func (s *Server) show(ctx context.Context, w *bufio.Writer, state *connectionState, params []string, maxResponse int) (bool, error) {
	subcommand := strings.ToUpper(params[0])
	if (subcommand == "DB" || subcommand == "DATABASES") && len(params) == 1 {
		databases := s.Catalog.Databases()
		lines := make([]string, 0, len(databases)+2)
		lines = append(lines, "dict first matching database", "all all available databases")
		for _, db := range databases {
			lines = append(lines, db.Name()+" "+quoteField(db.Description()))
		}
		return false, writeText(w, state.mime, 110, fmt.Sprintf("%d databases present - text follows", len(lines)), lines, 250, "ok", maxResponse)
	}
	if (subcommand == "STRAT" || subcommand == "STRATEGIES") && len(params) == 1 {
		strategies := []string{
			"exact exact headword match",
			"prefix headword prefix match",
			"substring headword substring match",
			"suffix headword suffix match",
			"re regular expression match",
			"soundex phonetic match",
			"lev approximate spelling match",
		}
		return false, writeText(w, state.mime, 111, fmt.Sprintf("%d strategies available - text follows", len(strategies)), strategies, 250, "ok", maxResponse)
	}
	if subcommand == "INFO" && len(params) == 2 {
		if strings.EqualFold(params[1], "dict") || strings.EqualFold(params[1], "all") {
			info := "Virtual database. `dict` searches databases in SHOW DB order through the first database with matches."
			if strings.EqualFold(params[1], "all") {
				info = "Virtual database. `all` searches every database in SHOW DB order."
			}
			return false, writeText(w, state.mime, 112, "database information follows", []string{info}, 250, "ok", maxResponse)
		}
		db, ok := findDatabase(s.Catalog.Databases(), params[1])
		if !ok {
			return false, writeStatus(w, 550, `Invalid database, use "SHOW DB" for list of databases`)
		}
		return false, writeText(w, state.mime, 112, "database information follows", strings.Split(db.Info(), "\n"), 250, "ok", maxResponse)
	}
	if subcommand == "SERVER" && len(params) == 1 {
		return false, writeText(w, state.mime, 114, "server information follows", serverDisclosureLines(s.Catalog), 250, "ok", maxResponse)
	}
	return false, writeStatus(w, 501, "Syntax error, illegal parameters")
}

func serverDisclosureLines(catalog Catalog) []string {
	lines := strings.Split(catalog.ServerInfo(), "\n")
	return append(lines,
		"RFC 2229 DICT commands: DEFINE, MATCH, SHOW DB, SHOW STRAT,",
		"SHOW INFO, SHOW SERVER, CLIENT, STATUS, HELP, OPTION MIME, QUIT.",
		"Supported matching strategies: exact, prefix, substring, suffix, re, soundex, lev.",
	)
}

func (s *Server) define(ctx context.Context, w *bufio.Writer, mime bool, database, word string, maxResponse int) error {
	databases := s.Catalog.Databases()
	selected, all, first := selectDatabases(databases, database)
	if !all && len(selected) == 0 {
		return writeStatus(w, 550, `Invalid database, use "SHOW DB" for list of databases`)
	}
	var results []struct {
		db    Database
		entry Definition
	}
	for _, db := range selected {
		entries, err := db.Define(ctx, word)
		if err != nil {
			return writeStatus(w, 420, "Server temporarily unavailable")
		}
		for _, entry := range entries {
			results = append(results, struct {
				db    Database
				entry Definition
			}{db: db, entry: entry})
		}
		if first && len(entries) > 0 {
			break
		}
	}
	if len(results) == 0 {
		return writeStatus(w, 552, "No match")
	}
	lines := make([]string, 0)
	for _, result := range results {
		lines = append(lines, "\x00DEF\x00"+result.entry.Word+"\x00"+result.db.Name()+"\x00"+result.db.Description())
		lines = append(lines, splitText(result.entry.Text)...)
	}
	responseBytes := statusResponseSize(150, fmt.Sprintf("%d definitions retrieved - definitions follow", len(results))) + statusResponseSize(250, "ok")
	for _, result := range results {
		responseBytes += statusResponseSize(151, quoteField(result.entry.Word)+" "+result.db.Name()+" "+quoteField(result.db.Description())+" - text follows")
		responseBytes += mimeHeaderSize(mime) + bodyResponseSize(splitText(result.entry.Text))
	}
	if responseBytes > maxResponse {
		return writeStatus(w, 420, "Server temporarily unavailable, response exceeds configured limit")
	}
	if err := validateTextLines(lines); err != nil {
		return writeStatus(w, 420, "Server temporarily unavailable, response line exceeds configured limit")
	}
	if err := writeStatus(w, 150, fmt.Sprintf("%d definitions retrieved - definitions follow", len(results))); err != nil {
		return err
	}
	for _, result := range results {
		if err := writeStatus(w, 151, quoteField(result.entry.Word)+" "+result.db.Name()+" "+quoteField(result.db.Description())+" - text follows"); err != nil {
			return err
		}
		if err := writeMIMEHeader(w, mime); err != nil {
			return err
		}
		if err := writeBody(w, splitText(result.entry.Text)); err != nil {
			return err
		}
	}
	return writeStatus(w, 250, "ok")
}

func (s *Server) match(ctx context.Context, w *bufio.Writer, mime bool, database, strategy, word string, maxResponse int) error {
	var supported bool
	strategy, supported = NormalizeMatchingStrategy(strategy)
	if !supported {
		return writeStatus(w, 551, `Invalid strategy, use "SHOW STRAT" for a list of strategies`)
	}
	databases := s.Catalog.Databases()
	selected, all, first := selectDatabases(databases, database)
	if !all && len(selected) == 0 {
		return writeStatus(w, 550, `Invalid database, use "SHOW DB" for list of databases`)
	}
	lines := make([]string, 0)
	for _, db := range selected {
		words, err := db.Match(ctx, strategy, word)
		if err != nil {
			return writeStatus(w, 420, "Server temporarily unavailable")
		}
		for _, matched := range words {
			lines = append(lines, db.Name()+" "+quoteField(matched))
		}
		if first && len(words) > 0 {
			break
		}
	}
	if len(lines) == 0 {
		return writeStatus(w, 552, "No match")
	}
	if responseSize(lines) > maxResponse {
		return writeStatus(w, 420, "Server temporarily unavailable, response exceeds configured limit")
	}
	return writeText(w, mime, 152, fmt.Sprintf("%d matches found - text follows", len(lines)), lines, 250, "ok", maxResponse)
}

// NormalizeMatchingStrategy normalizes a DICT matching strategy and reports whether it is supported.
func NormalizeMatchingStrategy(strategy string) (string, bool) {
	normalized := normalizeStrategy(strategy)
	return normalized, supportedStrategy(normalized)
}

func selectDatabases(databases []Database, name string) ([]Database, bool, bool) {
	if name == "*" || strings.EqualFold(name, "all") {
		return databases, true, false
	}
	if name == "!" || strings.EqualFold(name, "dict") {
		return databases, true, true
	}
	db, ok := findDatabase(databases, name)
	if !ok {
		return nil, false, false
	}
	return []Database{db}, false, false
}

func findDatabase(databases []Database, name string) (Database, bool) {
	for _, db := range databases {
		if db != nil && strings.EqualFold(db.Name(), name) {
			return db, true
		}
	}
	return nil, false
}

func supportedStrategy(strategy string) bool {
	switch strategy {
	case "exact", "prefix", "substring", "suffix", "re", "soundex", "lev":
		return true
	default:
		return false
	}
}

func normalizeStrategy(strategy string) string {
	switch strings.ToLower(strategy) {
	case ".", "lev", "levenshtein":
		return "lev"
	case "regexp":
		return "re"
	default:
		return strings.ToLower(strategy)
	}
}

func writeText(w *bufio.Writer, mime bool, code int, preamble string, lines []string, finalCode int, finalText string, maxResponse int) error {
	lines = cleanTextLines(lines)
	if textResponseSize(mime, code, preamble, lines, finalCode, finalText) > maxResponse || validateTextLines(lines) != nil {
		return writeStatus(w, 420, "Server temporarily unavailable, response exceeds configured limit")
	}
	if err := writeStatus(w, code, preamble); err != nil {
		return err
	}
	if err := writeMIMEHeader(w, mime); err != nil {
		return err
	}
	if err := writeBody(w, lines); err != nil {
		return err
	}
	return writeStatus(w, finalCode, finalText)
}

func validateTextLines(lines []string) error {
	for _, line := range lines {
		if strings.HasPrefix(line, ".") {
			line = "." + line
		}
		if utf8.RuneCountInString(line)+2 > maxTextLineRunes || len(line)+2 > maxCommandBytes {
			return errors.New("DICT response line exceeds the RFC 2229 limit")
		}
	}
	return nil
}

func writeMIMEHeader(w *bufio.Writer, mime bool) error {
	if !mime {
		return nil
	}
	_, err := fmt.Fprint(w, "Content-type: text/plain; charset=utf-8\r\nContent-transfer-encoding: 8bit\r\n\r\n")
	return err
}

func writeBody(w *bufio.Writer, lines []string) error {
	for _, line := range cleanTextLines(lines) {
		if strings.HasPrefix(line, ".") {
			line = "." + line
		}
		if utf8.RuneCountInString(line)+2 > maxTextLineRunes || len(line)+2 > maxCommandBytes {
			return errors.New("DICT response line exceeds the RFC 2229 limit")
		}
		if _, err := fmt.Fprintf(w, "%s\r\n", line); err != nil {
			return err
		}
	}
	_, err := fmt.Fprint(w, ".\r\n")
	return err
}

func cleanTextLines(lines []string) []string {
	cleaned := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.ToValidUTF8(line, "�")
		line = strings.Map(func(r rune) rune {
			if r == '\t' || (r >= 0x20 && r != 0x7f) {
				return r
			}
			return '�'
		}, line)
		cleaned = append(cleaned, line)
	}
	return cleaned
}

func splitText(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return strings.Split(text, "\n")
}

func responseSize(lines []string) int {
	total := 0
	for _, line := range lines {
		total += len(line) + 2
	}
	return total
}

func textResponseSize(mime bool, code int, preamble string, lines []string, finalCode int, finalText string) int {
	return statusResponseSize(code, preamble) + mimeHeaderSize(mime) + bodyResponseSize(lines) + statusResponseSize(finalCode, finalText)
}

func statusResponseSize(code int, text string) int {
	text = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(text, "\r", " "), "\n", " "))
	if text == "" {
		return len(fmt.Sprintf("%03d\r\n", code))
	}
	return len(fmt.Sprintf("%03d %s\r\n", code, text))
}

func mimeHeaderSize(mime bool) int {
	if !mime {
		return 0
	}
	return len("Content-type: text/plain; charset=utf-8\r\nContent-transfer-encoding: 8bit\r\n\r\n")
}

func bodyResponseSize(lines []string) int {
	total := len(".\r\n")
	for _, line := range cleanTextLines(lines) {
		if strings.HasPrefix(line, ".") {
			total++
		}
		total += len(line) + len("\r\n")
	}
	return total
}

func writeStatus(w *bufio.Writer, code int, text string) error {
	text = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(text, "\r", " "), "\n", " "))
	if text == "" {
		_, err := fmt.Fprintf(w, "%03d\r\n", code)
		return err
	}
	_, err := fmt.Fprintf(w, "%03d %s\r\n", code, text)
	return err
}

func quoteField(value string) string {
	value = strings.ToValidUTF8(value, "�")
	value = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return '�'
		}
		return character
	}, value)
	if atomRE.MatchString(value) {
		return value
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

func readCommandLine(reader *bufio.Reader) (string, error) {
	line := make([]byte, 0, maxCommandBytes)
	for {
		part, err := reader.ReadSlice('\n')
		if len(line)+len(part) > maxCommandBytes {
			return "", errTooLong
		}
		line = append(line, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if len(line) == 0 && errors.Is(err, io.EOF) {
			return "", io.EOF
		}
		if len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
			if errors.Is(err, io.EOF) {
				return "", io.EOF
			}
			return "", errors.New("DICT command must end in CRLF")
		}
		line = line[:len(line)-2]
		if !utf8.Valid(line) || utf8.RuneCount(line)+2 > maxCommandRunes {
			return "", errors.New("invalid or oversized UTF-8 DICT command")
		}
		return string(line), nil
	}
}

func tokenize(line string) ([]string, error) {
	var args []string
	var token strings.Builder
	var quote rune
	escaped := false
	started := false
	for _, r := range line {
		if escaped {
			token.WriteRune(r)
			escaped = false
			started = true
			continue
		}
		if r == '\\' {
			escaped = true
			started = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				token.WriteRune(r)
			}
			started = true
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			started = true
			continue
		}
		if r == ' ' || r == '\t' {
			if started {
				args = append(args, token.String())
				token.Reset()
				started = false
			}
			continue
		}
		if r < 0x20 || r == 0x7f {
			return nil, errors.New("control character in DICT command")
		}
		token.WriteRune(r)
		started = true
	}
	if escaped || quote != 0 {
		return nil, errors.New("unterminated DICT string")
	}
	if started {
		args = append(args, token.String())
	}
	if len(args) == 0 {
		return nil, errors.New("empty DICT command")
	}
	return args, nil
}
