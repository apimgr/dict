package dictd

import (
	"bufio"
	"context"
	"io"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"
)

type testDatabase struct{}

func (testDatabase) Name() string        { return "wn" }
func (testDatabase) Description() string { return "WordNet test database" }
func (testDatabase) Info() string        { return "WordNet test source" }
func (testDatabase) Define(_ context.Context, word string) ([]Definition, error) {
	if word != "star sun" {
		return nil, nil
	}
	return []Definition{{Word: word, Text: ".first line\nsecond line"}}, nil
}
func (testDatabase) Match(_ context.Context, strategy, word string) ([]string, error) {
	if strategy == "exact" && word == "star sun" {
		return []string{"star sun"}, nil
	}
	return nil, nil
}

type testCatalog struct{}

func (testCatalog) Databases() []Database { return []Database{testDatabase{}} }
func (testCatalog) ServerInfo() string    { return "Test DICT server\nHTTP about page: /server/about" }

type emptyCatalog struct{}

func (emptyCatalog) Databases() []Database { return nil }
func (emptyCatalog) ServerInfo() string    { return "Empty DICT server" }

type timeoutDatabase struct{ testDatabase }

func (timeoutDatabase) Define(ctx context.Context, _ string) ([]Definition, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

type timeoutCatalog struct{}

func (timeoutCatalog) Databases() []Database { return []Database{timeoutDatabase{}} }
func (timeoutCatalog) ServerInfo() string    { return "Test DICT server" }

func TestServeConnPipelinesCommandsAndDotStuffing(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	if err := clientConn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	server := &Server{Catalog: testCatalog{}}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.ServeConn(context.Background(), serverConn)
	}()

	reader := bufio.NewReader(clientConn)
	greeting, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	if !regexp.MustCompile(`^220 dict <mime> <[0-9]+\.[0-9]+@localhost>\r\n$`).MatchString(greeting) {
		t.Fatalf("unexpected greeting %q", greeting)
	}
	if _, err := io.WriteString(clientConn, "SHOW DB\r\nOPTION MIME\r\nDEFINE wn \"star sun\"\r\nQUIT\r\n"); err != nil {
		t.Fatalf("write pipelined commands: %v", err)
	}
	response, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read pipelined response: %v", err)
	}
	text := string(response)
	for _, expected := range []string{
		"110 3 databases present - text follows\r\n",
		"dict first matching database\r\n",
		"wn \"WordNet test database\"\r\n",
		"all all available databases\r\n",
		"250 ok\r\n",
		"151 \"star sun\" wn \"WordNet test database\" - text follows\r\n",
		"Content-type: text/plain; charset=utf-8\r\n",
		"..first line\r\nsecond line\r\n.\r\n",
		"221 Closing Connection\r\n",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("response missing %q:\n%s", expected, text)
		}
	}
	if err := <-serveErr; err != nil {
		t.Fatalf("serve connection: %v", err)
	}
}

func TestServeConnLogsCommandOutcomesWithoutLookupText(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	if err := clientConn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var events []ProtocolLogEvent
	service := &Server{Catalog: testCatalog{}}
	service.SetLogger(func(event ProtocolLogEvent) { events = append(events, event) })
	serveErr := make(chan error, 1)
	go func() { serveErr <- service.ServeConn(context.Background(), serverConn) }()
	reader := bufio.NewReader(clientConn)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(clientConn, "DEFINE wn \"star sun\"\r\nBROKEN_SECRET\r\nQUIT\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(reader); err != nil {
		t.Fatal(err)
	}
	if err := <-serveErr; err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("protocol log events = %#v, want one per command", events)
	}
	if events[0].Stream != "access" || events[0].Command != "DEFINE" || events[0].Status != 250 || events[0].Outcome != "completed" {
		t.Errorf("successful command event = %#v", events[0])
	}
	if events[1].Stream != "error" || events[1].Command != "UNKNOWN" || events[1].Status != 500 || events[1].Outcome != "rejected" {
		t.Errorf("rejected command event = %#v", events[1])
	}
	if events[2].Stream != "access" || events[2].Command != "QUIT" || events[2].Status != 221 {
		t.Errorf("QUIT command event = %#v", events[2])
	}
	for _, event := range events {
		if strings.Contains(event.Command, "star sun") || strings.Contains(event.Command, "BROKEN_SECRET") {
			t.Fatalf("protocol event contains raw command input: %#v", event)
		}
	}
}

func TestTokenizeDICTQuotedParameters(t *testing.T) {
	got, err := tokenize(`DEFINE wn "a word with \"quote\""`)
	if err != nil {
		t.Fatalf("tokenize quoted command: %v", err)
	}
	if len(got) != 3 || got[2] != `a word with "quote"` {
		t.Fatalf("unexpected tokenization: %#v", got)
	}
}

func TestQuoteFieldKeepsDICTParametersValidAndSingleLine(t *testing.T) {
	got := quoteField("line\r\nwith\tcontrol\x00 and \"quoted\"\\tail")
	if strings.ToValidUTF8(got, "") != got || strings.ContainsAny(got, "\r\n\t\x00") {
		t.Fatalf("quoted DICT field contains invalid UTF-8 or a control character: %q", got)
	}
	if !strings.HasPrefix(got, `"`) || !strings.HasSuffix(got, `"`) || !strings.Contains(got, `\"quoted\"`) || !strings.Contains(got, `\\tail`) || !strings.Contains(got, "�") {
		t.Fatalf("quoted DICT field did not preserve safe escaping: %q", got)
	}
	invalidUTF8 := quoteField(string([]byte{'a', 0xff, 'b'}))
	if strings.ToValidUTF8(invalidUTF8, "") != invalidUTF8 || !strings.Contains(invalidUTF8, "�") {
		t.Fatalf("quoted DICT field did not replace invalid UTF-8: %q", invalidUTF8)
	}
}

func TestRequiredStatusAndHelpResponses(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	if err := clientConn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- (&Server{Catalog: testCatalog{}}).ServeConn(context.Background(), serverConn) }()
	reader := bufio.NewReader(clientConn)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(clientConn, "STATUS\r\nSHOW STRAT\r\nHELP\r\nSHOW SERVER\r\nQUIT\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	text := string(response)
	for _, expected := range []string{
		"210 Server ready; 3 dictionaries available\r\n",
		"111 7 strategies available - text follows\r\n",
		"113 help text follows\r\n",
		"114 server information follows\r\n",
		"221 Closing Connection\r\n",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("response missing %q: %s", expected, text)
		}
	}
	for _, disclosure := range []string{
		"RFC 2229 DICT commands: DEFINE, MATCH, SHOW DB, SHOW STRAT,\r\n",
		"Supported matching strategies: exact, prefix, substring, suffix, re, soundex, lev.\r\n",
		"Test DICT server\r\n",
		"HTTP about page: /server/about\r\n",
	} {
		if count := strings.Count(text, disclosure); count != 2 {
			t.Errorf("disclosure %q appeared %d times, want once in HELP and SHOW SERVER", disclosure, count)
		}
	}
	if err := <-serveErr; err != nil {
		t.Fatal(err)
	}
}

func TestShowDBListsVirtualDatabasesWhenCatalogIsEmpty(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	if err := clientConn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- (&Server{Catalog: emptyCatalog{}}).ServeConn(context.Background(), serverConn) }()
	reader := bufio.NewReader(clientConn)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	if _, err := io.WriteString(clientConn, "SHOW DB\r\nQUIT\r\n"); err != nil {
		t.Fatalf("write SHOW DB and QUIT: %v", err)
	}
	response, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read SHOW DB response: %v", err)
	}
	text := string(response)
	for _, expected := range []string{
		"110 2 databases present - text follows\r\n",
		"dict first matching database\r\n",
		"all all available databases\r\n",
		"250 ok\r\n",
		"221 Closing Connection\r\n",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("empty-catalog SHOW DB response missing %q:\n%s", expected, text)
		}
	}
	if strings.Contains(text, "554 No databases present") {
		t.Fatalf("empty catalog hid its virtual databases:\n%s", text)
	}
	if err := <-serveErr; err != nil {
		t.Fatalf("serve empty-catalog connection: %v", err)
	}
}

func TestDefineBoundsCompleteWireResponse(t *testing.T) {
	var output strings.Builder
	writer := bufio.NewWriter(&output)
	server := &Server{Catalog: testCatalog{}}
	if err := server.define(context.Background(), writer, false, "wn", "star sun", 100); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := output.String(); !strings.HasPrefix(got, "420 ") || strings.Contains(got, "151 ") {
		t.Fatalf("oversized framed definition response was emitted: %q", got)
	}
}

func TestServeConnBoundsDatabaseCommandContext(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	if err := clientConn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- (&Server{Catalog: timeoutCatalog{}, CommandTimeout: 20 * time.Millisecond}).ServeConn(context.Background(), serverConn)
	}()
	reader := bufio.NewReader(clientConn)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(clientConn, "DEFINE wn word\r\nQUIT\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(response, "420 Server temporarily unavailable") {
		t.Fatalf("response = %q, want a bounded-command failure", response)
	}
	quitResponse, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if quitResponse != "221 Closing Connection\r\n" {
		t.Fatalf("QUIT response = %q", quitResponse)
	}
	if err := <-serveErr; err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}

func TestReadCommandLineEnforcesRFCByteLimit(t *testing.T) {
	line := strings.Repeat("a", maxCommandBytes) + "\r\n"
	_, err := readCommandLine(bufio.NewReader(strings.NewReader(line)))
	if err != errTooLong {
		t.Fatalf("expected line limit error, got %v", err)
	}
}

func TestServeConnReportsOversizedCommandResponseWriteFailure(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- (&Server{Catalog: testCatalog{}}).ServeConn(context.Background(), serverConn)
	}()
	reader := bufio.NewReader(clientConn)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	if _, err := io.WriteString(clientConn, strings.Repeat("a", maxCommandBytes)+"\r\n"); err != nil {
		t.Fatalf("write oversized command: %v", err)
	}
	if err := clientConn.Close(); err != nil {
		t.Fatalf("close client connection: %v", err)
	}
	if err := <-serveErr; err == nil || !strings.Contains(err.Error(), "flush DICT oversized-line response") {
		t.Fatalf("ServeConn error = %v, want oversized-response flush failure", err)
	}
}

func TestReadCommandLineEnforcesRFCCharacterLimitForUTF8(t *testing.T) {
	valid := strings.Repeat("é", maxCommandRunes-2) + "\r\n"
	if _, err := readCommandLine(bufio.NewReader(strings.NewReader(valid))); err != nil {
		t.Fatalf("valid UTF-8 command line was rejected: %v", err)
	}
	invalid := strings.Repeat("é", maxCommandRunes-1) + "\r\n"
	if _, err := readCommandLine(bufio.NewReader(strings.NewReader(invalid))); err == nil {
		t.Fatal("command line above the RFC character limit was accepted")
	}
	if _, err := readCommandLine(bufio.NewReader(strings.NewReader("SHOW DB\n"))); err == nil || !strings.Contains(err.Error(), "CRLF") {
		t.Fatalf("bare LF command returned %v, want a CRLF error", err)
	}
}

func TestNormalizeStrategyAliases(t *testing.T) {
	for input, want := range map[string]string{
		".":           "lev",
		"LEVENSHTEIN": "lev",
		"regexp":      "re",
		"Prefix":      "prefix",
	} {
		if got := normalizeStrategy(input); got != want {
			t.Errorf("normalizeStrategy(%q) = %q, want %q", input, got, want)
		}
	}
	if strategy, supported := NormalizeMatchingStrategy("Levenshtein"); strategy != "lev" || !supported {
		t.Fatalf("NormalizeMatchingStrategy(Levenshtein) = %q, %t", strategy, supported)
	}
	if strategy, supported := NormalizeMatchingStrategy("unsupported"); strategy != "unsupported" || supported {
		t.Fatalf("NormalizeMatchingStrategy(unsupported) = %q, %t", strategy, supported)
	}
}
