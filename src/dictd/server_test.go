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
func (testCatalog) ServerInfo() string    { return "Test DICT server" }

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

func TestTokenizeDICTQuotedParameters(t *testing.T) {
	got, err := tokenize(`DEFINE wn "a word with \"quote\""`)
	if err != nil {
		t.Fatalf("tokenize quoted command: %v", err)
	}
	if len(got) != 3 || got[2] != `a word with "quote"` {
		t.Fatalf("unexpected tokenization: %#v", got)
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
	if _, err := io.WriteString(clientConn, "STATUS\r\nSHOW STRAT\r\nHELP\r\nQUIT\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	text := string(response)
	for _, expected := range []string{"210 Server ready; 1 dictionaries available\r\n", "111 7 strategies available - text follows\r\n", "113 help text follows\r\n", "221 Closing Connection\r\n"} {
		if !strings.Contains(text, expected) {
			t.Errorf("response missing %q: %s", expected, text)
		}
	}
	if err := <-serveErr; err != nil {
		t.Fatal(err)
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
}
