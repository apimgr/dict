package httputil

import (
	"strings"
	"testing"
)

func TestHTML2TextConverterFormatsAndSkipsInteractiveContent(t *testing.T) {
	html := "<main><h1>About Dict</h1><p>Read <strong>important</strong> text and <a href=\"/help\">help</a>.</p><ul><li>First item</li><li>Second item</li></ul><form><input><button>Submit</button></form><script>secret()</script><style>.hidden{}</style></main>"
	got := HTML2TextConverter(html, 40)
	for _, want := range []string{"ABOUT DICT", "*important*", "help [/help]", "• First item", "• Second item"} {
		if !strings.Contains(got, want) {
			t.Errorf("converted text does not contain %q:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"<main>", "Submit", "secret()", ".hidden"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("converted text contains skipped content %q:\n%s", unwanted, got)
		}
	}
	if !strings.HasSuffix(got, "\n") || strings.HasSuffix(got, "\n\n") {
		t.Fatalf("converted text must end in exactly one newline: %q", got)
	}
}

func TestHTML2TextConverterKeepsCodeAndTableContent(t *testing.T) {
	html := "<pre>first line\nsecond line</pre><table><tr><th>Name</th><th>Value</th></tr><tr><td>status</td><td>ready</td></tr></table>"
	got := HTML2TextConverter(html, 40)
	for _, want := range []string{"    first line", "    second line", "Name │ Value", "status │ ready"} {
		if !strings.Contains(got, want) {
			t.Errorf("converted text does not contain %q:\n%s", want, got)
		}
	}
}
