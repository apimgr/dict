package markdown

import (
	"strings"
	"testing"
)

func TestRenderSanitizesAndLevelsMarkdown(t *testing.T) {
	rendered, err := Render("# Policy\n\n#### Details\n\n**safe** [report](https://example.test/report)\n\n<script>alert(1)</script>")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<h3>Policy</h3>", "<h4>Details</h4>", "<strong>safe</strong>", `href="https://example.test/report"`, `rel="noopener noreferrer nofollow ugc"`} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered Markdown does not contain %q: %s", want, rendered)
		}
	}
	for _, forbidden := range []string{"<h1>", "<script", "javascript:"} {
		if strings.Contains(rendered, forbidden) {
			t.Errorf("rendered Markdown contains forbidden output %q: %s", forbidden, rendered)
		}
	}
}

func TestRenderPreservesSafeMarkdownTables(t *testing.T) {
	rendered, err := Render("| Scope | Status |\n| --- | --- |\n| API | in scope |")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<table>", "<thead>", "<tbody>", "<th>Scope</th>", "<td>API</td>"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered Markdown does not contain %q: %s", want, rendered)
		}
	}
}

func TestRenderPreservesSafeDocumentElements(t *testing.T) {
	rendered, err := Render("<dl><dt>Term</dt><dd>Meaning<sup>2</sup><sub>3</sub></dd></dl>")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<dl>", "<dt>Term</dt>", "<dd>Meaning<sup>2</sup><sub>3</sub></dd>"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered Markdown does not contain %q: %s", want, rendered)
		}
	}
}
