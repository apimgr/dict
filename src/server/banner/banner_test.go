package banner

import (
	"strings"
	"testing"
)

func testInfo() ServerBannerInfo {
	return ServerBannerInfo{
		AppName:          "dict",
		Version:          "1.2.3",
		AppMode:          "production",
		RunningAs:        "dict dict",
		StartupDatetime:  "December 04, 2026 at 18:19:15 EST",
		ListeningAddress: "[2001:4860:4860::8888]:8080",
		URLs:             []string{"https://dict.example.test"},
		OnionURL:         "http://example.onion",
		I2PURL:           "http://example.b32.i2p",
		SMTPAddress:      "127.0.0.1:2525",
		Labels: Labels{
			RunningInMode: "mode",
			RunningAs:     "running as",
			SMTP:          "smtp",
			Listening:     "listening on",
			Started:       "started on",
			Token:         "token",
			ShownOnce:     "(shown once)",
		},
	}
}

func testOptions(width int) RenderOptions {
	return RenderOptions{Width: width, StdoutIsTTY: true, EmojiEnabled: true}
}

func TestPlainLayoutKeepsOrderedLinesWithoutDecoration(t *testing.T) {
	options := testOptions(100)
	options.StdoutIsTTY = false
	got := RenderServerStartupBanner(testInfo(), options)
	for _, forbidden := range []string{"🚀", "🔒", "🧅", "╭", "\x1b["} {
		if strings.Contains(got, forbidden) {
			t.Errorf("plain banner contains decoration %q", forbidden)
		}
	}
	assertOrdered(t, got, []string{
		"dict: 1.2.3",
		"mode: production",
		"running as: dict dict",
		"listening on: [2001:4860:4860::8888]:8080",
		"http://example.onion",
		"http://example.b32.i2p",
		"smtp: 127.0.0.1:2525",
		"https://dict.example.test",
		"started on December 04, 2026 at 18:19:15 EST",
	})
}

func TestBannerOmitsUnknownGlobalListenerAddress(t *testing.T) {
	info := testInfo()
	info.ListeningAddress = ""
	got := RenderServerStartupBanner(info, testOptions(100))
	if strings.Contains(got, "listening on:") || strings.Contains(got, "📡") {
		t.Fatalf("banner showed a listener address without a known global IP: %q", got)
	}
}

func TestNoColorDumbAndDisabledEmojiUsePlainLayout(t *testing.T) {
	for name, options := range map[string]RenderOptions{
		"no color": func() RenderOptions {
			options := testOptions(100)
			options.NoColor = true
			options.ColorEnabled = true
			return options
		}(),
		"dumb terminal": func() RenderOptions {
			options := testOptions(100)
			options.TermDumb = true
			options.ColorEnabled = true
			return options
		}(),
		"emoji disabled": func() RenderOptions {
			options := testOptions(100)
			options.EmojiEnabled = false
			options.ColorEnabled = true
			return options
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			got := RenderServerStartupBanner(testInfo(), options)
			if strings.Contains(got, "╭") || strings.Contains(got, "🚀") {
				t.Fatalf("expected plain layout, got %q", got)
			}
			if options.NoColor && strings.Contains(got, "\x1b[") {
				t.Fatalf("NO_COLOR did not suppress ANSI: %q", got)
			}
			if !options.NoColor && !strings.Contains(got, "\x1b[36m") {
				t.Fatalf("plain layout did not follow the enabled color setting: %q", got)
			}
		})
	}
}

func TestMicroLayoutUsesAppNameAndFirstFullURL(t *testing.T) {
	got := RenderServerStartupBanner(testInfo(), testOptions(39))
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) != 1 || lines[0] != "dict https://dict.example.test" {
		t.Fatalf("micro layout = %q", got)
	}
}

func TestMicroLayoutWrapsLongURLWithoutOverflow(t *testing.T) {
	info := testInfo()
	info.URLs = []string{"https://dictionary.example.test/very/long/path"}
	const width = 12
	got := RenderServerStartupBanner(info, testOptions(width))
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) < 3 || lines[0] != "dict" {
		t.Fatalf("micro layout should put the name and wrapped URL on separate lines: %q", got)
	}
	for _, line := range lines {
		if displayWidth(line) > width {
			t.Errorf("micro line width %d exceeds terminal width %d: %q", displayWidth(line), width, line)
		}
	}
	if joined := strings.Join(lines[1:], ""); joined != info.URLs[0] {
		t.Errorf("wrapped URL = %q, want complete URL %q", joined, info.URLs[0])
	}
}

func TestMinimalAndCompactLayoutsUseWidthBoundaries(t *testing.T) {
	for _, width := range []int{40, 59} {
		got := RenderServerStartupBanner(testInfo(), testOptions(width))
		if strings.Contains(got, "🚀") || strings.Contains(got, "╭") {
			t.Errorf("width %d should use undecorated minimal layout", width)
		}
		if !strings.Contains(got, "dict: 1.2.3") {
			t.Errorf("width %d lost version header", width)
		}
	}
	for _, width := range []int{60, 79} {
		got := RenderServerStartupBanner(testInfo(), testOptions(width))
		if !strings.Contains(got, "🚀") || strings.Contains(got, "╭") {
			t.Errorf("width %d should use icon layout without a box", width)
		}
	}
}

func TestBoxedLayoutHasNoInnerDividersAndFitsWidth(t *testing.T) {
	options := testOptions(120)
	got := RenderServerStartupBanner(testInfo(), options)
	if !strings.HasPrefix(got, "╭") || strings.Contains(got, "├") {
		t.Fatalf("expected one box with no inner dividers, got %q", got)
	}
	for _, physicalLine := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if displayWidth(physicalLine) > options.Width {
			t.Errorf("box line has width %d, exceeding terminal width %d: %q", displayWidth(physicalLine), options.Width, physicalLine)
		}
	}
}

func TestBoxFallsBackWhenLongURLDoesNotFit(t *testing.T) {
	info := testInfo()
	info.URLs = []string{"https://" + strings.Repeat("a", 120) + ".example.test"}
	got := RenderServerStartupBanner(info, testOptions(120))
	if strings.Contains(got, "╭") || !strings.Contains(got, "🌐 https://") {
		t.Fatalf("long URL should fall back to icon lines, got %q", got)
	}
}

func TestAdminTokenIsInsideBannerWithoutTruncation(t *testing.T) {
	info := testInfo()
	info.AdminToken = "adm_" + strings.Repeat("a", 32)
	got := RenderServerStartupBanner(info, testOptions(120))
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	tokenLine := "token: " + info.AdminToken + " (shown once)"
	insideBox := false
	for _, line := range lines {
		if strings.Contains(line, tokenLine) {
			insideBox = strings.Contains(line, "│")
		}
	}
	if strings.Count(got, info.AdminToken) != 1 || !insideBox {
		t.Fatalf("token must appear exactly once inside the box: %q", got)
	}
}

func TestAdminTokenSmallLayoutIsOneUnwrappedBannerLine(t *testing.T) {
	info := testInfo()
	info.AdminToken = "adm_" + strings.Repeat("a", 32)
	options := testOptions(32)
	got := RenderServerStartupBanner(info, options)
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	want := info.AdminToken
	if lines[len(lines)-1] != want {
		t.Fatalf("small token line = %q, want %q", lines[len(lines)-1], want)
	}
	if strings.Count(got, info.AdminToken) != 1 {
		t.Fatalf("small token line was wrapped or duplicated: %q", got)
	}
}

func TestColorDoesNotChangeLayoutAndNoColorOverridesIt(t *testing.T) {
	plainOptions := testOptions(120)
	plain := RenderServerStartupBanner(testInfo(), plainOptions)

	colorOptions := plainOptions
	colorOptions.ColorEnabled = true
	colored := RenderServerStartupBanner(testInfo(), colorOptions)
	if !strings.Contains(colored, "\x1b[36m") {
		t.Fatalf("color-enabled banner has no ANSI styling: %q", colored)
	}
	if stripANSI(colored) != plain {
		t.Fatalf("color changed banner layout or content:\nplain: %q\ncolored: %q", plain, stripANSI(colored))
	}

	colorOptions.NoColor = true
	noColor := RenderServerStartupBanner(testInfo(), colorOptions)
	if strings.Contains(noColor, "\x1b[") || strings.Contains(noColor, "╭") {
		t.Fatalf("NO_COLOR should suppress styling and select the plain layout: %q", noColor)
	}
}

func TestBannerFieldsCannotInjectConsoleLines(t *testing.T) {
	info := testInfo()
	info.AppName = "dict\nInjected log"
	got := RenderServerStartupBanner(info, RenderOptions{StdoutIsTTY: false})
	if strings.Count(got, "\n") != 9 || strings.Contains(got, "\nInjected log") {
		t.Fatalf("banner accepted a newline in a field: %q", got)
	}
}

func assertOrdered(t *testing.T, value string, parts []string) {
	t.Helper()
	position := 0
	for _, part := range parts {
		index := strings.Index(value[position:], part)
		if index < 0 {
			t.Fatalf("banner is missing or misorders %q: %q", part, value)
		}
		position += index + len(part)
	}
}

func stripANSI(value string) string {
	value = strings.ReplaceAll(value, "\x1b[36m", "")
	return strings.ReplaceAll(value, "\x1b[0m", "")
}
