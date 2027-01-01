// Package banner adapts server startup details to the shared banner renderer.
package banner

import (
	"strings"

	commonbanner "github.com/apimgr/dict/src/common/banner"
)

type ServerBannerInfo struct {
	AppName          string
	Version          string
	AppMode          string
	RunningAs        string
	StartupDatetime  string
	ListeningAddress string
	URLs             []string
	OnionURL         string
	I2PURL           string
	SMTPAddress      string
	AdminToken       string
	Labels           Labels
}

type Labels struct {
	RunningInMode string
	RunningAs     string
	Onion         string
	I2P           string
	SMTP          string
	Listening     string
	Started       string
	Token         string
	ShownOnce     string
}

type RenderOptions = commonbanner.RenderOptions

func RenderServerStartupBanner(info ServerBannerInfo, options RenderOptions) string {
	return commonbanner.Render(ServerStartupBanner(info), options)
}

func ServerStartupBanner(info ServerBannerInfo) commonbanner.Banner {
	firstURL := ""
	for _, value := range info.URLs {
		if value = oneLine(value); value != "" {
			firstURL = value
			break
		}
	}
	groups := [][]commonbanner.Line{
		{{Plain: oneLine(info.AppName) + ": " + oneLine(info.Version), Fancy: "🚀 " + oneLine(info.AppName) + ": 📦 " + oneLine(info.Version)}},
		{{Plain: label(info.Labels.RunningInMode, "mode") + ": " + oneLine(info.AppMode), Icon: modeIcon(info.AppMode)}},
		{{Plain: label(info.Labels.RunningAs, "running as") + ": " + oneLine(info.RunningAs), Icon: "👤"}},
	}
	if listeningAddress := oneLine(info.ListeningAddress); listeningAddress != "" {
		groups = append(groups, []commonbanner.Line{{
			Plain: label(info.Labels.Listening, "listening on") + ": " + listeningAddress,
			Icon:  "📡",
		}})
	}
	var overlays []commonbanner.Line
	for _, item := range []struct{ icon, value, text string }{
		{"🧅", info.OnionURL, ""},
		{"🔗", info.I2PURL, ""},
		{"📧", info.SMTPAddress, label(info.Labels.SMTP, "smtp")},
	} {
		if value := oneLine(item.value); value != "" {
			text := value
			if item.text != "" {
				text = item.text + ": " + value
			}
			overlays = append(overlays, commonbanner.Line{Plain: text, Icon: item.icon})
		}
	}
	if len(overlays) > 0 {
		groups = append(groups, overlays)
	}
	var footer []commonbanner.Line
	for _, value := range info.URLs {
		if value = oneLine(value); value != "" {
			footer = append(footer, commonbanner.Line{Plain: value, Icon: "🌐"})
		}
	}
	footer = append(footer, commonbanner.Line{Plain: label(info.Labels.Started, "started on") + " " + oneLine(info.StartupDatetime), Icon: "✅"})
	tokenLine := ""
	tokenValue := ""
	if token := oneLine(info.AdminToken); token != "" {
		tokenValue = token
		tokenLine = label(info.Labels.Token, "token") + ": " + token + " " + label(info.Labels.ShownOnce, "(shown once)")
		footer = append(footer[:len(footer)-1], commonbanner.Line{Plain: tokenLine, Icon: "🔑"}, footer[len(footer)-1])
	}
	groups = append(groups, footer)
	return commonbanner.Banner{Groups: groups, Micro: oneLine(info.AppName) + " " + firstURL, MicroAfter: nonEmptyLines(tokenValue)}
}

func nonEmptyLines(value string) []string {
	if value == "" {
		return nil
	}
	return []string{value}
}

func DisplayWidth(value string) int {
	return commonbanner.DisplayWidth(value)
}

func displayWidth(value string) int {
	return DisplayWidth(value)
}

func modeIcon(value string) string {
	if strings.HasPrefix(oneLine(value), "development") {
		return "🔧"
	}
	return "🔒"
}

func oneLine(value string) string {
	var output strings.Builder
	space := false
	for _, char := range strings.TrimSpace(value) {
		if char < 0x20 || char == 0x7f || char == '\u2028' || char == '\u2029' {
			if !space {
				output.WriteByte(' ')
				space = true
			}
			continue
		}
		output.WriteRune(char)
		space = false
	}
	return strings.TrimSpace(output.String())
}

func label(value, fallback string) string {
	if value = oneLine(value); value != "" {
		return value
	}
	return fallback
}
