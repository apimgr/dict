package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

var accentPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func runtimeAssetStamp(settings PageSettings, assetStamp string) string {
	inputs := fmt.Sprintf("%s\x00%s\x00%d\x00%d", assetStamp, settings.Accent, settings.ToastDuration, settings.ToastWarning)
	digest := sha256.Sum256([]byte(inputs))
	return assetStamp + "-" + hex.EncodeToString(digest[:6])
}

type rgbColor struct{ r, g, b float64 }

func (s *Server) runtimeCSS(w http.ResponseWriter, r *http.Request) {
	settings := s.currentPageSettings()
	duration, warning := settings.ToastDuration, settings.ToastWarning
	if duration < 0 {
		duration = 3
	}
	if warning < 0 {
		warning = 5
	}
	var rules strings.Builder
	fmt.Fprintf(&rules, "@layer tokens { :root { --toast-duration: %ds; --toast-duration-warning: %ds; }\n", duration, warning)
	accent := strings.TrimSpace(settings.Accent)
	if accent != "" && !accentPattern.MatchString(accent) {
		s.accentWarn.Do(func() { log.Printf("WARN: invalid branding.accent value; using built-in accent") })
		accent = ""
	}
	if accent != "" {
		base, _ := parseHexColor(accent)
		dark := adjustContrast(base, rgbColor{40.0 / 255, 42.0 / 255, 54.0 / 255}, true)
		light := adjustContrast(base, rgbColor{1, 1, 1}, false)
		fmt.Fprintf(&rules, ":root { --color-primary: %s; --color-primary-bg: %s; }\n", dark.hex(), dark.rgba(.15))
		fmt.Fprintf(&rules, "html.theme-light { --color-primary: %s; --color-primary-bg: %s; }\n", light.hex(), light.rgba(.12))
		fmt.Fprintf(&rules, "@media (prefers-color-scheme: light) { html.theme-auto { --color-primary: %s; --color-primary-bg: %s; } }\n", light.hex(), light.rgba(.12))
		fmt.Fprintf(&rules, "@media (prefers-color-scheme: dark) { html.theme-auto { --color-primary: %s; --color-primary-bg: %s; } }\n", dark.hex(), dark.rgba(.15))
	}
	rules.WriteString("}\n")
	body := []byte(rules.String())
	digest := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write(body)
}

func parseHexColor(value string) (rgbColor, bool) {
	if !accentPattern.MatchString(value) {
		return rgbColor{}, false
	}
	component := func(start int) float64 {
		n, _ := strconv.ParseUint(value[start:start+2], 16, 8)
		return float64(n) / 255
	}
	return rgbColor{component(1), component(3), component(5)}, true
}

func (c rgbColor) hex() string {
	return fmt.Sprintf("#%02x%02x%02x", uint8(math.Round(c.r*255)), uint8(math.Round(c.g*255)), uint8(math.Round(c.b*255)))
}
func (c rgbColor) rgba(alpha float64) string {
	return fmt.Sprintf("rgba(%d, %d, %d, %.2f)", uint8(math.Round(c.r*255)), uint8(math.Round(c.g*255)), uint8(math.Round(c.b*255)), alpha)
}

func adjustContrast(base, background rgbColor, lighter bool) rgbColor {
	if contrastRatio(base, background) >= 4.5 {
		return base
	}
	h, s, l := rgbToHSL(base)
	for step := 1; step <= 100; step++ {
		candidate := hslToRGB(h, s, math.Max(0, math.Min(1, l+float64(step)*(map[bool]float64{true: 1, false: -1}[lighter])/100)))
		if contrastRatio(candidate, background) >= 4.5 {
			return candidate
		}
	}
	return hslToRGB(h, s, map[bool]float64{true: 1, false: 0}[lighter])
}

func contrastRatio(a, b rgbColor) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + .05) / (lb + .05)
}
func luminance(c rgbColor) float64 {
	channel := func(v float64) float64 {
		if v <= .04045 {
			return v / 12.92
		}
		return math.Pow((v+.055)/1.055, 2.4)
	}
	return .2126*channel(c.r) + .7152*channel(c.g) + .0722*channel(c.b)
}
func rgbToHSL(c rgbColor) (float64, float64, float64) {
	maxv, minv := math.Max(c.r, math.Max(c.g, c.b)), math.Min(c.r, math.Min(c.g, c.b))
	l := (maxv + minv) / 2
	if maxv == minv {
		return 0, 0, l
	}
	d := maxv - minv
	s := d / (1 - math.Abs(2*l-1))
	var h float64
	switch maxv {
	case c.r:
		h = math.Mod((c.g-c.b)/d, 6)
	case c.g:
		h = (c.b-c.r)/d + 2
	default:
		h = (c.r-c.g)/d + 4
	}
	return h * 60, s, l
}
func hslToRGB(h, s, l float64) rgbColor {
	c := (1 - math.Abs(2*l-1)) * s
	x := c * (1 - math.Abs(math.Mod(h/60, 2)-1))
	m := l - c/2
	var r, g, b float64
	switch {
	case h < 60:
		r, g = c, x
	case h < 120:
		r, g = x, c
	case h < 180:
		g, b = c, x
	case h < 240:
		g, b = x, c
	case h < 300:
		r, b = x, c
	default:
		r, b = c, x
	}
	return rgbColor{r + m, g + m, b + m}
}
