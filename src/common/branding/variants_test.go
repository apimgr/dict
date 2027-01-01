package branding

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestRenderVariantLogoAndSquareContainPreserveAspectRatio(t *testing.T) {
	source := pngImage(t, 40, 20, color.NRGBA{R: 200, A: 255})
	logo, err := RenderVariant(source, 20, 0, FitContain)
	if err != nil {
		t.Fatal(err)
	}
	logoConfig, _, err := image.DecodeConfig(bytes.NewReader(logo.Data))
	if err != nil || logoConfig.Width != 20 || logoConfig.Height != 10 {
		t.Fatalf("logo dimensions = %dx%d, err = %v", logoConfig.Width, logoConfig.Height, err)
	}
	favicon, err := RenderVariant(source, 16, 16, FitContain)
	if err != nil {
		t.Fatal(err)
	}
	decoded, _, err := image.Decode(bytes.NewReader(favicon.Data))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Bounds().Dx() != 16 || decoded.Bounds().Dy() != 16 {
		t.Fatalf("favicon bounds = %v", decoded.Bounds())
	}
	if _, _, _, alpha := decoded.At(8, 0).RGBA(); alpha != 0 {
		t.Fatalf("favicon padding alpha = %d, want transparent", alpha)
	}
}

func TestRenderVariantOpenGraphCropsToExactSize(t *testing.T) {
	source := pngImage(t, 40, 20, color.NRGBA{G: 180, A: 255})
	variant, err := RenderVariant(source, 120, 63, FitCover)
	if err != nil {
		t.Fatal(err)
	}
	config, _, err := image.DecodeConfig(bytes.NewReader(variant.Data))
	if err != nil || config.Width != 120 || config.Height != 63 {
		t.Fatalf("Open Graph dimensions = %dx%d, err = %v", config.Width, config.Height, err)
	}
}

func TestRenderVariantSVGAndICOInputs(t *testing.T) {
	svg := Image{MediaType: "image/svg+xml", Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 4 2"><rect width="4" height="2" fill="#ff0000"/></svg>`)}
	for name, source := range map[string]Image{"svg": svg, "ico": pngICO(t)} {
		variant, err := RenderVariant(source, 24, 24, FitContain)
		if err != nil {
			t.Fatalf("render %s: %v", name, err)
		}
		config, _, err := image.DecodeConfig(bytes.NewReader(variant.Data))
		if err != nil || config.Width != 24 || config.Height != 24 {
			t.Errorf("%s output dimensions = %dx%d, err = %v", name, config.Width, config.Height, err)
		}
	}
}

func TestVariantCachedRefreshesWhenLocalAssetChanges(t *testing.T) {
	assetDir := t.TempDir()
	cacheDir := filepath.Join(t.TempDir(), "cache")
	assetPath := filepath.Join(assetDir, "logo.png")
	if err := os.WriteFile(assetPath, pngImage(t, 20, 10, color.NRGBA{R: 255, A: 255}).Data, 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := VariantCached(context.Background(), "logo.png", assetDir, cacheDir, 20, 0, FitContain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assetPath, pngImage(t, 40, 20, color.NRGBA{B: 255, A: 255}).Data, 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := VariantCached(context.Background(), "logo.png", assetDir, cacheDir, 20, 0, FitContain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.Data, second.Data) {
		t.Fatal("scaled asset cache returned stale image data")
	}
}

func pngImage(t *testing.T, width, height int, fill color.NRGBA) Image {
	t.Helper()
	canvas := image.NewNRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			canvas.SetNRGBA(x, y, fill)
		}
	}
	var data bytes.Buffer
	if err := png.Encode(&data, canvas); err != nil {
		t.Fatal(err)
	}
	return Image{Data: data.Bytes(), MediaType: "image/png"}
}

func pngICO(t *testing.T) Image {
	t.Helper()
	icon := pngImage(t, 2, 1, color.NRGBA{R: 255, A: 255})
	data := make([]byte, 22+len(icon.Data))
	binary.LittleEndian.PutUint16(data[2:4], 1)
	binary.LittleEndian.PutUint16(data[4:6], 1)
	data[6], data[7] = 2, 1
	binary.LittleEndian.PutUint16(data[10:12], 1)
	binary.LittleEndian.PutUint16(data[12:14], 32)
	binary.LittleEndian.PutUint32(data[14:18], uint32(len(icon.Data)))
	binary.LittleEndian.PutUint32(data[18:22], 22)
	copy(data[22:], icon.Data)
	return Image{Data: data, MediaType: "image/x-icon"}
}
