package branding

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg"
	"image/png"
	"math"
	"os"
	"path/filepath"

	"github.com/srwiley/oksvg"
	"github.com/srwiley/rasterx"
	"golang.org/x/image/bmp"
	xdraw "golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

const maxDecodedPixels = 16_777_216

type FitMode uint8

const (
	FitContain FitMode = iota
	FitCover
)

func VariantCached(ctx context.Context, source, assetDir, cacheDir string, width, height int, mode FitMode) (Image, error) {
	original, err := ResolveCached(ctx, source, assetDir, cacheDir)
	if err != nil {
		return Image{}, err
	}
	return CacheVariant(original, cacheDir, width, height, mode)
}

func CacheVariant(original Image, cacheDir string, width, height int, mode FitMode) (Image, error) {
	if cacheDir == "" {
		return RenderVariant(original, width, height, mode)
	}
	if !filepath.IsAbs(cacheDir) {
		return Image{}, errors.New("branding cache directory must be absolute")
	}
	if err := prepareRemoteCacheDir(cacheDir); err != nil {
		return Image{}, errors.New("branding cache directory is unavailable")
	}
	if width < 1 || width > 1200 || height < 0 || height > 8192 || mode > FitCover || height > 0 && int64(width)*int64(height) > maxDecodedPixels {
		return Image{}, errors.New("branding image dimensions are invalid")
	}
	keyBytes := sha256.Sum256(append(append([]byte(original.MediaType+"\x00"), original.Data...), []byte(fmt.Sprintf("\x00%d\x00%d\x00%d", width, height, mode))...))
	path := filepath.Join(cacheDir, "variant-"+hex.EncodeToString(keyBytes[:])+".png")
	if data, err := os.ReadFile(path); err == nil {
		if cached, err := validateImage(data, "image/png"); err == nil {
			return cached, nil
		}
	}
	data, err := RenderVariant(original, width, height, mode)
	if err != nil {
		return Image{}, err
	}
	if err := writeCacheFile(cacheDir, path, data.Data); err != nil {
		return Image{}, errors.New("scaled branding image cache could not be written")
	}
	return data, nil
}

func RenderVariant(source Image, width, height int, mode FitMode) (Image, error) {
	if width < 1 || width > 1200 || height < 0 || height > 8192 || mode > FitCover || height > 0 && int64(width)*int64(height) > maxDecodedPixels {
		return Image{}, errors.New("branding image dimensions are invalid")
	}
	if source.MediaType == "image/svg+xml" {
		return renderSVGVariant(source.Data, width, height, mode)
	}
	decoded, err := decodeRaster(source)
	if err != nil {
		return Image{}, err
	}
	bounds := decoded.Bounds()
	if height == 0 {
		height = max(1, int(math.Round(float64(width)*float64(bounds.Dy())/float64(bounds.Dx()))))
	}
	if height > 8192 || int64(width)*int64(height) > maxDecodedPixels {
		return Image{}, errors.New("branding image dimensions are invalid")
	}
	canvas := image.NewNRGBA(image.Rect(0, 0, width, height))
	scale := math.Min(float64(width)/float64(bounds.Dx()), float64(height)/float64(bounds.Dy()))
	if mode == FitCover {
		scale = math.Max(float64(width)/float64(bounds.Dx()), float64(height)/float64(bounds.Dy()))
	}
	scaledWidth := max(1, int(math.Round(float64(bounds.Dx())*scale)))
	scaledHeight := max(1, int(math.Round(float64(bounds.Dy())*scale)))
	if int64(scaledWidth)*int64(scaledHeight) > maxDecodedPixels {
		return Image{}, errors.New("scaled branding image is too large")
	}
	scaled := image.NewNRGBA(image.Rect(0, 0, scaledWidth, scaledHeight))
	xdraw.CatmullRom.Scale(scaled, scaled.Bounds(), decoded, bounds, xdraw.Over, nil)
	x := (width - scaledWidth) / 2
	y := (height - scaledHeight) / 2
	if mode == FitCover {
		xdraw.Draw(canvas, canvas.Bounds(), scaled, image.Pt(-x, -y), xdraw.Src)
	} else {
		xdraw.Draw(canvas, image.Rect(x, y, x+scaledWidth, y+scaledHeight), scaled, image.Point{}, xdraw.Over)
	}
	var output bytes.Buffer
	if err := png.Encode(&output, canvas); err != nil {
		return Image{}, errors.New("branding image could not be encoded")
	}
	return Image{Data: output.Bytes(), MediaType: "image/png"}, nil
}

func renderSVGVariant(data []byte, width, height int, mode FitMode) (Image, error) {
	icon, err := oksvg.ReadIconStream(bytes.NewReader(data), oksvg.IgnoreErrorMode)
	if err != nil || icon.ViewBox.W <= 0 || icon.ViewBox.H <= 0 {
		return Image{}, errors.New("SVG image could not be rendered")
	}
	if height == 0 {
		height = max(1, int(math.Round(float64(width)*icon.ViewBox.H/icon.ViewBox.W)))
	}
	if height > 8192 || int64(width)*int64(height) > maxDecodedPixels {
		return Image{}, errors.New("branding image dimensions are invalid")
	}
	if int64(width)*int64(height) > maxDecodedPixels {
		return Image{}, errors.New("scaled branding image is too large")
	}
	canvas := image.NewNRGBA(image.Rect(0, 0, width, height))
	scale := math.Min(float64(width)/icon.ViewBox.W, float64(height)/icon.ViewBox.H)
	if mode == FitCover {
		scale = math.Max(float64(width)/icon.ViewBox.W, float64(height)/icon.ViewBox.H)
	}
	renderWidth, renderHeight := icon.ViewBox.W*scale, icon.ViewBox.H*scale
	x, y := (float64(width)-renderWidth)/2, (float64(height)-renderHeight)/2
	scanner := rasterx.NewScannerGV(width, height, canvas, canvas.Bounds())
	icon.SetTarget(x, y, renderWidth, renderHeight)
	icon.Draw(rasterx.NewDasher(width, height, scanner), 1)
	var output bytes.Buffer
	if err := png.Encode(&output, canvas); err != nil {
		return Image{}, errors.New("SVG image could not be encoded")
	}
	return Image{Data: output.Bytes(), MediaType: "image/png"}, nil
}

func decodeRaster(source Image) (image.Image, error) {
	if source.MediaType == "image/x-icon" {
		return decodeIcon(source.Data)
	}
	config, _, err := image.DecodeConfig(bytes.NewReader(source.Data))
	if err != nil || config.Width < 1 || config.Height < 1 || config.Width > 8192 || config.Height > 8192 || int64(config.Width)*int64(config.Height) > maxDecodedPixels {
		return nil, errors.New("branding image dimensions are invalid")
	}
	decoded, _, err := image.Decode(bytes.NewReader(source.Data))
	if err != nil {
		return nil, errors.New("branding image could not be decoded")
	}
	return decoded, nil
}

func decodeIcon(data []byte) (image.Image, error) {
	if len(data) < 22 || binary.LittleEndian.Uint16(data[:2]) != 0 || binary.LittleEndian.Uint16(data[2:4]) != 1 {
		return nil, errors.New("ICO image is invalid")
	}
	count := int(binary.LittleEndian.Uint16(data[4:6]))
	if count < 1 || count > 256 || 6+count*16 > len(data) {
		return nil, errors.New("ICO image is invalid")
	}
	selected := -1
	selectedArea := -1
	for index := range count {
		entry := data[6+index*16 : 22+index*16]
		width, height := int(entry[0]), int(entry[1])
		if width == 0 {
			width = 256
		}
		if height == 0 {
			height = 256
		}
		area := width * height
		if area > selectedArea {
			selected, selectedArea = index, area
		}
	}
	entry := data[6+selected*16 : 22+selected*16]
	size := int(binary.LittleEndian.Uint32(entry[8:12]))
	offset := int(binary.LittleEndian.Uint32(entry[12:16]))
	if offset < 0 || size <= 0 || offset+size > len(data) {
		return nil, errors.New("ICO image entry is invalid")
	}
	payload := data[offset : offset+size]
	if bytes.HasPrefix(payload, []byte("\x89PNG\r\n\x1a\n")) {
		decoded, _, err := image.Decode(bytes.NewReader(payload))
		return decoded, err
	}
	return decodeIconBitmap(payload)
}

func decodeIconBitmap(payload []byte) (image.Image, error) {
	if len(payload) < 40 {
		return nil, errors.New("ICO bitmap is invalid")
	}
	headerSize := int(binary.LittleEndian.Uint32(payload[:4]))
	if headerSize < 40 || headerSize > len(payload) {
		return nil, errors.New("ICO bitmap is invalid")
	}
	width := int32(binary.LittleEndian.Uint32(payload[4:8]))
	heightTwice := int32(binary.LittleEndian.Uint32(payload[8:12]))
	if width < 1 || width > 8192 || heightTwice < 2 || heightTwice%2 != 0 {
		return nil, errors.New("ICO bitmap dimensions are invalid")
	}
	height := heightTwice / 2
	if int64(width)*int64(height) > maxDecodedPixels {
		return nil, errors.New("ICO bitmap dimensions are invalid")
	}
	bitDepth := int(binary.LittleEndian.Uint16(payload[14:16]))
	compression := binary.LittleEndian.Uint32(payload[16:20])
	if compression != 0 || bitDepth != 1 && bitDepth != 4 && bitDepth != 8 && bitDepth != 24 && bitDepth != 32 {
		return nil, errors.New("ICO bitmap format is unsupported")
	}
	colorsUsed := binary.LittleEndian.Uint32(payload[32:36])
	paletteCount := uint32(0)
	if bitDepth <= 8 {
		paletteCount = colorsUsed
		if paletteCount == 0 {
			paletteCount = 1 << bitDepth
		}
	}
	pixelOffset := 14 + headerSize + int(paletteCount*4)
	if pixelOffset >= len(payload) || int64(pixelOffset)+int64(len(payload)) > math.MaxUint32 {
		return nil, errors.New("ICO bitmap is invalid")
	}
	bitmap := make([]byte, 14+len(payload))
	copy(bitmap[14:], payload)
	bitmap[0], bitmap[1] = 'B', 'M'
	binary.LittleEndian.PutUint32(bitmap[2:6], uint32(len(bitmap)))
	binary.LittleEndian.PutUint32(bitmap[10:14], uint32(pixelOffset))
	binary.LittleEndian.PutUint32(bitmap[22:26], uint32(height))
	decoded, err := bmp.Decode(bytes.NewReader(bitmap))
	if err != nil {
		return nil, errors.New("ICO bitmap could not be decoded")
	}
	maskOffset := pixelOffset + ((int(width)*bitDepth+31)/32*4)*int(height)
	maskStride := (int(width) + 31) / 32 * 4
	if maskOffset+maskStride*int(height) <= len(payload) {
		canvas := image.NewNRGBA(image.Rect(0, 0, int(width), int(height)))
		for y := range int(height) {
			maskY := int(height) - 1 - y
			for x := range int(width) {
				c := color.NRGBAModel.Convert(decoded.At(x, y)).(color.NRGBA)
				maskByte := payload[maskOffset+maskY*maskStride+x/8]
				if maskByte&(0x80>>uint(x&7)) != 0 {
					c.A = 0
				} else if bitDepth == 32 && c.A == 0 {
					c.A = 255
				}
				canvas.SetNRGBA(x, y, c)
			}
		}
		return canvas, nil
	}
	return decoded, nil
}

func writeCacheFile(directory, path string, data []byte) error {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".branding-variant-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	writeErr := temporary.Chmod(0o600)
	if writeErr == nil {
		_, writeErr = temporary.Write(data)
	}
	if writeErr == nil {
		writeErr = temporary.Sync()
	}
	closeErr := temporary.Close()
	if writeErr != nil {
		_ = os.Remove(name)
		return writeErr
	}
	if closeErr != nil {
		_ = os.Remove(name)
		return closeErr
	}
	return os.Rename(name, path)
}
