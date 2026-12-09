package totp

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	_ "image/jpeg" // register JPEG decoder for QR screenshots
	_ "image/png"  // register PNG decoder for QR screenshots
	"io"
	"net/url"
	"strings"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	_ "golang.org/x/image/webp" // register WebP decoder for QR screenshots
)

const (
	maxQRImageBytes  = 8 << 20    // 8 MiB upload / image read limit
	maxQRImagePixels = 32_000_000 // guard against decompression-bomb dimensions
	qrQuietZonePx    = 24
)

// ErrHOTPUnsupported is returned when an otpauth://hotp/ URL is supplied.
var ErrHOTPUnsupported = errors.New("totp: HOTP URLs are not supported; use a time-based (TOTP) authenticator secret")

// Parsed is the normalized result of parsing an otpauth:// URL, a QR code, or
// a raw Base32 secret.
type Parsed struct {
	Secret  string
	Issuer  string
	Account string
}

// ParseInput accepts either an otpauth://totp/... URL or a raw Base32 secret
// (tolerating spaces, dashes, lowercase, and padding) and returns the
// normalized uppercase unpadded Base32 secret along with any issuer/account.
func ParseInput(raw string) (Parsed, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Parsed{}, ErrBadSecret
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "otpauth://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return Parsed{}, fmt.Errorf("totp: invalid otpauth URL: %w", err)
		}
		kind := strings.ToLower(u.Host)
		switch kind {
		case "hotp":
			return Parsed{}, ErrHOTPUnsupported
		case "totp":
		default:
			return Parsed{}, fmt.Errorf("totp: unsupported otpauth URL type %q; expected totp", u.Host)
		}
		q := u.Query()
		normSecret, _, err := decodeBase32(q.Get("secret"))
		if err != nil {
			return Parsed{}, err
		}
		label := strings.TrimPrefix(u.Path, "/")
		var pathIssuer, account string
		if left, right, ok := strings.Cut(label, ":"); ok {
			pathIssuer = strings.TrimSpace(left)
			account = strings.TrimSpace(right)
		} else {
			account = strings.TrimSpace(label)
		}
		issuer := strings.TrimSpace(q.Get("issuer"))
		if issuer == "" {
			issuer = pathIssuer
		}
		return Parsed{
			Secret:  normSecret,
			Issuer:  issuer,
			Account: account,
		}, nil
	}
	normSecret, _, err := decodeBase32(trimmed)
	if err != nil {
		return Parsed{}, err
	}
	return Parsed{Secret: normSecret}, nil
}

// ParseQRImage decodes a PNG, JPEG, or WebP QR code screenshot (up to 8 MiB)
// and parses its payload via ParseInput. It retries with a white quiet-zone
// border and luminance inversion for tightly cropped or dark-mode screenshots.
func ParseQRImage(r io.Reader) (Parsed, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxQRImageBytes+1))
	if err != nil {
		return Parsed{}, fmt.Errorf("totp: read QR image: %w", err)
	}
	if len(data) == 0 {
		return Parsed{}, errors.New("totp: QR image is empty")
	}
	if len(data) > maxQRImageBytes {
		return Parsed{}, errors.New("totp: QR image exceeds 8 MiB limit")
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return Parsed{}, fmt.Errorf("totp: decode QR image: %w", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width)*int64(cfg.Height) > maxQRImagePixels {
		return Parsed{}, errors.New("totp: QR image dimensions are invalid or too large")
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return Parsed{}, fmt.Errorf("totp: decode QR image: %w", err)
	}

	reader := qrcode.NewQRCodeReader()
	hints := map[gozxing.DecodeHintType]any{
		gozxing.DecodeHintType_TRY_HARDER: true,
	}
	candidates := []func() image.Image{
		func() image.Image { return img },
		func() image.Image { return padWhiteBorder(img, qrQuietZonePx) },
		func() image.Image { return invertWithWhiteBorder(img, qrQuietZonePx) },
	}
	for _, build := range candidates {
		bmp, err := gozxing.NewBinaryBitmapFromImage(build())
		if err != nil {
			continue
		}
		reader.Reset()
		res, err := reader.Decode(bmp, hints)
		if err == nil && res != nil {
			return ParseInput(res.GetText())
		}
	}
	return Parsed{}, errors.New("totp: could not find a valid QR code in image")
}

func padWhiteBorder(src image.Image, border int) image.Image {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewRGBA(image.Rect(0, 0, w+2*border, h+2*border))
	draw.Draw(dst, dst.Bounds(), image.White, image.Point{}, draw.Src)
	draw.Draw(dst, image.Rect(border, border, border+w, border+h), src, b.Min, draw.Over)
	return dst
}

func invertWithWhiteBorder(src image.Image, border int) image.Image {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewGray(image.Rect(0, 0, w+2*border, h+2*border))
	for i := range dst.Pix {
		dst.Pix[i] = 0xff
	}
	for y := range h {
		for x := range w {
			r, g, bl, _ := src.At(b.Min.X+x, b.Min.Y+y).RGBA()
			lum := (19595*r + 38470*g + 7471*bl + 1<<15) >> 24
			dst.SetGray(border+x, border+y, color.Gray{Y: uint8(255 - lum)})
		}
	}
	return dst
}
