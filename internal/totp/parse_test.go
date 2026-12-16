package totp

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

func TestParseInput(t *testing.T) {
	t.Run("raw base32 normalized", func(t *testing.T) {
		p, err := ParseInput(" jbsw-y3dp ehpk 3pxp==== ")
		if err != nil {
			t.Fatal(err)
		}
		if p.Secret != "JBSWY3DPEHPK3PXP" || p.Issuer != "" || p.Account != "" {
			t.Fatalf("got %+v", p)
		}
	})

	t.Run("otpauth totp url", func(t *testing.T) {
		raw := "otpauth://totp/HackerOne:hunter%40example.com?secret=jbswy3dpehpk3pxp====&issuer=HackerOne"
		p, err := ParseInput(raw)
		if err != nil {
			t.Fatal(err)
		}
		if p.Secret != "JBSWY3DPEHPK3PXP" || p.Issuer != "HackerOne" || p.Account != "hunter@example.com" {
			t.Fatalf("got %+v", p)
		}
		// Direct Code() on otpauth:// URL matches normalized secret.
		now := time.Unix(1700000000, 0)
		want, err := Code(p.Secret, now)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Code(raw, now)
		if err != nil || got != want {
			t.Fatalf("Code(otpauth) = (%q, %v), want %q", got, err, want)
		}
	})

	t.Run("otpauth issuer falls back to label", func(t *testing.T) {
		p, err := ParseInput("otpauth://totp/Bugcrowd:alice%40example.com?secret=JBSWY3DPEHPK3PXP")
		if err != nil {
			t.Fatal(err)
		}
		if p.Issuer != "Bugcrowd" || p.Account != "alice@example.com" {
			t.Fatalf("got %+v", p)
		}
	})

	t.Run("hotp rejected clearly", func(t *testing.T) {
		_, err := ParseInput("otpauth://hotp/HackerOne:hunter@example.com?secret=JBSWY3DPEHPK3PXP&counter=1")
		if !errors.Is(err, ErrHOTPUnsupported) {
			t.Fatalf("got err = %v, want ErrHOTPUnsupported", err)
		}
		if _, err := Code("otpauth://hotp/HackerOne?secret=JBSWY3DPEHPK3PXP", time.Now()); !errors.Is(err, ErrHOTPUnsupported) {
			t.Fatalf("Code(hotp) err = %v, want ErrHOTPUnsupported", err)
		}
	})

	t.Run("invalid secret rejected", func(t *testing.T) {
		for _, bad := range []string{"", "not-base32!", "otpauth://totp/Acme?secret=bad!"} {
			if _, err := ParseInput(bad); err == nil {
				t.Errorf("ParseInput(%q) succeeded, want error", bad)
			}
		}
	})
}

func renderQRCodePNG(t *testing.T, payload string, margin int, invert bool, asJPEG bool) []byte {
	t.Helper()
	w := qrcode.NewQRCodeWriter()
	hints := map[gozxing.EncodeHintType]any{
		gozxing.EncodeHintType_MARGIN: margin,
	}
	bm, err := w.Encode(payload, gozxing.BarcodeFormat_QR_CODE, 240, 240, hints)
	if err != nil {
		t.Fatal(err)
	}
	b := bm.Bounds()
	img := image.NewRGBA(b)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			set := bm.Get(x, y)
			if invert {
				if set {
					img.Set(x, y, color.White)
				} else {
					img.Set(x, y, color.Black)
				}
			} else {
				if set {
					img.Set(x, y, color.Black)
				} else {
					img.Set(x, y, color.White)
				}
			}
		}
	}
	var buf bytes.Buffer
	if asJPEG {
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 95}); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := png.Encode(&buf, img); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestParseQRImage(t *testing.T) {
	const uri = "otpauth://totp/HackerOne:hunter%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=HackerOne"
	now := time.Unix(1700000000, 0)
	wantCode, err := Code("JBSWY3DPEHPK3PXP", now)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		margin int
		invert bool
		asJPEG bool
	}{
		{name: "standard white-bg PNG", margin: 4, invert: false},
		{name: "standard white-bg JPEG", margin: 4, invert: false, asJPEG: true},
		{name: "tightly cropped zero-margin PNG", margin: 0, invert: false},
		{name: "dark-mode inverted zero-margin PNG", margin: 0, invert: true},
		{name: "dark-mode inverted standard PNG", margin: 4, invert: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := renderQRCodePNG(t, uri, tc.margin, tc.invert, tc.asJPEG)
			p, err := ParseQRImage(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("ParseQRImage failed: %v", err)
			}
			if p.Secret != "JBSWY3DPEHPK3PXP" || p.Issuer != "HackerOne" || p.Account != "hunter@example.com" {
				t.Fatalf("parsed = %+v", p)
			}
			gotCode, err := Code(p.Secret, now)
			if err != nil || gotCode != wantCode {
				t.Fatalf("Code = (%q, %v), want %q", gotCode, err, wantCode)
			}
		})
	}

	t.Run("full-window screenshot with small modal QR", func(t *testing.T) {
		bm, err := qrcode.NewQRCodeWriter().Encode(uri, gozxing.BarcodeFormat_QR_CODE, 96, 96, map[gozxing.EncodeHintType]any{
			gozxing.EncodeHintType_MARGIN: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		canvas := image.NewRGBA(image.Rect(0, 0, 1440, 900))
		// Grey backdrop like a dimmed modal screen
		draw.Draw(canvas, canvas.Bounds(), image.NewUniform(color.RGBA{R: 110, G: 114, B: 122, A: 255}), image.Point{}, draw.Src)
		// White centered modal dialog
		modal := image.Rect(470, 200, 970, 720)
		draw.Draw(canvas, modal, image.White, image.Point{}, draw.Src)
		// Small 96x96 QR inside the lower-center of the modal
		qx, qy := 672, 530
		qb := bm.Bounds()
		for y := qb.Min.Y; y < qb.Max.Y; y++ {
			for x := qb.Min.X; x < qb.Max.X; x++ {
				if bm.Get(x, y) {
					canvas.Set(qx+x-qb.Min.X, qy+y-qb.Min.Y, color.Black)
				} else {
					canvas.Set(qx+x-qb.Min.X, qy+y-qb.Min.Y, color.White)
				}
			}
		}
		var buf bytes.Buffer
		if err := png.Encode(&buf, canvas); err != nil {
			t.Fatal(err)
		}
		p, err := ParseQRImage(&buf)
		if err != nil {
			t.Fatalf("ParseQRImage full-window modal failed: %v", err)
		}
		if p.Secret != "JBSWY3DPEHPK3PXP" {
			t.Fatalf("parsed secret mismatch, got len %d", len(p.Secret))
		}
	})

	t.Run("non-QR image returns error", func(t *testing.T) {
		blank := image.NewRGBA(image.Rect(0, 0, 64, 64))
		var buf bytes.Buffer
		if err := png.Encode(&buf, blank); err != nil {
			t.Fatal(err)
		}
		if _, err := ParseQRImage(&buf); err == nil {
			t.Fatal("expected error for blank image")
		}
	})

	t.Run("invalid image bytes returns error", func(t *testing.T) {
		if _, err := ParseQRImage(strings.NewReader("not an image")); err == nil {
			t.Fatal("expected error for non-image data")
		}
	})
}
