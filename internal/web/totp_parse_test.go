package web

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"github.com/mdpsec/huntdeck/internal/totp"
)

func makeTestQRPNG(t *testing.T, payload string) []byte {
	t.Helper()
	bm, err := qrcode.NewQRCodeWriter().Encode(payload, gozxing.BarcodeFormat_QR_CODE, 220, 220, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := bm.Bounds()
	img := image.NewRGBA(b)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if bm.Get(x, y) {
				img.Set(x, y, color.Black)
			} else {
				img.Set(x, y, color.White)
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestTOTPParseHandler(t *testing.T) {
	s := &server{Deps: Deps{Log: slog.New(slog.DiscardHandler)}}

	t.Run("JSON otpauth URL", func(t *testing.T) {
		body := `{"text":"otpauth://totp/HackerOne:hunter%40example.com?secret=jbswy3dpehpk3pxp&issuer=HackerOne"}`
		req := httptest.NewRequest(http.MethodPost, "/settings/totp/parse", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.totpParse(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", got)
		}
		var reply totpParseReply
		if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		if reply.Secret != "JBSWY3DPEHPK3PXP" || reply.Issuer != "HackerOne" || reply.Account != "hunter@example.com" {
			t.Fatalf("unexpected reply metadata: %+v", reply)
		}
		if len(reply.Code) != 6 || reply.Formatted != reply.Code[:3]+" "+reply.Code[3:] {
			t.Fatalf("unexpected code formatting: %+v", reply)
		}
		if reply.Period != 30 || reply.Remaining < 1 || reply.Remaining > 30 {
			t.Fatalf("unexpected timing: %+v", reply)
		}
		want, _ := totp.Code("JBSWY3DPEHPK3PXP", time.Now())
		if reply.Code != want {
			// Guard against exact 30s boundary race by checking +/-1s.
			wantPrev, _ := totp.Code("JBSWY3DPEHPK3PXP", time.Now().Add(-time.Second))
			if reply.Code != wantPrev {
				t.Fatalf("code = %q, want %q", reply.Code, want)
			}
		}
	})

	t.Run("multipart QR image", func(t *testing.T) {
		qrBytes := makeTestQRPNG(t, "otpauth://totp/Bugcrowd:sec%40example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Bugcrowd")
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, err := mw.CreateFormFile("image", "qr.png")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(qrBytes); err != nil {
			t.Fatal(err)
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}

		req := httptest.NewRequest(http.MethodPost, "/settings/totp/parse", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		s.totpParse(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var reply totpParseReply
		if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		if reply.Secret != "GEZDGNBVGY3TQOJQ" || reply.Issuer != "Bugcrowd" || reply.Account != "sec@example.com" {
			t.Fatalf("unexpected reply: %+v", reply)
		}
	})

	t.Run("bad input returns 400 without echoing secret", func(t *testing.T) {
		const sensitive = "otpauth://hotp/Acme?secret=JBSWY3DPEHPK3PXP"
		req := httptest.NewRequest(http.MethodPost, "/settings/totp/parse", strings.NewReader(`{"text":"`+sensitive+`"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.totpParse(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "JBSWY3DPEHPK3PXP") {
			t.Fatal("error response leaked secret")
		}
	})

	t.Run("read-only returns 404", func(t *testing.T) {
		ro := &server{Deps: Deps{Log: slog.New(slog.DiscardHandler), ReadOnly: true}}
		req := httptest.NewRequest(http.MethodPost, "/settings/totp/parse", strings.NewReader(`{"text":"JBSWY3DPEHPK3PXP"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		ro.totpParse(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
	})
}
