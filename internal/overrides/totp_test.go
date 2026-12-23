package overrides

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/totp"
)

func TestTOTPCodeAndTOTPCodes(t *testing.T) {
	ctx := context.Background()
	s, st, dir := newSaved(t, nil)

	// No TOTP configured yet.
	now := time.Unix(1700000020, 0).UTC() // 1700000020 % 30 == 10 -> remaining 20
	if snap, ok, err := s.TOTPCode(ctx, "H1_TOTP_SECRET", now); err != nil || ok || snap.Code != "" {
		t.Fatalf("empty TOTPCode = (%+v, %v, %v), want zero", snap, ok, err)
	}
	if list, err := s.TOTPCodes(ctx, now); err != nil || len(list) != 0 {
		t.Fatalf("empty TOTPCodes = (%+v, %v), want empty", list, err)
	}

	const secretH1 = "JBSWY3DPEHPK3PXP"
	const secretBC = "GEZDGNBVGY3TQOJQ"
	if err := s.Save(ctx, map[string]*string{
		"H1_TOTP_SECRET": ptr(secretH1),
		"BC_EMAIL":       ptr("hunter@example.com"),
		"BC_PASSWORD":    ptr(password),
		"BC_TOTP_SECRET": ptr(secretBC),
	}); err != nil {
		t.Fatal(err)
	}

	wantH1, err := totp.Code(secretH1, now)
	if err != nil {
		t.Fatal(err)
	}
	wantBC, err := totp.Code(secretBC, now)
	if err != nil {
		t.Fatal(err)
	}

	snap, ok, err := s.TOTPCode(ctx, "H1_TOTP_SECRET", now)
	if err != nil || !ok {
		t.Fatalf("TOTPCode H1 = (%+v, %v, %v)", snap, ok, err)
	}
	if snap.Field != "H1_TOTP_SECRET" || snap.Code != wantH1 || snap.Formatted != wantH1[:3]+" "+wantH1[3:] {
		t.Errorf("unexpected H1 snapshot: %+v (want code %q)", snap, wantH1)
	}
	if snap.Period != 30 || snap.Remaining != 20 {
		t.Errorf("period/remaining = (%d, %d), want (30, 20)", snap.Period, snap.Remaining)
	}

	// Step boundary remaining range must stay in 1..30.
	startOfStep := time.Unix(1700000010, 0).UTC()
	if boundary, ok, err := s.TOTPCode(ctx, "H1_TOTP_SECRET", startOfStep); err != nil || !ok || boundary.Remaining != 30 {
		t.Fatalf("start-of-step remaining = (%+v, %v, %v), want 30", boundary, ok, err)
	}
	endOfStep := startOfStep.Add(29 * time.Second)
	if boundary, ok, err := s.TOTPCode(ctx, "H1_TOTP_SECRET", endOfStep); err != nil || !ok || boundary.Remaining != 1 {
		t.Fatalf("end-of-step remaining = (%+v, %v, %v), want 1", boundary, ok, err)
	}

	// Non-TOTP fields are ignored safely.
	if _, ok, err := s.TOTPCode(ctx, "BC_PASSWORD", now); err != nil || ok {
		t.Fatalf("non-TOTP field returned ok=%v err=%v", ok, err)
	}

	// TOTPCodes returns all configured TOTP secrets in catalog order without leaking secrets.
	list, err := s.TOTPCodes(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Field != "H1_TOTP_SECRET" || list[1].Field != "BC_TOTP_SECRET" {
		t.Fatalf("TOTPCodes = %+v, want [H1, BC]", list)
	}
	if list[1].Code != wantBC || list[1].Formatted != wantBC[:3]+" "+wantBC[3:] {
		t.Errorf("BC snapshot = %+v, want %q", list[1], wantBC)
	}

	// Corrupted/unreadable secret must not break other TOTP codes or leak secrets.
	if err := s.Save(ctx, map[string]*string{
		"YWH_EMAIL":       ptr("hunter@example.com"),
		"YWH_PASSWORD":    ptr(password),
		"YWH_TOTP_SECRET": ptr(secretH1),
	}); err != nil {
		t.Fatal(err)
	}
	// Directly write corrupted ciphertext for BC_TOTP_SECRET to simulate UnreadableError.
	if err := st.UpdateAppSettings(ctx, func(store.AppSettingsSnapshot) (store.AppSettingsUpdate, error) {
		return store.AppSettingsUpdate{Values: map[string]*string{"BC_TOTP_SECRET": ptr("corrupt-ciphertext")}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.TOTPCode(ctx, "BC_TOTP_SECRET", now); err != nil || ok {
		t.Fatalf("unreadable TOTPCode = (%v, %v), want (false, nil)", ok, err)
	}
	if got, err := s.TOTPCodes(ctx, now); err != nil || len(got) != 2 {
		t.Fatalf("TOTPCodes with one unreadable = %+v, %v; want H1 and YWH", got, err)
	}

	// Missing key returns ok=false, nil without leaking secret.
	if err := os.Remove(filepath.Join(dir, secretbox.KeyFile)); err != nil {
		t.Fatal(err)
	}
	if snap, ok, err := s.TOTPCode(ctx, "H1_TOTP_SECRET", now); err != nil || ok || strings.Contains(snap.Code, secretH1) {
		t.Fatalf("missing-key TOTPCode = (%+v, %v, %v), want (zero, false, nil)", snap, ok, err)
	}
	if list, err := s.TOTPCodes(ctx, now); err != nil || len(list) != 0 {
		t.Fatalf("missing-key TOTPCodes = (%+v, %v), want (nil, nil)", list, err)
	}
}

func TestTOTPCodeRejectsInvalidBase32WithoutLeaking(t *testing.T) {
	ctx := context.Background()
	s, st, dir := newSaved(t, nil)
	box, err := secretbox.LoadOrCreate(filepath.Join(dir, secretbox.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	const badSecret = "INVALID-BASE32-SECRET-111"
	sealed, err := box.Seal("H1_TOTP_SECRET", badSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateAppSettings(ctx, func(store.AppSettingsSnapshot) (store.AppSettingsUpdate, error) {
		return store.AppSettingsUpdate{Values: map[string]*string{"H1_TOTP_SECRET": ptr(sealed)}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	snap, ok, err := s.TOTPCode(ctx, "H1_TOTP_SECRET", time.Unix(1700000010, 0))
	if err != nil || ok || snap.Code != "" {
		t.Fatalf("invalid base32 TOTPCode = (%+v, %v, %v), want (zero, false, nil)", snap, ok, err)
	}
}

func TestTOTPCodeWithOnePasswordReferences(t *testing.T) {
	ctx := context.Background()
	s, _, _ := newSaved(t, nil)
	now := time.Unix(1700000020, 0).UTC()
	const secretBase32 = "JBSWY3DPEHPK3PXP"

	if err := s.Save(ctx, map[string]*string{
		"HUNTDECK_1PASSWORD_TOKEN": ptr("ops_fake_token"),
		"H1_TOTP_SECRET":           ptr("op://v1/i1/otp"),
		"BC_EMAIL":                 ptr("hunter@example.com"),
		"BC_PASSWORD":              ptr(password),
		"BC_TOTP_SECRET":           ptr("op://v1/i2/otp?attribute=otp"),
		"YWH_EMAIL":                ptr("hunter@example.com"),
		"YWH_PASSWORD":             ptr(password),
		"YWH_TOTP_SECRET":          ptr(secretBase32),
	}); err != nil {
		t.Fatal(err)
	}

	// Without a resolver, op:// TOTP fields skip gracefully without affecting plain ones.
	if _, ok, err := s.TOTPCode(ctx, "H1_TOTP_SECRET", now); err != nil || ok {
		t.Fatalf("nil resolver TOTPCode = (%v, %v), want (false, nil)", ok, err)
	}
	list, err := s.TOTPCodes(ctx, now)
	if err != nil || len(list) != 1 || list[0].Field != "YWH_TOTP_SECRET" {
		t.Fatalf("nil resolver TOTPCodes = (%+v, %v), want [YWH_TOTP_SECRET]", list, err)
	}

	// With a resolver returning a base32 secret or a pre-computed 6-digit OTP code.
	s.SetOnePasswordResolver(func(_ context.Context, ref string) (string, error) {
		switch ref {
		case "op://v1/i1/otp":
			return secretBase32, nil
		case "op://v1/i2/otp?attribute=otp":
			return "482910", nil
		default:
			return "", os.ErrNotExist
		}
	})

	wantH1, err := totp.Code(secretBase32, now)
	if err != nil {
		t.Fatal(err)
	}
	snapH1, ok, err := s.TOTPCode(ctx, "H1_TOTP_SECRET", now)
	if err != nil || !ok || snapH1.Code != wantH1 {
		t.Fatalf("H1 op:// TOTPCode = (%+v, %v, %v), want %q", snapH1, ok, err, wantH1)
	}
	snapBC, ok, err := s.TOTPCode(ctx, "BC_TOTP_SECRET", now)
	if err != nil || !ok || snapBC.Code != "482910" || snapBC.Formatted != "482 910" || snapBC.Remaining != 20 || snapBC.Period != 30 {
		t.Fatalf("BC op:// OTP code = (%+v, %v, %v), want 482910/20/30", snapBC, ok, err)
	}

	all, err := s.TOTPCodes(ctx, now)
	if err != nil || len(all) != 3 {
		t.Fatalf("TOTPCodes with op:// resolver = (%+v, %v), want 3 snapshots", all, err)
	}
}
