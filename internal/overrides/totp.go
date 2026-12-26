package overrides

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/totp"
)

// TOTPSnapshot holds a live 6-digit RFC 6238 code and its remaining validity
// window for a configured *_TOTP_SECRET setting. It never exposes the secret.
type TOTPSnapshot struct {
	Field     string
	Code      string
	Formatted string
	Remaining int
	Period    int
}

// TOTPCode returns the current 6-digit code for a configured *_TOTP_SECRET
// field without ever returning or logging the base32 secret. Missing,
// unreadable, or invalid secrets return ok=false with a nil error.
func (s *Saved) TOTPCode(ctx context.Context, fieldName string, now time.Time) (TOTPSnapshot, bool, error) {
	f, ok := config.ManagedField(fieldName)
	if !ok || !strings.HasSuffix(f.Name, "_TOTP_SECRET") {
		return TOTPSnapshot{}, false, nil
	}
	vals, unreadable, keyUnavailable, ok, err := s.decodedValues(ctx)
	if err != nil || !ok || keyUnavailable || slices.Contains(unreadable, fieldName) {
		return TOTPSnapshot{}, false, err
	}
	raw := vals[fieldName]
	if onepassword.IsReference(raw) {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		start := time.Now()
		resolved, rerr := s.resolveOP(rctx, raw)
		if rerr != nil {
			return TOTPSnapshot{}, false, nil
		}
		if onepassword.IsOTPReference(raw) {
			// Do not extend the lifetime of a code that crossed a window
			// during network I/O. Never treat a malformed code as a seed.
			if !isSixDigitCode(strings.TrimSpace(resolved)) || (now.IsZero() && totp.Step(start) != totp.Step(time.Now())) {
				return TOTPSnapshot{}, false, nil
			}
		}
		raw = resolved
	}
	return buildTOTPSnapshot(fieldName, raw, now)
}

// TOTPCodes returns live 6-digit codes for every valid configured
// *_TOTP_SECRET field in catalog order.
func (s *Saved) TOTPCodes(ctx context.Context, now time.Time) ([]TOTPSnapshot, error) {
	return s.totpSnapshots(ctx, now, true)
}

// TOTPWidgets keeps local countdowns live but returns only the field name
// for vault-backed codes. Rendering a page never needs a provider request.
func (s *Saved) TOTPWidgets(ctx context.Context, now time.Time) ([]TOTPSnapshot, error) {
	return s.totpSnapshots(ctx, now, false)
}

func (s *Saved) totpSnapshots(ctx context.Context, now time.Time, resolve bool) ([]TOTPSnapshot, error) {
	vals, unreadable, keyUnavailable, ok, err := s.decodedValues(ctx)
	if err != nil || !ok || keyUnavailable {
		return nil, err
	}
	var out []TOTPSnapshot
	for _, f := range config.Editable {
		if !strings.HasSuffix(f.Name, "_TOTP_SECRET") || slices.Contains(unreadable, f.Name) {
			continue
		}
		raw := vals[f.Name]
		if onepassword.IsReference(raw) {
			if !resolve {
				out = append(out, TOTPSnapshot{Field: f.Name})
				continue
			}
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			resolved, rerr := s.resolveOP(rctx, raw)
			cancel()
			if rerr != nil {
				continue
			}
			raw = resolved
		}
		if snap, valid, _ := buildTOTPSnapshot(f.Name, raw, now); valid {
			out = append(out, snap)
		}
	}
	return out, nil
}

func (s *Saved) decodedValues(ctx context.Context) (vals map[string]string, unreadable []string, keyUnavailable, ok bool, err error) {
	if s == nil || s.store == nil {
		return nil, nil, false, false, nil
	}
	state, err := s.store.AppSettings(ctx)
	if err != nil {
		return nil, nil, false, false, err
	}
	if !state.Initialized {
		return nil, nil, false, false, nil
	}
	vals, unreadable, err = s.decode(state.Values)
	if err != nil {
		var bad *UnreadableError
		if !errors.As(err, &bad) {
			return nil, nil, false, false, err
		}
		if bad.KeyUnavailable {
			return nil, unreadable, true, true, nil
		}
	}
	return vals, unreadable, false, true, nil
}

func buildTOTPSnapshot(fieldName, secret string, now time.Time) (TOTPSnapshot, bool, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return TOTPSnapshot{}, false, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	var code string
	if isSixDigitCode(secret) {
		code = secret
	} else {
		var err error
		code, err = totp.Code(secret, now)
		if err != nil {
			// Never surface secret material or base32 hints as a live-code error.
			return TOTPSnapshot{}, false, nil
		}
	}
	period := int(totp.Period / time.Second)
	elapsed := int(((now.Unix() % int64(period)) + int64(period)) % int64(period))
	remaining := period - elapsed
	formatted := code
	if len(code) == 6 {
		formatted = code[:3] + " " + code[3:]
	}
	return TOTPSnapshot{
		Field:     fieldName,
		Code:      code,
		Formatted: formatted,
		Remaining: remaining,
		Period:    period,
	}, true, nil
}

func isSixDigitCode(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
