package weblogin

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/mdpsec/huntdeck/internal/totp"
)

// Sources fetch credentials at the step that consumes them. A configured
// source is authoritative even when its provider cannot answer.
type Sources struct {
	Password func(context.Context) (string, error)
	Code     func(context.Context, time.Time) (string, error)
}

// Account is who signs in. Browser and direct sign-ins share one code window.
type Account struct {
	Who             string
	Email, Password string
	TOTPSecret      string
	TOTPEnv         string
	Sources         Sources
	Now             func() time.Time
	Sleep           func(context.Context, time.Duration) error

	mu       sync.Mutex
	lastStep int64
}

// SignInPassword looks up a rotated password only when a sign-in needs it.
// Never return provider diagnostics, which can contain secrets or item names.
func (a *Account) SignInPassword(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if a.Sources.Password == nil {
		return a.Password, nil
	}
	password, err := a.Sources.Password(ctx)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil || password == "" {
		return "", errors.New("1Password could not provide the sign-in password")
	}
	return password, nil
}

// FillPassword does not type a password if the login tab changed origins
// while the provider was answering.
func (a *Account) FillPassword(ctx context.Context, p Page, selector string) error {
	var origin string
	if a.Sources.Password != nil {
		if err := p.Eval(ctx, "location.origin", &origin); err != nil {
			return err
		}
	}
	password, err := a.SignInPassword(ctx)
	if err != nil {
		return err
	}
	if a.Sources.Password != nil {
		var current string
		if err := p.Eval(ctx, "location.origin", &current); err != nil {
			return err
		}
		if current != origin || current == "" || current == "null" {
			return errors.New("the sign-in page changed before password entry")
		}
	}
	return p.Fill(ctx, selector, password)
}

// HasTOTP covers both local setup keys and remote one-time passwords.
func (a *Account) HasTOTP() bool { return a.TOTPSecret != "" || a.Sources.Code != nil }

// Code avoids reusing a step and leaves time to type and submit a remote
// code. Discard one result if a slow lookup crossed its validity window.
func (a *Account) Code(ctx context.Context) (string, error) {
	if !a.HasTOTP() {
		return "", &Rejection{a.Who, "the account asks for a 2FA code; set " + a.TOTPEnv}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	const submitTime = 8 * time.Second
	for range 2 {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		now := a.now()
		if left := totp.NextStep(now).Sub(now); totp.Step(now) == a.lastStep || (a.Sources.Code != nil && left <= submitTime) {
			pause := a.Sleep
			if pause == nil {
				pause = sleep
			}
			if err := pause(ctx, left+time.Second); err != nil {
				return "", err
			}
			now = a.now()
			if totp.Step(now) == a.lastStep {
				return "", errors.New("waiting for the next TOTP code")
			}
		}
		var code string
		var err error
		if a.Sources.Code == nil {
			code, err = totp.Code(a.TOTPSecret, now)
			if err != nil {
				return "", &Rejection{a.Who, a.TOTPEnv + ": invalid authenticator setup key"}
			}
		} else {
			code, err = a.Sources.Code(ctx, now)
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if err != nil || len(code) != 6 || strings.Trim(code, "0123456789") != "" {
				return "", errors.New("1Password could not provide a six-digit TOTP code")
			}
			if totp.NextStep(now).Sub(a.now()) <= submitTime {
				continue
			}
		}
		a.lastStep = totp.Step(now)
		return code, nil
	}
	return "", errors.New("1Password TOTP code expired during retrieval")
}

func (a *Account) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}
