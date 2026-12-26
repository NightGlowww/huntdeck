package main

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/totp"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

// Capture only the references, before startup resolves the settings. The
// account used to claim a session stays fixed. A new sign-in reads the
// current password and code from that account's bound fields, even after
// rotation. The caller owns the client for the lifetime of the platforms.
func loginSources(cfg config.Config, client onepassword.Client) map[string]weblogin.Sources {
	if client == nil || cfg.ReadOnly {
		return nil
	}
	out := make(map[string]weblogin.Sources)
	for _, binding := range collectConfigOnePasswordRefs(cfg) {
		ref := binding.ref
		resolve := func(ctx context.Context) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, onePasswordResolveTimeout)
			defer cancel()
			v, err := client.Resolve(ctx, ref)
			if err != nil || v == "" || onepassword.IsReference(v) {
				return "", errors.New("1Password login field unavailable")
			}
			return v, nil
		}
		src := out[binding.group]
		switch {
		case strings.HasSuffix(binding.field, "_PASSWORD"):
			src.Password = resolve
		case strings.HasSuffix(binding.field, "_TOTP_SECRET"):
			src.Code = func(ctx context.Context, now time.Time) (string, error) {
				v, err := resolve(ctx)
				if err != nil {
					return "", err
				}
				if onepassword.IsOTPReference(ref) {
					return strings.TrimSpace(v), nil
				}
				// Older bindings may supply a Base32 key or otpauth URI.
				code, err := totp.Code(v, now)
				if err != nil {
					return "", errors.New("1Password authenticator key unavailable")
				}
				return code, nil
			}
		default:
			continue
		}
		out[binding.group] = src
	}
	return out
}
