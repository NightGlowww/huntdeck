package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/totp"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

func TestBugcrowdDeferredOTP(t *testing.T) {
	const ref = "op://vault/item/otp?attribute=otp"
	cfg := config.Config{Bugcrowd: config.Bugcrowd{Email: "user@example.com", Password: "stored", TOTPSecret: ref}}
	client := &fakeOnePasswordClient{refs: map[string]string{ref: "012345"}}
	got, failures := resolveOnePasswordConfig(t.Context(), client, cfg, nil)
	if len(failures) != 0 || len(client.calls) != 0 || got.Bugcrowd.TOTPSecret != "" {
		t.Fatal("a live OTP must stay a reference until the challenge")
	}
	opts := loginSources(cfg, client)["bugcrowd"]
	if opts.Code == nil {
		t.Fatal("expected an on-demand provider with no local seed")
	}
	for _, current := range []string{"012345", "654321"} {
		client.refs[ref] = current
		if code, err := opts.Code(t.Context(), time.Now()); err != nil || code != current {
			t.Fatal("did not resolve the current code")
		}
	}
	client.errs = map[string]error{ref: errors.New("private provider failure for " + ref)}
	if code, err := opts.Code(t.Context(), time.Now()); code != "" || err == nil || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), ref) {
		t.Fatal("provider failures must be redacted and must not reuse an old code")
	}
	disabled, failures := resolveOnePasswordConfig(t.Context(), nil, cfg, nil)
	if disabled.Bugcrowd.Enabled() || failures["bugcrowd"] == "" {
		t.Fatal("missing provider must disable the affected group")
	}
}

// Rotate the values after startup. A binding must continue to resolve its
// own account's values without depending on another login or the UI cache.
func TestLoginSourcesAcrossPlatforms(t *testing.T) {
	names := map[string]string{"hackerone": "H1", "bugcrowd": "BC", "intigriti": "IT", "yeswehack": "YWH", "vulbox": "VB", "gobugfree": "GBF", "inspectiv": "INS", "cyberbay": "CB"}
	fields := map[string]string{"HUNTDECK_1PASSWORD_TOKEN": "ops_test", "IH_API_KEY": "op://vault/issuehunt/api"}
	client := &fakeOnePasswordClient{refs: map[string]string{"op://vault/issuehunt/api": "key"}}
	for group, prefix := range names {
		ref := "op://vault/" + group + "/password"
		fields[prefix+"_PASSWORD"] = ref
		client.refs[ref] = "startup"
		if group != "inspectiv" {
			fields[prefix+"_TOTP_SECRET"] = "op://vault/" + group + "/otp?attribute=totp"
		}
	}
	cfg, err := config.Load(config.Source{LookupEnv: func(k string) (string, bool) { v, ok := fields[k]; return v, ok }})
	if err != nil {
		t.Fatal(err)
	}
	src := loginSources(cfg, client)
	runtime, failures := resolveOnePasswordConfig(t.Context(), client, cfg, nil)
	if len(failures) != 0 || len(src) != len(names) || runtime.IssueHunt.APIKey.Reveal() != "key" {
		t.Fatal("expected only the eight website logins and the resolved API key")
	}
	for _, call := range client.calls {
		if strings.Contains(call, "?attribute=") {
			t.Fatal("resolved a live code during startup")
		}
	}
	for group, prefix := range names {
		a := &weblogin.Account{Password: "startup", Sources: src[group], Now: func() time.Time { return time.Unix(1800000005, 0) }}
		ref := fields[prefix+"_PASSWORD"]
		client.refs[ref] = "  new " + group + "  "
		if got, err := a.SignInPassword(t.Context()); err != nil || got != client.refs[ref] {
			t.Fatalf("%s did not read its rotated password", group)
		}
		delete(client.refs, ref)
		if got, err := a.SignInPassword(t.Context()); err == nil || got != "" || strings.Contains(err.Error(), "op://") {
			t.Fatalf("%s reused the old password or leaked the failure", group)
		}
		if group == "inspectiv" {
			if a.HasTOTP() {
				t.Fatal("unexpected OTP method on Inspectiv")
			}
			continue
		}
		ref = fields[prefix+"_TOTP_SECRET"]
		client.refs[ref] = "012345"
		if got, err := a.Code(t.Context()); err != nil || got != "012345" {
			t.Fatalf("%s did not read a current OTP", group)
		}
		delete(client.refs, ref)
	}
	cfg.ReadOnly = true
	if len(loginSources(cfg, client)) != 0 || len(loginSources(cfg, nil)) != 0 {
		t.Fatal("read-only mode must not retain a provider")
	}
}

func TestLoginSourceSetupKey(t *testing.T) {
	const ref = "op://vault/item/setup"
	cfg := config.Config{Bugcrowd: config.Bugcrowd{TOTPSecret: ref}}
	client := &fakeOnePasswordClient{refs: map[string]string{ref: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"}}
	a := loginSources(cfg, client)["bugcrowd"]
	now := time.Unix(1800000005, 0)
	want, _ := totp.Code("JBSWY3DPEHPK3PXP", now)
	if got, err := a.Code(t.Context(), now); err != nil || got != want {
		t.Fatal("legacy setup-key reference could not generate a current code")
	}
}
