package onepassword

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDeriveScopeURL(t *testing.T) {
	cases := []struct {
		scope string
		want  string
	}{
		{"https://app.example.com/login", "https://app.example.com/login"},
		{"http://staging.example.com:8080", "http://staging.example.com:8080"},
		{"*.example.com", "https://example.com"},
		{"api.example.com", "https://api.example.com"},
		{"api.example.com/v1", "https://api.example.com/v1"},
		{"app.example.com:8443", "https://app.example.com:8443"},
		{"(whole program)", ""},
		{"program", ""},
		{"", ""},
		{"10.0.0.0/8", ""},
		{"192.0.2.1", ""},
		{"iOS App Store", ""},
		{"*foo.example.com", ""},
		{"https://user:pass@example.com", ""},
		{"localhost", ""},
	}
	for _, tc := range cases {
		if got := DeriveScopeURL(tc.scope); got != tc.want {
			t.Errorf("DeriveScopeURL(%q) = %q, want %q", tc.scope, got, tc.want)
		}
	}
}

func TestBuildTestCredentialItem(t *testing.T) {
	claimed := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	changed := time.Date(2026, 12, 15, 12, 30, 0, 0, time.UTC)
	in := TestCredentialItemInput{
		Platform:     "hackerone",
		Handle:       "acme",
		ProgramName:  "Acme Corp",
		ProgramURL:   "https://hackerone.com/acme",
		ScopeID:      "101",
		Scope:        "*.app.example.com",
		Username:     "hunter@example.com",
		Password:     "super-secret-pw",
		Details:      "Reset nightly at 00:00 UTC.",
		Instructions: "Use only against staging.",
		Values: map[string]string{
			"tenant":       "t-42",
			"api_key":      "ak-secret-123",
			"sessionToken": "tok-secret-456",
			"backup_pin":   "987654",
			"role":         "admin",
			"empty_val":    "",
		},
		ClaimedAt: &claimed,
		ChangedAt: &changed,
	}

	params, syncTag, secrets := BuildTestCredentialItem("vault-1", in)
	wantTag := SyncTag("cred", "hackerone|acme|101")
	if syncTag != wantTag {
		t.Fatalf("syncTag = %q, want %q", syncTag, wantTag)
	}
	if params.VaultID != "vault-1" || params.Category != "LOGIN" {
		t.Errorf("unexpected vault/category: %+v", params)
	}
	if params.Title != "[HuntDeck] Acme Corp — *.app.example.com" {
		t.Errorf("Title = %q", params.Title)
	}
	for _, want := range []string{"huntdeck", "huntdeck-test-cred", "platform:hackerone", "program:acme", wantTag} {
		if !slices.Contains(params.Tags, want) {
			t.Errorf("missing tag %q in %v", want, params.Tags)
		}
	}
	wantURLs := []string{"https://app.example.com", "https://hackerone.com/acme"}
	if !slices.Equal(params.URLs, wantURLs) {
		t.Errorf("URLs = %v, want %v", params.URLs, wantURLs)
	}
	for _, want := range []string{"Reset nightly at 00:00 UTC.", "Use only against staging.", "Claimed: 2026-12-01", "Rotated: 2026-12-15"} {
		if !strings.Contains(params.Notes, want) {
			t.Errorf("Notes missing %q: %q", want, params.Notes)
		}
	}

	// Verify primary fields and sorted Test Credentials section fields.
	if len(params.Fields) != 7 {
		t.Fatalf("len(Fields) = %d, want 7 (%+v)", len(params.Fields), params.Fields)
	}
	if params.Fields[0].Purpose != "USERNAME" || params.Fields[0].Value != "hunter@example.com" {
		t.Errorf("field[0] = %+v", params.Fields[0])
	}
	if params.Fields[1].Purpose != "PASSWORD" || params.Fields[1].Type != "concealed" || params.Fields[1].Value != "super-secret-pw" {
		t.Errorf("field[1] = %+v", params.Fields[1])
	}
	wantSecOrder := []struct {
		title string
		typ   string
	}{
		{"api_key", "concealed"},
		{"backup_pin", "concealed"},
		{"role", "text"},
		{"sessionToken", "concealed"},
		{"tenant", "text"},
	}
	for i, w := range wantSecOrder {
		f := params.Fields[i+2]
		if f.SectionTitle != "Test Credentials" || f.Title != w.title || f.Type != w.typ {
			t.Errorf("sec field[%d] = %+v, want title=%s type=%s", i, f, w.title, w.typ)
		}
	}
	for _, s := range []string{"super-secret-pw", "ak-secret-123", "tok-secret-456", "987654"} {
		if !slices.Contains(secrets, s) {
			t.Errorf("secretsToRedact missing %q (got %v)", s, secrets)
		}
	}
	if slices.Contains(secrets, "t-42") || slices.Contains(secrets, "admin") {
		t.Errorf("non-secret value included in secretsToRedact: %v", secrets)
	}

	// Deduplicates identical scope and program URLs and skips invalid program URLs.
	in2 := TestCredentialItemInput{
		Platform:   "bugcrowd",
		Handle:     "globex",
		ProgramURL: "https://globex.example.com",
		ScopeID:    "s1",
		Scope:      "https://globex.example.com",
	}
	p2, _, _ := BuildTestCredentialItem("v2", in2)
	if p2.Title != "[HuntDeck] globex — https://globex.example.com" {
		t.Errorf("fallback Title = %q", p2.Title)
	}
	if !slices.Equal(p2.URLs, []string{"https://globex.example.com"}) {
		t.Errorf("expected deduplicated URLs, got %v", p2.URLs)
	}
}

func TestEnvironmentSecretJSONRedactsValue(t *testing.T) {
	sec := EnvironmentSecret{
		Name:      "H1_TOKEN",
		Value:     "super-secret-env-value",
		Concealed: true,
	}
	raw, err := json.Marshal(sec)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if strings.Contains(s, "super-secret-env-value") || strings.Contains(s, `"value"`) {
		t.Fatalf("EnvironmentSecret JSON leaked value: %s", s)
	}
	if !strings.Contains(s, `"name":"H1_TOKEN"`) || !strings.Contains(s, `"concealed":true`) {
		t.Fatalf("EnvironmentSecret JSON missing metadata: %s", s)
	}
}
