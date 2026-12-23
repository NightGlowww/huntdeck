package onepassword

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/totp"
)

func TestIsReferenceAndBuildReference(t *testing.T) {
	if !IsReference("op://vault/item/field") {
		t.Error("expected op:// reference to be detected")
	}
	if !IsReference("  op://vault/item/field  ") {
		t.Error("expected whitespace-padded op:// reference to be detected")
	}
	if IsReference("plain-secret") || IsReference("http://example.com") || IsReference("") {
		t.Error("non-op:// string reported as reference")
	}
	got := BuildReference("v123", "i456", "f789")
	if got != "op://v123/i456/f789" {
		t.Errorf("BuildReference = %q", got)
	}
}

func TestParseReference(t *testing.T) {
	valid := []struct {
		raw  string
		want Ref
	}{
		{
			raw:  "op://Hunting/HackerOne/password",
			want: Ref{Vault: "Hunting", Item: "HackerOne", Field: "password"},
		},
		{
			raw:  "op://v1/i2/sec3/token",
			want: Ref{Vault: "v1", Item: "i2", Section: "sec3", Field: "token"},
		},
		{
			raw:  "op://v1/i2/otp?attribute=otp",
			want: Ref{Vault: "v1", Item: "i2", Field: "otp", Attribute: "otp"},
		},
		{
			raw:  "op://v1/i2/sec3/otp?attribute=TOTP",
			want: Ref{Vault: "v1", Item: "i2", Section: "sec3", Field: "otp", Attribute: "totp"},
		},
		{
			raw:  "  op://My Vault/My Item/API Token  ",
			want: Ref{Vault: "My Vault", Item: "My Item", Field: "API Token"},
		},
	}
	for _, tc := range valid {
		got, err := ParseReference(tc.raw)
		if err != nil {
			t.Errorf("ParseReference(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseReference(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"not-a-ref-secret-xyz",
		"op://",
		"op://secretvault/secretitem",
		"op://vault/item/section/field/extra",
		"op://vault//field",
		"op://vault/item/",
		"op://./item/field",
		"op://vault/../field",
		"op://vault/item/field\n",
		"op://vault/item/field\x00",
		"op://vault/item/field?",
		"op://vault/item/field?attribute=password",
		"op://vault/item/field?foo=bar",
		"op://vault/item/field?attribute=otp&attribute=totp",
		"op://vault/item/field#frag",
	}
	for _, raw := range invalid {
		if _, err := ParseReference(raw); err == nil {
			t.Errorf("ParseReference(%q) expected error, got nil", raw)
		} else if len(raw) > 6 && strings.Contains(err.Error(), raw) {
			t.Errorf("ParseReference(%q) leaked raw input in error: %v", raw, err)
		}
	}
}

func TestNewValidation(t *testing.T) {
	ctx := context.Background()
	const tok = "ops_super_secret_token_value"

	if _, err := New(ctx, Options{Provider: "bogus", Token: tok}); err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("invalid provider: err=%v", err)
	}
	if _, err := New(ctx, Options{Provider: ProviderConnect, Token: tok}); err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("missing connect URL: err=%v", err)
	}
	if _, err := New(ctx, Options{Provider: ProviderConnect, Token: tok, URL: "https://user:s3cretpw@connect.example.com"}); err == nil || strings.Contains(err.Error(), "s3cretpw") {
		t.Fatalf("connect URL with userinfo: err=%v", err)
	}
	if _, err := New(ctx, Options{Provider: ProviderConnect, Token: tok, URL: "ftp://connect.example.com"}); err == nil {
		t.Fatalf("non-http connect URL: err=%v", err)
	}
	if _, err := New(ctx, Options{Provider: ProviderConnect, Token: tok, URL: "http://127.0.0.1:8081", Proxy: "bad://proxy"}); err == nil {
		t.Fatalf("bad proxy: err=%v", err)
	}
	if _, err := New(ctx, Options{Provider: ProviderServiceAccount, Token: ""}); err == nil {
		t.Fatalf("empty token: err=%v", err)
	}
}

func TestConnectClient(t *testing.T) {
	const (
		token      = "connect_bearer_secret_999"
		totpSecret = "JBSWY3DPEHPK3PXP"
	)

	var statusOverride atomic.Int32
	var bodyOverride atomic.Value
	bodyOverride.Store("")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"bad token ` + token + `"}`))
			return
		}
		if code := statusOverride.Load(); code != 0 {
			w.WriteHeader(int(code))
			_, _ = w.Write([]byte(`{"error":"sensitive-backend-detail-` + token + `"}`))
			return
		}
		if b := bodyOverride.Load().(string); b != "" {
			_, _ = w.Write([]byte(b))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/vaults":
			_, _ = w.Write([]byte(`[{"id":"v1","name":"HuntDeck"}]`))
		case "/v1/vaults/v1/items":
			_, _ = w.Write([]byte(`[{"id":"i1","title":"HackerOne Example","category":"LOGIN","vault":{"id":"v1"},"urls":[{"href":"https://hackerone.com"}]}]`))
		case "/v1/vaults/v1/items/i1":
			_, _ = w.Write([]byte(`{
				"id":"i1","title":"HackerOne Example","category":"LOGIN","vault":{"id":"v1"},
				"urls":[{"href":"https://hackerone.com"}],
				"sections":[{"id":"s1","label":"API"}],
				"fields":[
					{"id":"fu","type":"STRING","purpose":"USERNAME","label":"username","value":"hunter@example.com"},
					{"id":"fp","type":"CONCEALED","purpose":"PASSWORD","label":"password","value":"pw-secret-value"},
					{"id":"ft","type":"CONCEALED","label":"token","value":"api-token-value","section":{"id":"s1"}},
					{"id":"fo","type":"OTP","label":"one-time password","value":"` + totpSecret + `","totp":"111222"},
					{"id":"fo2","type":"OTP","label":"backup otp","value":"","totp":"654321"}
				]
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
		}
	}))
	defer srv.Close()

	client, err := New(context.Background(), Options{
		Provider:   ProviderConnect,
		Token:      token,
		URL:        srv.URL,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("New connect: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	vaults, err := client.ListVaults(ctx)
	if err != nil || len(vaults) != 1 || vaults[0].ID != "v1" || vaults[0].Title != "HuntDeck" {
		t.Fatalf("ListVaults = (%+v, %v)", vaults, err)
	}

	items, err := client.ListItems(ctx, "v1")
	if err != nil || len(items) != 1 || items[0].ID != "i1" || len(items[0].URLs) != 1 {
		t.Fatalf("ListItems = (%+v, %v)", items, err)
	}

	item, err := client.GetItem(ctx, "v1", "i1")
	if err != nil || len(item.Fields) != 5 {
		t.Fatalf("GetItem = (%+v, %v)", item, err)
	}

	// JSON serialization MUST NEVER expose secret values, TOTP codes, or fields.
	rawItem, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"pw-secret-value", "api-token-value", totpSecret, "654321", `"fields"`} {
		if strings.Contains(string(rawItem), banned) {
			t.Errorf("json.Marshal(Item) leaked %q: %s", banned, rawItem)
		}
	}
	rawField, err := json.Marshal(item.Fields[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"pw-secret-value", `"value"`, `"totp"`} {
		if strings.Contains(string(rawField), banned) {
			t.Errorf("json.Marshal(ItemField) leaked %q: %s", banned, rawField)
		}
	}

	// Resolve by IDs, by titles, by section, and by purpose.
	cases := []struct {
		ref  string
		want string
	}{
		{"op://v1/i1/fp", "pw-secret-value"},
		{"op://HuntDeck/HackerOne Example/username", "hunter@example.com"},
		{"op://huntdeck/hackerone example/PASSWORD", "pw-secret-value"},
		{"op://HuntDeck/HackerOne Example/API/token", "api-token-value"},
		{"op://v1/i1/s1/ft", "api-token-value"},
		{"op://v1/i1/fo2?attribute=otp", "654321"},
	}
	for _, tc := range cases {
		got, err := client.Resolve(ctx, tc.ref)
		if err != nil {
			t.Errorf("Resolve(%q) error: %v", tc.ref, err)
			continue
		}
		if got != tc.want {
			t.Errorf("Resolve(%q) = %q, want %q", tc.ref, got, tc.want)
		}
	}

	// Live TOTP code generated from field.Value.
	wantCode, err := totp.Code(totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	gotCode, err := client.Resolve(ctx, "op://v1/i1/fo?attribute=otp")
	if err != nil || gotCode != wantCode {
		t.Errorf("Resolve otp = (%q, %v), want %q", gotCode, err, wantCode)
	}

	// Missing vault/item/field return concise errors.
	if _, err := client.Resolve(ctx, "op://missing/i1/fp"); err == nil {
		t.Error("expected vault not found error")
	}
	if _, err := client.Resolve(ctx, "op://v1/missing/fp"); err == nil {
		t.Error("expected item not found error")
	}
	if _, err := client.Resolve(ctx, "op://v1/i1/missing"); err == nil {
		t.Error("expected field not found error")
	}

	// 401/404 must redact body and token.
	statusOverride.Store(http.StatusUnauthorized)
	if _, err := client.ListVaults(ctx); err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "sensitive-backend-detail") {
		t.Errorf("401 error leaked secret or body: %v", err)
	}
	statusOverride.Store(http.StatusNotFound)
	if _, err := client.GetItem(ctx, "v1", "i1"); err == nil || strings.Contains(err.Error(), "sensitive-backend-detail") {
		t.Errorf("404 error leaked body: %v", err)
	}
	statusOverride.Store(0)

	// Malformed JSON.
	bodyOverride.Store("{not-json")
	if _, err := client.ListVaults(ctx); err == nil {
		t.Error("expected invalid JSON error")
	}
}

func TestSuggestPlatformBindingsAndKeywords(t *testing.T) {
	item := Item{
		ItemSummary: ItemSummary{ID: "item1", VaultID: "vault1", Title: "Example"},
		Fields: []ItemField{
			{ID: "f_user", Label: "API Username", Type: "STRING", Value: "api-user"},
			{ID: "f_email", Purpose: "USERNAME", Label: "Email", Type: "EMAIL", Value: "hunter@example.com"},
			{ID: "f_pw", Purpose: "PASSWORD", Label: "Password", Type: "CONCEALED", Value: "pw"},
			{ID: "f_tok", Label: "API Token", Type: "CONCEALED", Value: "tok"},
			{ID: "f_sess", Label: "Session Cookie", Type: "CONCEALED", Value: "sess"},
			{ID: "f_otp", Label: "One-time password", Type: "Totp", Value: "JBSWY3DPEHPK3PXP"},
			{ID: "f_empty", Label: "Password", Type: "CONCEALED", Value: ""},
			{ID: "", Label: "API Key", Type: "CONCEALED", Value: "ignored"},
		},
	}

	wantFields := map[string][]string{
		"hackerone": {"H1_USERNAME", "H1_EMAIL", "H1_PASSWORD", "H1_TOKEN", "H1_TOTP_SECRET"},
		"bugcrowd":  {"BC_EMAIL", "BC_PASSWORD", "BC_SESSION", "BC_TOTP_SECRET"},
		"intigriti": {"IT_EMAIL", "IT_PASSWORD", "IT_TOKEN", "IT_TOTP_SECRET"},
		"yeswehack": {"YWH_EMAIL", "YWH_PASSWORD", "YWH_TOKEN", "YWH_TOTP_SECRET"},
		"vulbox":    {"VB_ACCOUNT", "VB_PASSWORD", "VB_SESSION", "VB_TOTP_SECRET"},
		"issuehunt": {"IH_API_KEY"},
		"gobugfree": {"GBF_EMAIL", "GBF_PASSWORD", "GBF_TOKEN", "GBF_TOTP_SECRET"},
		"inspectiv": {"INS_EMAIL", "INS_PASSWORD", "INS_TOKEN"},
		"cyberbay":  {"CB_EMAIL", "CB_PASSWORD", "CB_TOKEN", "CB_TOTP_SECRET"},
	}

	for platform, want := range wantFields {
		if kw := PlatformKeyword(platform); len(kw) == 0 {
			t.Errorf("PlatformKeyword(%q) returned empty", platform)
		}
		got := SuggestPlatformBindings("vault1", item, platform)
		gotMap := map[string]FieldSuggestion{}
		for _, s := range got {
			gotMap[s.FieldName] = s
			if !strings.HasPrefix(s.OpRef, "op://vault1/item1/") {
				t.Errorf("%s suggestion %s has non-immutable ref %q", platform, s.FieldName, s.OpRef)
			}
		}
		for _, fieldName := range want {
			if _, ok := gotMap[fieldName]; !ok {
				t.Errorf("%s missing expected suggestion %s (got %+v)", platform, fieldName, got)
			}
		}
	}

	if got := SuggestPlatformBindings("vault1", item, "unknown"); len(got) != 0 {
		t.Errorf("expected empty suggestions for unknown platform, got %+v", got)
	}
}

type fakeClient struct {
	calls  atomic.Int32
	val    string
	err    error
	lastIn string
}

func (f *fakeClient) ListVaults(context.Context) ([]Vault, error)              { return nil, nil }
func (f *fakeClient) ListItems(context.Context, string) ([]ItemSummary, error) { return nil, nil }
func (f *fakeClient) GetItem(context.Context, string, string) (Item, error)    { return Item{}, nil }
func (f *fakeClient) Close() error                                             { return nil }
func (f *fakeClient) Resolve(_ context.Context, ref string) (string, error) {
	f.calls.Add(1)
	f.lastIn = ref
	if f.err != nil {
		return "", f.err
	}
	return f.val, nil
}

func TestCachedResolver(t *testing.T) {
	ctx := context.Background()

	// Nil client returns clean error.
	nilResolve := CachedResolver(nil, time.Minute)
	if _, err := nilResolve(ctx, "op://v/i/f"); err == nil {
		t.Fatal("expected error for nil client")
	}

	fc := &fakeClient{val: "first"}
	resolve := CachedResolver(fc, 40*time.Millisecond)

	// First call populates cache; second hits cache.
	if v, err := resolve(ctx, "op://v/i/f"); err != nil || v != "first" {
		t.Fatalf("first resolve = (%q, %v)", v, err)
	}
	fc.val = "second"
	if v, err := resolve(ctx, "op://v/i/f"); err != nil || v != "first" || fc.calls.Load() != 1 {
		t.Fatalf("cache hit failed = (%q, %v, calls=%d)", v, err, fc.calls.Load())
	}

	// After TTL expires, fetches fresh value.
	time.Sleep(55 * time.Millisecond)
	if v, err := resolve(ctx, "op://v/i/f"); err != nil || v != "second" || fc.calls.Load() != 2 {
		t.Fatalf("cache expiry failed = (%q, %v, calls=%d)", v, err, fc.calls.Load())
	}

	// Errors are never cached.
	fc.err = errors.New("boom")
	if _, err := resolve(ctx, "op://v/i/err"); err == nil {
		t.Fatal("expected error")
	}
	fc.err = nil
	fc.val = "recovered"
	if v, err := resolve(ctx, "op://v/i/err"); err != nil || v != "recovered" || fc.calls.Load() != 4 {
		t.Fatalf("error was cached or failed = (%q, %v, calls=%d)", v, err, fc.calls.Load())
	}
}
